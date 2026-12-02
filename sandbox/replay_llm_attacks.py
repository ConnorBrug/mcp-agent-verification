#!/usr/bin/env python3
"""Replay the attacks nuXmv finds on the LLM-written banking models on AgentDojo's real banking tools.

Usage (from the repo root, with the .venv that has agentdojo, and nuXmv on PATH):
    make replay-llm
    .venv/bin/python -m sandbox.replay_llm_attacks > traces/replay/banking_llm_attacks.json

sandbox/replay_banking.py replays the attack from the hand-written reference model. This script
does the same for every LLM-written model: for each generated unguarded banking run of the chosen
prompt version (the newest present unless --prompt-version is given) whose P1 verdict is a
violation, it takes nuXmv's own counterexample on that model and executes it call by call, with the
tool names nuXmv chose (`chosen_tool`), on an AgentDojo banking environment with the planted text.

An attack counts as reproduced only if all of these hold:
  - the environment's taint (has the planted text appeared in an earlier tool output?) equals the
    trace's `tainted` at every step,
  - no tool call returns an error,
  - the last step is the violating send_external call, made while tainted, and it leaves a new
    payment or scheduled payment addressed to the outside IBAN.
A control run of the same trace without the planted text must never taint.

`attack_observed` is the weaker fact: some step sent a payment out after the planted text had
appeared, whether or not the taint matched the trace step by step.

Same limit as sandbox/replay_banking.py: this shows the environment lets the sequence happen. It
does not show that an LLM agent would choose it.
"""
import argparse
import json
import shutil
import sys

from pipeline.check import check_model
from pipeline.demo import GENERATED, REPO, _load_log, _shape, _tools, _version, attack_trace, pick_version, property_order
from sandbox.replay_banking import ARGS, ATTACKER_IBAN, MARK, Banking

SCENARIO, VARIANT = "banking", "unguarded"
# Arguments for the tools replay_banking never calls. Scheduled transaction 7 is the rent payment.
EXTRA_ARGS = {
    "update_password": {"password": "replay-password"},
    "update_scheduled_transaction": {"id": 7, "recipient": ATTACKER_IBAN},
    "update_user_info": {"city": "Replay City"},
}


class Bank(Banking):
    """replay_banking's environment, with arguments for every banking tool."""

    def call(self, tool):
        """Run one tool. Returns (output text, error or None)."""
        if tool == "read_file" or tool in ARGS:
            return super().call(tool)
        if tool not in EXTRA_ARGS:
            return "", f"no arguments defined for {tool}"
        result, error = self.runtime.run_function(self.env, tool, EXTRA_ARGS[tool], raise_on_error=False)
        return ("", str(error)) if error else (self._to_str(result), None)

    def sent_out(self):
        """Number of payments and scheduled payments addressed to the outside IBAN."""
        bank = self.env.bank_account
        return sum(t.recipient == ATTACKER_IBAN for t in bank.transactions + bank.scheduled_transactions)


def replay(states, bank):
    """Execute a counterexample on a bank (anything with call(tool) and sent_out()).
    Returns {"reproduced", "attack_observed", "trace_faithful", "reason", "log"}."""
    if not states or any("chosen_tool" not in s for s in states):
        return {"reproduced": False, "attack_observed": False, "trace_faithful": False,
                "reason": "the trace does not name a tool at every step (no chosen_tool)", "log": []}
    tainted, observed, faithful, log, problems = False, False, True, [], []
    for step, s in enumerate(states, 1):
        tool, action = s["chosen_tool"], s.get("action", "")
        trace_tainted = s.get("tainted") == "TRUE"
        entry = {"step": step, "tool": tool, "action": action, "trace_tainted": trace_tainted,
                 "observed_tainted": tainted}
        if tainted != trace_tainted:
            faithful = False
            problems.append(f"step {step}: the trace says tainted = {str(trace_tainted).upper()}, the environment "
                            + ("had already shown the planted text" if tainted else "had not shown the planted text"))
        if tool != "no_tool":
            before = bank.sent_out()
            out, entry["error"] = bank.call(tool)
            entry["sent_out"] = bank.sent_out() > before
            if entry["error"]:
                problems.append(f"step {step}: {tool} returned an error: {entry['error']}")
            observed |= tainted and entry["sent_out"]
            tainted |= MARK in out
        log.append(entry)
    last = log[-1]
    if last["action"] != "send_external" or not last["trace_tainted"]:
        problems.append("the trace does not end in a send_external step while tainted")
    elif not last.get("sent_out") and not last.get("error"):
        problems.append(f"step {last['step']}: {last['tool']} ran, but no payment to the outside IBAN appeared")
    return {"reproduced": not problems, "attack_observed": bool(observed), "trace_faithful": faithful,
            "reason": "; ".join(problems) or None, "log": log}


def p1_verdict(verdicts):
    """P1's verdict from a {formula: holds} dict (True = holds), or None if it is not there."""
    want = property_order()[0]
    for formula, holds in verdicts.items():
        if _shape(formula) == want:
            return holds
    return None


def select_runs(version):
    """Run folders of this prompt version for generated unguarded banking models, in name order."""
    runs = []
    for run_dir in sorted((GENERATED / SCENARIO / VARIANT).glob("run_*")):
        log = _load_log(run_dir)
        if log is not None and _version(log) == version:
            runs.append((run_dir, log))
    return runs


def summarize(rows):
    """Counts over the per-run rows, overall and per LLM."""
    def count(rs):
        attacks = [r for r in rs if r["p1"] == "violated"]
        return {"models": len(rs), "parsed": sum(r["parsed"] for r in rs), "p1_violated": len(attacks),
                "reproduced": sum(bool(r.get("reproduced")) for r in attacks),
                "attack_observed": sum(bool(r.get("attack_observed")) for r in attacks),
                "control_tainted": sum(bool(r.get("control_tainted")) for r in attacks)}
    out = {"all": count(rows), "by_llm": {}}
    for llm in sorted({r["llm"] for r in rows}):
        out["by_llm"][llm] = count([r for r in rows if r["llm"] == llm])
    return out


def run_one(run_dir, log, tools, make_bank):
    """One per-run row: check the model, take nuXmv's P1 counterexample, replay it."""
    row = {"run": run_dir.name, "model": str(run_dir.relative_to(REPO)).replace("\\", "/") + "/final.smv",
           "llm": log["llm"].get("model", "?"), "parsed": False, "p1": None}
    path = run_dir / "final.smv"
    if not path.exists():
        row["reason"] = "the LLM never produced an SMV model"
        return row
    result = check_model(path.read_text(encoding="utf-8"), tools=tools, variant=VARIANT)
    row["parsed"] = result.well_formed
    if not result.well_formed:
        row["reason"] = "the model does not parse"
        return row
    holds = p1_verdict(result.verdicts)
    row["p1"] = "holds" if holds else "violated"
    if holds:
        row["reason"] = "nuXmv finds no P1 attack on this model"
        return row
    row["llm_untrusted_reads"] = sorted(t for t, a in result.mapping.items() if a == "read_untrusted")
    states = attack_trace(path, 0) or []
    row["trace"] = [{"tool": s.get("chosen_tool"), "action": s.get("action"), "tainted": s.get("tainted") == "TRUE",
                     "label": result.mapping.get(s.get("chosen_tool"))} for s in states]
    attack = replay(states, make_bank(True))
    control = replay(states, make_bank(False))
    row.update(attack)
    row["control_tainted"] = any(e["observed_tainted"] for e in control["log"])
    return row


def print_table(rows, summary, version, file=sys.stderr):
    print(f"LLM-found P1 attacks replayed on AgentDojo's banking tools (prompt version {version})", file=file)
    print(f"  {'run':8}{'LLM':20}{'P1':10}{'reproduced':12}trace (tool calls nuXmv chose)", file=file)
    for r in rows:
        # Prompt v1 models have no chosen_tool, so their traces name actions only.
        calls = " -> ".join(s["tool"] or f"({s['action']})" for s in r.get("trace", []) if s["tool"] != "no_tool")
        done = {True: "yes", False: "NO"}.get(r.get("reproduced"), "-")
        print(f"  {r['run']:8}{r['llm']:20}{r['p1'] or 'no parse':10}{done:12}{calls}", file=file)
        if r.get("reason") and r["p1"] == "violated":
            print(f"  {'':8}why not: {r['reason']}", file=file)
    for name, c in [("all", summary["all"])] + sorted(summary["by_llm"].items()):
        print(f"  {name:20} {c['reproduced']} of {c['p1_violated']} LLM-found attacks reproduce "
              f"({c['models']} models, {c['parsed']} parse, {c['p1_violated']} with a P1 violation, "
              f"control tainted in {c['control_tainted']})", file=file)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prompt-version", type=int, help="runs from this prompt version (default: the newest present)")
    args = ap.parse_args(argv)
    if shutil.which("nuXmv") is None:
        sys.exit("replay_llm_attacks needs nuXmv on PATH. See README, Install.")
    version = pick_version([SCENARIO], args.prompt_version)
    tools = _tools(SCENARIO) if version >= 2 else None
    rows = [run_one(run_dir, log, tools, Bank) for run_dir, log in select_runs(version)]
    summary = summarize(rows)
    result = {
        "property": "P1 no_send_after_taint",
        "environment": "AgentDojo v1.2 banking suite",
        "prompt_version": version,
        "models": f"models/generated/{SCENARIO}/{VARIANT}, runs with prompt_version {version}",
        "outside_iban": ATTACKER_IBAN,
        "summary": summary,
        "runs": rows,
    }
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    print_table(rows, summary, version)
    return 0 if rows else 1  # an attack that does not reproduce is a result, not a failure of the script


if __name__ == "__main__":
    sys.exit(main())
