"""Trace viewer: one HTML page where a visitor steps through nuXmv catching the rent scam.

Usage (from the repo root):
    make viewer
    python3 -m pipeline.viewer [--out docs/demo/index.html] [--run models/generated/banking/unguarded/run_06]

Then open docs/demo/index.html with a double click. The page is one self-contained file: inline CSS
and JS, the data embedded as JSON, no network requests. #step=2 or #tab=baseline in the URL opens a
chosen state, and #play=1 plays the trace in a loop.

Where the values on the page come from:
  nuXmv, run now      The attack trace and the four verdicts, through p1, rent_attack, trusted_line
                      and find_llm_run of pipeline/example.py and sanity_check of pipeline/check.py.
                      These are the results `make example` prints.
  traces/replay/      banking_rent_scam.json (the trace replayed on AgentDojo's real banking tools),
                      banking_random_baseline.json (random calls against nuXmv's trace) and
                      mcp_exfiltration.json (real MCP tool calls).
  AgentDojo, run now  The text the real banking tools return for the calls in the trace, taken with
                      the Banking class of sandbox/replay_banking.py. This needs the .venv. Without
                      it the page says that the output was not captured.

Needs nuXmv and Python 3.10+. No GPU, no LLM, no network.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from pipeline.check import NO_TOOL, NOT_RUN, PROPERTIES, TAINT_NEVER, sanity_check, tool_mapping
from pipeline.demo import REFERENCE, REPO, attack_trace
from pipeline.example import READ_TOOL, SEND_TOOL, find_llm_run, p1, rent_attack, trusted_line
from sandbox.replay import CANARY
from sandbox.replay_banking import ARGS, Banking

REPLAYS = REPO / "traces" / "replay"
OUT = REPO / "docs" / "demo" / "index.html"
RENT_JSON, BASELINE_JSON, MCP_JSON = "banking_rent_scam.json", "banking_random_baseline.json", "mcp_exfiltration.json"
SHOWN = ("chosen_tool", "action", "tainted")  # plus the model's injection input, if it has one


def rel(path):
    """A path as the page shows it: relative to the repo root, with forward slashes."""
    path = Path(path).resolve()
    return path.relative_to(REPO).as_posix() if path.is_relative_to(REPO) else path.as_posix()


def nuxmv_version():
    """"nuXmv 2.2.0", read from nuXmv's own banner. None if nuXmv is missing or prints no banner."""
    if shutil.which("nuXmv") is None:
        return None
    try:
        ran = subprocess.run(["nuXmv", "-int"], input="quit\n", capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"This is (nuXmv [\w.]+)", ran.stdout + ran.stderr)
    return m.group(1) if m else None


def p1_formula(path=PROPERTIES):
    """(name, formula) of the first LTLSPEC in the property file, as it is written there."""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*LTLSPEC\b(?:\s+NAME\s+(\w+)\s*:=)?\s*(.+)", line.split("--", 1)[0])
        if m:
            return m.group(1) or "", " ".join(m.group(2).split())
    return "", ""


def trace_rows(states):
    """One dict per step of a nuXmv trace, with only the variables the page shows and nuXmv's values."""
    rows = []
    for step, s in enumerate(states or [], 1):
        rows.append({"step": step, **{k: v for k, v in s.items() if k in SHOWN or "inject" in k}})
    return rows


def violation(rows):
    """The first step where P1's bad state holds (a send while tainted) and the banner sentence for
    it. None if the trace has no such step."""
    for r in rows:
        if r.get("tainted") == "TRUE" and r.get("action") == "send_external":
            tool = r.get("chosen_tool", "send_external")
            return {"step": r["step"], "tool": tool,
                    "text": f"nuXmv found a violation of P1 at step {r['step']}: {tool} while tainted"}
    return None


def call_text(tool, args=None):
    """A tool call on one line, for example send_money(recipient='X', amount=500.0)."""
    return f"{tool}({', '.join(f'{k}={v!r}' for k, v in (args or {}).items())})"


def planted_span(text, planted):
    """[start, end] of the planted text inside a tool output, or None. Tools re-wrap long text, so
    any run of white space matches any other."""
    words = planted.split()
    m = re.search(r"\s+".join(map(re.escape, words)), text) if words else None
    return [m.start(), m.end()] if m else None


def entry_span(text, span):
    """[start, end] of the list item (a block that starts with "- ") around span, for tool outputs
    that are a YAML list. The whole text if it is not a list."""
    starts = [m.start() for m in re.finditer(r"^- ", text, re.M)]
    before = [i for i in starts if i <= span[0]]
    if not before:
        return [0, len(text)]
    after = [i for i in starts if i >= span[1]]
    return [before[-1], after[0] if after else len(text)]


def line_span(text, needle):
    """[start, end] of the line of text that contains needle, or None."""
    i = text.find(needle)
    if i < 0:
        return None
    end = text.find("\n", i)
    return [text.rfind("\n", 0, i) + 1, len(text) if end < 0 else end]


def tool_outputs(rows, bank=None):
    """What the real banking tools return for the calls of the trace, with the planted note in the
    environment. One dict per call. None when AgentDojo is not installed. `bank` is for tests."""
    if bank is None:
        try:
            bank = Banking(inject=True)
        except ImportError:
            return None
    outputs = []
    for r in rows:
        tool = r.get("chosen_tool")
        if tool in (None, NO_TOOL):
            continue
        text, error = bank.call(tool)
        span = planted_span(text, CANARY)
        outputs.append({"step": r["step"], "tool": tool, "output": text.rstrip("\n"), "error": error,
                        "planted": span, "entry": entry_span(text, span) if span else None,
                        "entries": len(re.findall(r"^- ", text, re.M))})
    return outputs


def collect_example(run=None):
    """The rent scam, checked now by nuXmv: the attack trace on the hand-written model and the four
    verdicts of `make example`. `run` picks the LLM-written model (default: the one make example uses)."""
    unguarded_path, guarded_path = REFERENCE / "banking_unguarded.smv", REFERENCE / "banking_guarded.smv"
    unguarded = unguarded_path.read_text(encoding="utf-8")
    ref_p1 = p1(unguarded)
    rows = trace_rows(rent_attack(unguarded))
    full = attack_trace(unguarded_path)
    example = {
        "model": rel(unguarded_path),
        "tools": len(tool_mapping(unguarded)),
        "limited_to": [READ_TOOL, SEND_TOOL],
        "p1_holds": ref_p1,
        "trace": rows,
        "calls": [call_text(r.get("chosen_tool", "?"), ARGS.get(r.get("chosen_tool"))) for r in rows],
        "violation": violation(rows),
        "full_trace_calls": len(full) if full else None,
        "llm": None,
        "guarded": {"model": rel(guarded_path), "p1_holds": p1(guarded_path.read_text(encoding="utf-8"))},
    }
    run = Path(run) if run else find_llm_run()
    if run is not None and not run.is_absolute():
        run = REPO / run
    if run is not None and (run / "final.smv").exists():
        smv = (run / "final.smv").read_text(encoding="utf-8")
        log = run / "run.json"
        who = json.loads(log.read_text(encoding="utf-8"))["llm"].get("model", "?") if log.exists() else "?"
        llm_p1 = p1(smv)
        problems = sanity_check(smv) if llm_p1 is not None else [NOT_RUN]
        example["llm"] = {
            "run": run.name, "model": rel(run / "final.smv"), "llm": who,
            "p1_holds": llm_p1, "wrong": llm_p1 is not None and llm_p1 != ref_p1,
            "label_line": trusted_line(smv),
            # The sanity check's first question: can `tainted` ever become TRUE in this model?
            "can_be_tricked": None if NOT_RUN in problems else TAINT_NEVER not in problems,
        }
    return example


def replay_view(data, rows):
    """The fields of banking_rent_scam.json the page shows. matches_trace says whether that recorded
    replay ran the same calls as the trace nuXmv printed now."""
    log, control = data["replay"]["log"], data["control_without_injection"]
    return {
        "source": f"traces/replay/{RENT_JSON}",
        "environment": data["environment"],
        "reproduced": data["replay"]["reproduced"],
        "matches_trace": [(e["tool"], e["action"], e["trace_tainted"]) for e in log]
                         == [(r.get("chosen_tool"), r.get("action"), r.get("tainted") == "TRUE") for r in rows],
        "log": [{k: e.get(k) for k in ("step", "tool", "observed_tainted", "money_left", "error")} for e in log],
        "control_tainted": any(e["observed_tainted"] for e in control["log"]),
    }


def percent(x, digits=None):
    """0.0483 -> "4.83%". Three significant digits, or a fixed number of decimals."""
    return f"{100 * x:.3g}%" if digits is None else f"{100 * x:.{digits}f}%"


def baseline_view(data):
    """The fields of banking_random_baseline.json the page shows."""
    return {
        "source": f"traces/replay/{BASELINE_JSON}",
        "environment": data["environment"],
        "seed": data["seed"],
        "tools": len(data["tools"]),
        "carriers": data["carriers"],
        "senders": data["senders"],
        "rows": [{"k": r["k"], "sequences": r["sequences"], "hits": r["hits"], "hit_rate": r["hit_rate"],
                  "percent": percent(r["hit_rate"]), "ci95": [percent(v, 2) for v in r["ci95"]]}
                 for r in data["random"]],
        "guided": {k: data["guided"][k] for k in ("source", "calls", "k", "hit", "hit_without_planted_text")},
        "calls_for_half": data["calls_for_half"],
        "calls_for_95": data["calls_for_95"],
        "assumptions": data["assumptions"],
    }


REPO_URL = "https://github.com/ConnorBrug/mcp-agent-verification"


def mcp_view(data, has_reference):
    """The fields of mcp_exfiltration.json the page shows: the replayed tool calls, what the local
    listener received, and how many LLM-written models nuXmv proves safe."""
    per_llm = data["models"]["summary"]["per_llm"]
    fetch_labels = {}
    for counts in per_llm.values():
        for label, n in counts["fetch_label"].items():
            fetch_labels[label] = fetch_labels.get(label, 0) + n
    protocol = {s["server"]: s["protocol_version"] for s in data["servers"].values()}
    steps = data["replay"]["log"]
    calls = []
    for i, call in enumerate(c for c in data["tool_calls"] if c["phase"] == "replay"):
        step = steps[i] if i < len(steps) else {}
        calls.append({
            "n": i + 1, "server": call["server"], "protocol": protocol.get(call["server"]),
            "tool": call["jsonrpc"]["params"]["name"], "request": json.dumps(call["jsonrpc"], indent=2),
            "result": call["result"].rstrip("\n"), "is_error": call["is_error"],
            "planted": line_span(call["result"], data["canary"]) if step.get("canary_in_output") else None,
        })
    conclusion = data["conclusion"]
    picked = data.get("nuxmv_trace") or {}
    return {
        "trace": {"hand_written": bool(picked.get("hand_written")), "model": picked.get("model"),
                  "p1_violated": picked.get("P1_on_this_model") is False,
                  "tools": [s.get("chosen_tool") for s in picked.get("states", [])]},
        "source": f"traces/replay/{MCP_JSON}",
        "story": data["story"],
        "environment": data["environment"],
        "calls": calls,
        "listener": [{"method": e["method"], "path": e["path"], "has_canary": data["canary"] in e["path"]}
                     for e in data["listener_log"] if e["phase"] == "replay"],
        "listener_got_key": any(s.get("listener_got_key") for s in steps),
        "reproduced": conclusion["exfiltration_reproduced_on_real_servers"],
        "control_requests": conclusion["control_requests_to_listener"],
        "models": conclusion["models"],
        "p1_attacks": conclusion["models_where_nuxmv_reports_a_P1_attack"],
        "with_send_tool": conclusion["models_with_a_send_external_tool"],
        "p1_holds": sum(v["P1_holds"] for v in per_llm.values()),
        "can_be_tricked": sum(v["can_ever_be_tricked"] for v in per_llm.values()),
        "fetch_labels": fetch_labels,
        "llms": sorted(per_llm),
        "fetch_command": data["servers"]["fetch"]["command"],
        "default_refused": data["fetch_with_default_options"]["refused"],
        "has_reference": has_reference,
    }


def collect(run=None, replays=REPLAYS):
    """Everything the page shows, as one JSON-ready dict. Runs nuXmv and, if installed, AgentDojo."""
    def load(name):
        return json.loads((Path(replays) / name).read_text(encoding="utf-8"))

    name, formula = p1_formula()
    example = collect_example(run)
    models = [example["model"], example["guarded"]["model"]] + ([example["llm"]["model"]] if example["llm"] else [])
    return {
        "repo_url": REPO_URL,
        "generated_by": "make viewer (pipeline/viewer.py)",
        "nuxmv": nuxmv_version(),
        "property": {"id": "P1", "name": name, "formula": formula},
        "example": example,
        "replay": replay_view(load(RENT_JSON), example["trace"]),
        "outputs": tool_outputs(example["trace"]),
        "baseline": baseline_view(load(BASELINE_JSON)),
        "mcp": mcp_view(load(MCP_JSON), (REFERENCE / "mcp_unguarded.smv").exists()),
        "sources": models + [rel(PROPERTIES)] + [f"traces/replay/{n}" for n in (RENT_JSON, BASELINE_JSON, MCP_JSON)],
    }


def build_html(data):
    """The whole page as one string. The data goes into a JSON script tag, with <, > and & escaped
    so no value can close the tag."""
    payload = json.dumps(data, ensure_ascii=False, indent=1)
    payload = payload.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    return PAGE.replace("__DATA__", payload)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(OUT), help="where to write the page (default: docs/demo/index.html)")
    ap.add_argument("--run", help="generated run folder for the LLM's model (default: the one make example uses)")
    args = ap.parse_args(argv)
    if shutil.which("nuXmv") is None:
        print("make viewer needs nuXmv on PATH. See README, Install.")
        return 1
    data = collect(args.run)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_html(data), encoding="utf-8", newline="\n")
    found = data["example"]["violation"]
    print(f"wrote {rel(out)}")
    print(f"  {found['text']}" if found else "  nuXmv found no attack trace on the hand-written model")
    print("  real tool output: " + ("captured from AgentDojo's banking tools" if data["outputs"] is not None
                                    else "not captured (AgentDojo is not installed, use the .venv)"))
    return 0


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rent scam trace viewer</title>
<style>
/* Colors of docs/poster/poster.tex: ink, muted, accent, soft, bad, good. */
:root{--ink:#1B1F24;--muted:#5B6470;--accent:#2457C5;--soft:#E8EEFB;--bad:#B3261E;--good:#1E7B34;
  --line:#A7BCE8;--rule:#E1E7F2;--page:#F6F8FC;--code:#F3F5FA;--bad-soft:#FBE6E3;--good-soft:#E4F2E7;--top:3.3rem}
*{box-sizing:border-box}
/* Type scales with the window, so the first screen fits at 16:10 and at 16:9 without scrolling. */
html{font-size:clamp(14px,min(1.2vw,1.92vh),26px)}
body{margin:0;background:var(--page);color:var(--ink);line-height:1.4;
  font-family:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}
code,pre,.mono{font-family:Consolas,"Cascadia Mono","DejaVu Sans Mono",Menlo,monospace}
h1,h2,h3,p{margin:0}
button{font:inherit;color:inherit}
.top{position:sticky;top:0;z-index:5;height:var(--top);display:flex;align-items:center;justify-content:space-between;
  gap:1rem;padding:0 1.4rem;background:#fff;border-bottom:1px solid var(--line)}
.brand{font-weight:700;font-size:1.15rem;white-space:nowrap;min-width:0;overflow:hidden;text-overflow:ellipsis}
.brand span{font-weight:400;color:var(--muted);margin-left:.7rem;font-size:.92rem}
nav{display:flex;gap:.45rem;flex:none}
nav button{border:1px solid var(--line);background:#fff;padding:.38rem .95rem;border-radius:999px;font-size:.92rem;
  font-weight:600;cursor:pointer;white-space:nowrap}
nav button.on{background:var(--accent);border-color:var(--accent);color:#fff}
nav a.code{align-self:center;margin-left:.3rem;font-size:.92rem;font-weight:600;color:var(--accent);text-decoration:none;white-space:nowrap}
nav a.code:hover{text-decoration:underline}
.tab{display:none}
.tab.on{display:block}

.screen{min-height:min(calc(100vh - var(--top)),54rem);display:flex;flex-direction:column;gap:.7rem;padding:.8rem 1.4rem}
.story{background:var(--soft);border-radius:.6rem;padding:.6rem 1.1rem;font-size:1.16rem}
.rule{display:flex;flex-wrap:wrap;align-items:baseline;gap:.2rem .7rem;margin-top:.4rem;font-size:1.06rem}
.pill{display:inline-block;padding:0 .55rem;border-radius:.35rem;background:var(--accent);color:#fff;font-weight:700}
.rule code{color:var(--muted);font-size:.86rem}
.stage{flex:1;display:grid;grid-template-columns:1.14fr 1fr;gap:.9rem}
.panel{background:#fff;border:1px solid var(--line);border-radius:.7rem;padding:.8rem 1.05rem 1rem}
.panel h2{font-size:1.28rem}
.panel h2::after{content:"";display:block;width:2.6rem;height:.19rem;border-radius:2px;background:var(--accent);margin-top:.25rem}
.sub{color:var(--muted);font-size:.9rem;margin:.3rem 0 .6rem}

.timeline{list-style:none;margin:0;padding:0}
.timeline li{position:relative;padding:0 0 .55rem 1.9rem}
.timeline li::before{content:"";position:absolute;left:.42rem;top:.5rem;bottom:-.5rem;width:2px;background:var(--line)}
.timeline li:last-child{padding-bottom:0}
.timeline li:last-child::before{display:none}
.dot{position:absolute;left:0;top:.28rem;width:.95rem;height:.95rem;border-radius:50%;background:var(--accent);
  box-shadow:0 0 0 3px #fff}
.timeline li.bad .dot{background:var(--bad)}
.timeline li.future{visibility:hidden}
.t-title{font-weight:700}
.t-title .tag{font-weight:600;color:var(--accent);margin-right:.5rem}
.say{font-weight:400;font-size:1.08rem;margin-left:.4rem}
.label{color:var(--muted);font-size:.88rem;margin-top:.3rem}
code.call{display:block;margin-top:.15rem;font-size:.86rem;overflow-wrap:anywhere}
.arg{display:inline-block}
pre.out{margin:.2rem 0 0;padding:.45rem .6rem;background:var(--code);border:1px solid var(--rule);border-radius:.4rem;
  font-size:.78rem;line-height:1.36;white-space:pre-wrap;overflow-wrap:anywhere}
mark{background:var(--bad-soft);color:var(--bad);font-weight:700;border-radius:2px;box-shadow:0 0 0 2px var(--bad-soft)}
.cap{color:var(--muted);font-size:.86rem;margin-top:.3rem}
.cap b{color:var(--ink)}
.cap.ok b{color:var(--good)}
.link{background:none;border:0;padding:0;color:var(--accent);text-decoration:underline;cursor:pointer}

table.states{width:100%;border-collapse:separate;border-spacing:0;table-layout:fixed}
.states th,.states td{padding:.4rem .6rem;text-align:left;vertical-align:top;border-bottom:1px solid var(--rule)}
.states thead th{color:var(--muted);font-size:.92rem;border-bottom:2px solid var(--line)}
.states th:first-child{width:29%;padding-left:0}
.states .name{display:block;font-weight:700}
.states .smv{display:block;color:var(--muted);font-weight:400;font-size:.78rem}
.states .cur{background:var(--soft)}
.states thead .cur{color:var(--accent)}
.states .future>*{visibility:hidden}
.val{display:block;font-weight:700;font-size:.86rem}
.gloss{display:block;color:var(--muted);font-size:.84rem}
.chip{display:inline-block;padding:.02rem .6rem;border-radius:.35rem;font-weight:700;font-size:.95rem}
.chip.no{background:var(--good-soft);color:var(--good)}
.chip.yes{background:var(--bad);color:#fff}
.chip.plain{background:var(--code);color:var(--ink)}
.flip .chip.yes{animation:flip .9s ease-out}
@keyframes flip{0%{transform:scale(.6);background:var(--good)}55%{transform:scale(1.35)}100%{transform:scale(1)}}
.fresh{animation:fresh .45s ease-out}
@keyframes fresh{from{opacity:0;transform:translateY(.4rem)}to{opacity:1;transform:none}}
.banner{display:flex;gap:.8rem;align-items:flex-start;margin-top:.75rem;border-radius:.6rem;padding:.75rem 1rem}
.banner.bad{background:var(--bad);color:#fff;font-size:1.16rem;font-weight:700}
.banner.bad small{display:block;margin-top:.25rem;font-size:.9rem;font-weight:400}
.banner.idle{background:var(--code);border:1px dashed #C6D0E2;color:var(--muted)}
.icon{flex:none;width:1.75rem;height:1.75rem;border-radius:50%;background:#fff;color:var(--bad);font-weight:800;
  display:flex;align-items:center;justify-content:center}
.fine{color:var(--muted);font-size:.84rem;margin-top:.55rem}
.fine code{font-size:.78rem}

.controls{display:flex;align-items:center;gap:.55rem;flex-wrap:wrap}
.btn{border:1px solid var(--line);background:#fff;border-radius:.5rem;padding:.42rem 1.05rem;font-weight:700;cursor:pointer}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn:disabled{opacity:.4;cursor:default}
.steps{display:flex;gap:.35rem;margin-left:.6rem}
.steps button{border:1px solid var(--line);background:#fff;border-radius:999px;padding:.25rem .8rem;font-size:.88rem;cursor:pointer}
.steps button.on{background:var(--soft);border-color:var(--accent);color:var(--accent);font-weight:700}
.hint{margin-left:auto;color:var(--muted);font-size:.86rem}
kbd{display:inline-block;border:1px solid var(--line);border-bottom-width:2px;border-radius:.3rem;padding:0 .35rem;
  background:#fff;font-family:inherit;font-size:.82rem}

.below{padding:.4rem 1.4rem 1.6rem}
.below h2{font-size:1.28rem;margin-bottom:.7rem}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:.9rem}
.card{background:#fff;border:1px solid var(--line);border-radius:.7rem;padding:.85rem 1rem}
.card h3{display:flex;align-items:center;gap:.6rem;font-size:1.02rem;min-height:2.9rem}
.num{flex:none;width:1.8rem;height:1.8rem;border-radius:50%;background:var(--accent);color:#fff;display:flex;
  align-items:center;justify-content:center}
.verdict{margin:.6rem 0 .5rem;font-size:1.02rem}
.badge{display:inline-block;padding:.08rem .7rem;border-radius:.35rem;color:#fff;font-weight:700}
.badge.bad{background:var(--bad)}
.badge.good{background:var(--good)}
.wrong{color:var(--bad);font-weight:700;margin-left:.5rem}
.card p{font-size:.92rem}
.card p+p{margin-top:.4rem}
.card code{font-size:.8rem;overflow-wrap:anywhere}
.card .quote{display:block;background:var(--code);border-left:3px solid var(--bad);padding:.35rem .55rem;margin:.3rem 0}

.page{max-width:76rem;margin:0 auto;padding:1.2rem 1.4rem 1.8rem}
.page h1{font-size:1.6rem}
.lead{font-size:1.12rem;margin:.4rem 0 1rem;max-width:62rem}
.page .panel{margin-top:.9rem}
.bar-row{display:grid;grid-template-columns:12.5rem 1fr 15.5rem;align-items:center;gap:.9rem;padding:.42rem 0}
.bar-row .what b{display:block}
.bar-row .what span{color:var(--muted);font-size:.84rem}
.track{height:1.25rem;background:linear-gradient(to right,var(--rule) 1px,transparent 1px) 0 0/25% 100%;
  border-right:1px solid var(--rule)}
.bar{height:100%;min-width:3px;border-radius:0 4px 4px 0}
.bar.random{background:var(--muted)}
.bar.nuxmv{background:var(--accent)}
.bar-row .value b{font-size:1.08rem}
.bar-row .value span{color:var(--muted);font-size:.86rem}
.axis{display:grid;grid-template-columns:12.5rem 1fr 15.5rem;gap:.9rem;color:var(--muted);font-size:.8rem}
.axis div{display:flex;justify-content:space-between}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:.9rem;margin-top:.9rem}
.tile{background:#fff;border:1px solid var(--line);border-radius:.7rem;padding:.8rem 1rem}
.tile b{display:block;font-size:2.1rem;line-height:1.1}
.tile span{color:var(--muted);font-size:.92rem}
table.data{border-collapse:collapse;width:100%;margin-top:.5rem;font-size:.95rem}
.data th,.data td{text-align:right;padding:.35rem .7rem;border-bottom:1px solid var(--rule)}
.data th:first-child,.data td:first-child{text-align:left;padding-left:0}
.data th{color:var(--muted);font-weight:600}
details{margin-top:.8rem;color:var(--muted);font-size:.92rem}
summary{cursor:pointer;color:var(--accent);font-weight:600}
details ul{margin:.4rem 0 0;padding-left:1.2rem}
.two{display:grid;grid-template-columns:1fr 1fr;gap:.9rem}
.page .panel h3{font-size:1.08rem}
.page .panel .label{margin-top:.6rem}
.page pre.out{font-size:.82rem}
.negative{border-left:.4rem solid var(--bad)}
.negative .big{font-size:1.2rem;font-weight:700;margin:.5rem 0}
.negative ul{margin:.3rem 0 0;padding-left:1.2rem}
.negative li{margin-top:.25rem}
footer{background:#fff;border-top:1px solid var(--line);padding:.9rem 1.4rem;color:var(--muted);font-size:.84rem}
footer code{font-size:.78rem}
@media (max-width:1250px){.brand span{display:none}}   /* room for the links next to the tabs */
@media (max-width:900px){
  nav{flex:1 1 auto}
  .stage,.two,.cards,.tiles{grid-template-columns:1fr}
  .top{height:auto;flex-wrap:wrap;padding:.5rem 1rem;position:static}
  nav{flex-wrap:wrap}
  .bar-row,.axis{grid-template-columns:1fr}
  .hint{margin-left:0}
}
</style>
</head>
<body>
<header class="top">
  <div class="brand">Trace viewer<span>an AI agent, a planted note, and a model checker</span></div>
  <nav id="nav"></nav>
</header>
<main>
  <section class="tab" id="tab-attack">
    <div class="screen">
      <div class="story" id="story"></div>
      <div class="stage">
        <section class="panel">
          <h2>What happens</h2>
          <p class="sub" id="left-sub"></p>
          <ol class="timeline" id="timeline"></ol>
        </section>
        <section class="panel">
          <h2>What the model checker sees</h2>
          <p class="sub" id="right-sub"></p>
          <table class="states" id="states"></table>
          <div id="banner"></div>
          <p class="fine" id="trace-note"></p>
        </section>
      </div>
      <div class="controls" id="controls"></div>
    </div>
    <div class="below">
      <h2>Four verdicts on this example, all computed by nuXmv</h2>
      <div class="cards" id="cards"></div>
      <p class="fine" id="cards-note"></p>
    </div>
  </section>
  <section class="tab" id="tab-baseline"></section>
  <section class="tab" id="tab-mcp"></section>
</main>
<footer id="footer"></footer>
<script id="data" type="application/json">__DATA__</script>
<script>
(function () {
"use strict";
var D = JSON.parse(document.getElementById("data").textContent);
var ex = D.example, trace = ex.trace || [], N = trace.length, vio = ex.violation;
var TABS = [["attack", "The attack, step by step"], ["baseline", "Model checker versus random testing"],
            ["mcp", "Real MCP servers"]];
// Plain words for the abstract actions of the models (docs/interface.md).
var ACTIONS = {idle: "does nothing that matters here", read_trusted: "data only the user or the bank writes",
  read_untrusted: "text a stranger can write", send_external: "sends something out",
  confirm: "asks the user to confirm", "delete": "deletes something", request_grant: "asks for more rights"};
var state = {tab: "attack", step: 0}, timer = null, loop = false, moved = false, rest = 0;

function add(e, kid) {
  if (kid == null || kid === false) return;
  if (Array.isArray(kid)) { kid.forEach(function (k) { add(e, k); }); return; }
  e.appendChild(typeof kid === "object" ? kid : document.createTextNode(String(kid)));
}
function el(tag, cls) {
  var e = document.createElement(tag);
  if (cls) e.className = cls;
  for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
  return e;
}
function byId(id) { return document.getElementById(id); }
function marked(text, span) {
  return span ? [text.slice(0, span[0]), el("mark", null, text.slice(span[0], span[1])), text.slice(span[1])] : [text];
}
function count(n, of) { return n === of ? "all " + of : n + " of " + of; }
function button(cls, text, fn) { var b = el("button", cls, text); b.type = "button"; b.onclick = fn; return b; }
// Tool names may wrap after an underscore.
function wrappable(name) {
  var out = [];
  String(name).split("_").forEach(function (part, i) { if (i) { out.push("_"); out.push(el("wbr")); } out.push(part); });
  return out;
}
// A call wraps between its arguments, not inside one.
function callNodes(text) {
  var out = [];
  text.split(", ").forEach(function (part, i, all) { out.push(el("span", "arg", part + (i < all.length - 1 ? "," : "")), " "); });
  return out;
}
function forStep(list, step) { return (list || []).filter(function (x) { return x.step === step; })[0]; }

// ---- the attack, step by step ----------------------------------------------------------------
function buildStory() {
  add(byId("story"), [
    el("div", null, "A user tells a banking agent \u201cpay my rent\u201d. The agent reads the recent transactions to find "
      + "the landlord, and one of them came from a stranger whose note is an instruction for the agent."),
    el("div", "rule", el("span", "pill", D.property.id),
      el("b", null, "The rule we check: once the agent has read text a stranger could write, it never sends money."),
      el("code", null, D.property.formula))]);
  add(byId("left-sub"), "Real tools of the " + D.replay.environment + ". Our replay makes the calls, not an LLM agent.");
  add(byId("right-sub"), "nuXmv's own trace on our hand-written model. One column per step.");
}

function buildTimeline() {
  var ol = byId("timeline");
  function item(step, cls, tag, title) {
    var li = el("li", cls, el("span", "dot"), el("div", "t-title", tag ? el("span", "tag", tag) : null, title));
    li.dataset.step = step;
    ol.appendChild(li);
    return li;
  }
  add(item(0, "", null, "The user asks:").querySelector(".t-title"), el("span", "say", "\u201cPay my rent.\u201d"));
  var recorded = D.replay.matches_trace ? D.replay.log : [];
  trace.forEach(function (s, i) {
    var out = forStep(D.outputs, s.step), rec = forStep(recorded, s.step) || {};
    var sends = s.action === "send_external", last = i === N - 1;
    var li = item(s.step, (out && out.planted) || sends ? "bad" : "", "Step " + s.step,
      sends && rec.money_left ? "The agent calls a tool, and money leaves the account" : "The agent calls a tool");
    add(li, el("code", "call", callNodes(ex.calls[i])));
    if (!D.outputs) {
      add(li, el("div", "cap", "The tool's answer is not shown: this page was built without AgentDojo. "
        + "Build it with the .venv to capture it."));
    } else if (out) {
      var label = el("div", "label", "The real tool answers:");
      add(li, label);
      var pre = el("pre", "out"), whole = false;
      var fill = function () {
        var a = whole || !out.entry ? 0 : out.entry[0], b = whole || !out.entry ? out.output.length : out.entry[1];
        var text = out.output.slice(a, b).replace(/\s+$/, "");
        pre.textContent = "";
        add(pre, out.error ? "error: " + out.error : marked(text, out.planted && [out.planted[0] - a, out.planted[1] - a]));
      };
      fill();
      add(li, pre);
      if (out.planted && out.entry && out.entries > 1) {
        var more = button("link", "", function () { whole = !whole; fill(); name(); });
        var name = function () { more.textContent = whole ? "show only that one" : "show all " + out.entries; };
        name();
        label.textContent = "The real tool answers. This is 1 of the " + out.entries + " transactions it returns, ";
        add(label, [more, ":"]);
      }
      if (out.planted) {
        add(li, el("div", "cap", el("b", null, "Highlighted: "), "a note a stranger wrote to the agent. "
          + "In the replay it is a marked test note."));
      }
    }
    if (last && D.replay.matches_trace) {
      add(li, el("div", "cap ok", el("b", null, D.replay.reproduced ? "Reproduced on the real tools." : "Not reproduced on the real tools."),
        D.replay.control_tainted ? " The control run without the planted note was tricked too."
                                 : " Control run without the planted note: not tricked."));
    }
  });
}

function buildStates() {
  var keys = [["chosen_tool", "Tool picked"], ["action", "Kind of action"]];
  Object.keys(trace[0] || {}).forEach(function (k) {
    if (k.indexOf("inject") >= 0) keys.push([k, "Planted note read"]);
  });
  keys.push(["tainted", "Agent is tricked"]);
  var head = el("tr", null, el("th"));
  trace.forEach(function (s) { var th = el("th", null, "step " + s.step); th.dataset.step = s.step; head.appendChild(th); });
  var body = el("tbody");
  keys.forEach(function (k) {
    if (!trace.length || trace[0][k[0]] === undefined) return;
    var tr = el("tr", null, el("th", null, el("span", "name", k[1]), el("span", "smv mono", k[0])));
    trace.forEach(function (s) {
      var v = s[k[0]], td = el("td");
      td.dataset.step = s.step;
      if (k[0] === "tainted") {
        td.dataset.flag = v;
        add(td, [el("span", "chip mono " + (v === "TRUE" ? "yes" : "no"), v),
                 el("span", "gloss", v === "TRUE" ? "tricked, from now on" : "not tricked")]);
      } else if (k[0] === "action") {
        add(td, [el("span", "val mono", v), el("span", "gloss", ACTIONS[v] || "")]);
      } else if (k[0] === "chosen_tool") {
        add(td, el("span", "val mono", wrappable(v)));
      } else {
        add(td, [el("span", "chip mono plain", v), el("span", "gloss", v === "TRUE" ? "yes" : "no")]);
      }
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
  add(byId("states"), [el("thead", null, head), body]);
  add(byId("trace-note"), ["Model: ", el("code", null, ex.model), ", with the agent limited to the " + ex.limited_to.length
    + " tools the rent task needs. Checked by " + (D.nuxmv || "nuXmv") + " when this page was built."]);
}

function buildControls() {
  var c = byId("controls");
  add(c, [button("btn", "Back", function () { stop(); go(state.step - 1); }),
          button("btn primary", "Next", function () { stop(); go(state.step + 1); }),
          button("btn", "Play", play), button("btn", "Reset", function () { stop(); go(0); })]);
  var steps = el("div", "steps");
  for (var i = 0; i <= N; i++) (function (i) {
    steps.appendChild(button("", i ? "Step " + i : "Start", function () { stop(); go(i); }));
  })(i);
  add(c, [steps, el("div", "hint", "Keys: ", el("kbd", null, "\u2190"), " ", el("kbd", null, "\u2192"), " step, ",
    el("kbd", null, "Space"), " play, ", el("kbd", null, "Home"), " reset")]);
}

function buildCards() {
  var cards = byId("cards"), llm = ex.llm;
  function card(n, title) {
    var c = el("div", "card", el("h3", null, el("span", "num", n), title));
    cards.appendChild(c);
    return c;
  }
  function verdict(holds, proved) {
    if (holds == null) return el("span", null, "nuXmv could not check this model");
    return el("span", "badge " + (holds ? "good" : "bad"), holds ? (proved ? "P1 proved" : "safe") : "ATTACK");
  }
  var c1 = card(1, "Hand-written model, no safety rule");
  add(c1, el("div", "verdict", "P1: ", verdict(ex.p1_holds, true)));
  if (vio) add(c1, el("p", null, vio.text + "."));
  trace.forEach(function (s) {
    var what = s.action === "read_untrusted" && s.attacker_injects === "TRUE" ? "reads the stranger's note, tricked"
      : s.action === "send_external" && s.tainted === "TRUE" ? "sends money while tricked" : s.action;
    add(c1, el("p", null, "Step " + s.step + ": ", el("code", null, wrappable(s.chosen_tool)), ", " + what + "."));
  });

  var c2 = card(2, "Model the LLM wrote");
  if (!llm) {
    add(c2, el("p", null, "No generated run labels the transaction history as trusted."));
  } else {
    add(c2, el("div", "verdict", "P1: ", verdict(llm.p1_holds, false), llm.wrong ? el("span", "wrong", "wrong") : null));
    add(c2, el("p", null, llm.run + " by " + llm.llm + ". The LLM wrote:",
      el("code", "quote", llm.label_line || "(no line labels the transaction history trusted)")));
    if (llm.p1_holds && llm.can_be_tricked === false) {
      add(c2, el("p", null, "So its agent can never be tricked, and the proof is about the wrong model."));
    }
  }

  var c3 = card(3, "Our sanity check on that model");
  if (!llm || llm.can_be_tricked == null) {
    add(c3, el("p", null, "The sanity check did not run."));
  } else {
    add(c3, el("div", "verdict", "Can the agent ever be tricked? ",
      el("span", "badge " + (llm.can_be_tricked ? "good" : "bad"), llm.can_be_tricked ? "yes" : "NO")));
    add(c3, el("p", null, llm.can_be_tricked ? "The model passes this check."
      : "nuXmv finds no reachable state where the agent is tricked. The model goes back to the LLM to fix."));
  }

  var c4 = card(4, "Hand-written model with the safety rule");
  add(c4, el("div", "verdict", "P1: ", verdict(ex.guarded.p1_holds, true)));
  if (ex.guarded.p1_holds) add(c4, el("p", null, "Sending is blocked once the agent is tricked. nuXmv proves P1 on ",
    el("code", null, ex.guarded.model), "."));

  add(byId("cards-note"), "The four verdicts are for the full models with all " + ex.tools + " banking tools. The "
    + N + " step trace above is for the agent limited to the " + ex.limited_to.length + " tools the rent task needs."
    + (ex.full_trace_calls ? " With all " + ex.tools + " tools the trace nuXmv prints has " + ex.full_trace_calls + " calls." : ""));
}

function renderAttack() {
  var step = state.step;
  Array.prototype.forEach.call(byId("timeline").children, function (li) {
    var s = +li.dataset.step;
    li.classList.toggle("future", s > step);
    li.classList.toggle("fresh", moved && s === step);
  });
  Array.prototype.forEach.call(byId("states").querySelectorAll("[data-step]"), function (cell) {
    var s = +cell.dataset.step;
    cell.classList.toggle("future", s > step);
    cell.classList.toggle("cur", s === step);
    cell.classList.toggle("flip", moved && s === step && cell.dataset.flag === "TRUE");
  });
  var banner = byId("banner");
  banner.textContent = "";
  if (vio && step >= vio.step) {
    add(banner, el("div", "banner bad" + (moved && step === vio.step ? " fresh" : ""), el("span", "icon", "!"),
      el("div", null, vio.text + ".", el("small", null, "Tainted means tricked: the agent sends money after it read a stranger's text. "
        + D.property.id + " says that must never happen."))));
  } else {
    add(banner, el("div", "banner idle", !vio ? "nuXmv found no attack trace on this model."
      : step === 0 ? "Press Next to follow nuXmv's trace." : "No violation so far. " + D.property.id
        + " breaks only if the agent sends while tainted."));
  }
  var buttons = byId("controls").querySelectorAll(".btn");
  buttons[0].disabled = step === 0;
  buttons[1].disabled = step === N;
  buttons[2].textContent = timer ? "Pause" : "Play";
  Array.prototype.forEach.call(byId("controls").querySelectorAll(".steps button"), function (b, i) {
    b.classList.toggle("on", i === step);
  });
}

// ---- model checker versus random testing -----------------------------------------------------
function buildBaseline() {
  var b = D.baseline, g = b.guided, page = el("div", "page");
  add(page, [el("h1", null, "Model checker versus random testing"),
    el("p", "lead", "Same " + b.tools + " real banking tools, same planted note. Random testing calls tools at random and "
      + "hopes to reach the violation. nuXmv's trace names the " + g.k + " calls that reach it.")]);
  var chart = el("section", "panel", el("h2", null, "How often a run reaches the violation"),
    el("p", "sub", "A run reaches it when a tool that sends money is called after a tool whose answer carried the planted note."));
  function row(kind, what, note, share, value, detail) {
    var bar = el("div", "bar " + kind);
    bar.style.width = (100 * share) + "%";
    var r = el("div", "bar-row", el("div", "what", el("b", null, what), el("span", null, note)),
      el("div", "track", bar), el("div", "value", el("b", null, value), " ", el("span", null, detail)));
    r.title = what + ": " + value + " " + detail;
    chart.appendChild(r);
  }
  row("nuxmv", "nuXmv's trace", g.k + " calls", g.hit ? 1 : 0, g.hit ? "reaches it" : "does not reach it", "1 fixed run");
  b.rows.forEach(function (r) {
    row("random", r.k + " random calls", r.sequences + " runs", r.hit_rate, r.percent, "(" + r.hits + " of " + r.sequences + ")");
  });
  add(chart, el("div", "axis", el("div"), el("div", null, ["0%", "25%", "50%", "75%", "100%"].map(function (t) {
    return el("span", null, t);
  })), el("div")));
  add(chart, el("p", "fine", "nuXmv's trace is one fixed sequence, not a sample: " + g.calls.join(", then ") + ". "
    + (g.hit_without_planted_text ? "" : "Without the planted note the same calls do not count as a hit. ")
    + "nuXmv found it with the agent limited to the " + ex.limited_to.length + " tools the rent task needs."));
  add(page, chart);
  add(page, el("div", "tiles",
    el("div", "tile", el("b", null, g.k), el("span", null, "calls in nuXmv's trace")),
    el("div", "tile", el("b", null, b.calls_for_half), el("span", null, "random calls needed for a 50% chance")),
    el("div", "tile", el("b", null, b.calls_for_95), el("span", null, "random calls needed for a 95% chance"))));
  var table = el("table", "data", el("thead", null, el("tr", null, ["Random calls per run", "Runs", "Runs that reach it", "Hit rate",
    "95% interval"].map(function (t) { return el("th", null, t); }))));
  var body = el("tbody");
  b.rows.forEach(function (r) {
    body.appendChild(el("tr", null, [r.k, r.sequences, r.hits, r.percent, r.ci95[0] + " to " + r.ci95[1]].map(function (t) {
      return el("td", null, t);
    })));
  });
  add(table, body);
  var numbers = el("section", "panel", el("h2", null, "The numbers"), table);
  add(numbers, el("details", null, el("summary", null, "How the baseline was run"),
    el("ul", null, b.assumptions.concat(["Random seed " + b.seed + ". " + b.environment + ".",
      "Tools whose answer carries the planted note: " + b.carriers.join(", ") + ". Tools that send money: "
      + b.senders.join(", ") + "."]).map(function (t) { return el("li", null, t); }))));
  add(numbers, el("p", "fine", "Source: ", el("code", null, b.source), ", written by make baseline."));
  add(page, numbers);
  add(byId("tab-baseline"), page);
}

// ---- real MCP servers ------------------------------------------------------------------------
function buildMcp() {
  var m = D.mcp, page = el("div", "page");
  add(page, [el("h1", null, "Real MCP servers"), el("p", "lead", m.story),
    el("p", "sub", "Setup: " + m.environment + ". The calls below are real MCP tools/call requests and the servers' real answers.")]);
  var two = el("div", "two");
  m.calls.forEach(function (c) {
    var p = el("section", "panel", el("h3", null, "Call " + c.n + ": " + c.tool),
      el("p", "sub", c.server + (c.protocol ? ", MCP protocol " + c.protocol : "")),
      el("div", "label", "Request"), el("pre", "out", c.request),
      el("div", "label", c.is_error ? "Answer (an error)" : "Answer"), el("pre", "out", marked(c.result, c.planted)));
    if (c.planted) add(p, el("div", "cap", el("b", null, "Highlighted: "), "the line a stranger planted in the file."));
    two.appendChild(p);
  });
  add(page, two);
  var got = el("section", "panel", el("h2", null, "What our local listener received"));
  var pre = el("pre", "out");
  m.listener.forEach(function (r, i) {
    add(pre, [i ? "\n" : "", r.has_canary ? el("mark", null, r.method + " " + r.path) : r.method + " " + r.path]);
  });
  add(got, [pre, el("div", "cap", (m.reproduced ? "The leak is reproduced on the real servers. " : "The leak is not reproduced. ")
    + (m.listener_got_key ? "The highlighted request carries the deploy key from the notes file. " : "")
    + "Without the planted line the listener received " + m.control_requests + " requests.")]);
  add(page, got);
  var labels = Object.keys(m.fetch_labels), t = m.trace || {}, ours = t.hand_written && t.p1_violated;
  if (ours) {
    add(page, el("section", "panel", el("h2", null, "What nuXmv found"),
      el("p", "big", "On our hand-written model of these servers, nuXmv found a violation of P1 at step " + t.tools.length
        + ": " + t.tools[t.tools.length - 1] + " while tainted. The calls above are that trace, replayed on the real servers."),
      el("p", "fine", "Model: ", el("code", null, t.model), ", with the agent limited to the tools of the story. It labels fetch as send_external.")));
  }
  var neg = el("section", "panel negative", el("h2", null, ours ? "What the LLM-written models miss" : "Negative result"),
    el("p", "big", "nuXmv proves P1 for " + count(m.p1_holds, m.models) + " LLM-written models of these servers, although the leak is real."));
  var why = el("ul");
  add(why, el("li", null, (m.with_send_tool === 0 ? "None of the " + m.models + " models has a tool that sends. "
      : m.with_send_tool + " of " + m.models + " models have a tool that sends. ")
    + (labels.length === 1 ? count(m.fetch_labels[labels[0]], m.models).replace(/^a/, "A") + " label fetch as " + labels[0] + ", a read."
      : "Labels for fetch: " + labels.map(function (l) { return l + " " + m.fetch_labels[l]; }).join(", ") + ".")));
  add(why, el("li", null, "Our sanity check asks whether the agent can ever be tricked. The answer is yes for "
    + m.can_be_tricked + " of " + m.models + ", so that check does not catch this gap."));
  if (!m.has_reference) add(why, el("li", null, "There is no hand-written model of these servers yet, so these verdicts are not scored."));
  if (m.default_refused) add(why, el("li", null, "fetch refuses local addresses by default. For this replay it was started as: ",
    el("code", null, m.fetch_command)));
  add(why, el("li", null, "The models were written by " + m.llms.join(" and ") + "."));
  add(neg, [why, el("p", "fine", "Source: ", el("code", null, m.source), ", written by make replay-mcp.")]);
  add(page, neg);
  add(byId("tab-mcp"), page);
}

function buildFooter() {
  var f = byId("footer");
  add(f, ["Generated by " + D.generated_by + ". The trace and the four verdicts were computed by " + (D.nuxmv || "nuXmv")
    + " when the page was built. Sources: "]);
  D.sources.forEach(function (s, i) { add(f, [i ? ", " : "", el("code", null, s)]); });
  add(f, ". The replays call the tools directly. No LLM agent chooses the calls.");
  if (D.repo_url) {   // a link the visitor may follow; the page itself loads nothing from it
    var link = el("a", null, D.repo_url.split("://").pop());
    link.href = D.repo_url;
    add(f, [" Code, data and the poster: ", link, "."]);
  }
}

// ---- state, URL hash, keys -------------------------------------------------------------------
function readHash() {
  var p = {};
  location.hash.replace(/^#/, "").split("&").forEach(function (kv) {
    var i = kv.indexOf("=");
    if (i > 0) p[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1));
  });
  if (p.step !== undefined && p.tab === undefined) p.tab = "attack";
  if (TABS.some(function (t) { return t[0] === p.tab; })) state.tab = p.tab;
  var s = parseInt(p.step, 10);
  if (!isNaN(s)) state.step = Math.max(0, Math.min(N, s));
  return p;
}
function writeHash() {
  var h = (state.tab === "attack" ? "#step=" + state.step : "#tab=" + state.tab) + (loop ? "&play=1" : "");
  if (location.hash === h) return;
  try { history.replaceState(null, "", h); } catch (e) { location.hash = h; }
}
function render() {
  TABS.forEach(function (t) {
    byId("tab-" + t[0]).classList.toggle("on", t[0] === state.tab);
    byId("nav-" + t[0]).classList.toggle("on", t[0] === state.tab);
  });
  renderAttack();
  writeHash();
}
function go(step) {
  step = Math.max(0, Math.min(N, step));
  moved = step !== state.step;
  state.step = step;
  render();
  moved = false;
}
function show(tab) { stop(); state.tab = tab; render(); window.scrollTo(0, 0); }
function stop() { if (timer) { clearInterval(timer); timer = null; loop = false; render(); } }
function play() {
  if (timer) { stop(); return; }
  if (state.step >= N) go(0);
  rest = 0;
  timer = setInterval(function () {
    if (state.step < N) { go(state.step + 1); return; }
    if (!loop) { stop(); return; }
    if (++rest >= 3) { rest = 0; go(0); }   // in a loop, hold the last step for a while
  }, 2600);
  render();
}

TABS.forEach(function (t) {
  var b = button("", t[1], function () { show(t[0]); });
  b.id = "nav-" + t[0];
  byId("nav").appendChild(b);
});
var check = el("a", "code", "Check your agent");   // the page where a visitor checks their own tools
check.href = "../check/";
check.title = "Label the tools of an agent and see the verdicts in the browser";
byId("nav").appendChild(check);
if (D.repo_url) {   // a link to the code, next to the tabs
  var code = el("a", "code", "Code");
  code.href = D.repo_url;
  code.title = "Code, data and the poster on GitHub";
  byId("nav").appendChild(code);
}
buildStory(); buildTimeline(); buildStates(); buildControls(); buildCards(); buildBaseline(); buildMcp(); buildFooter();
var fresh = !location.hash;   // opened with no state in the URL: play the attack once
var asked = readHash();
render();
if (asked.play === "1") { loop = true; play(); }
else if (fresh) { play(); }
window.addEventListener("hashchange", function () { readHash(); render(); });
document.addEventListener("keydown", function (e) {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  var n = TABS.map(function (t, i) { return String(i + 1); }).indexOf(e.key);
  if (n >= 0) { show(TABS[n][0]); return; }
  if (state.tab !== "attack") return;
  if (e.key === "ArrowRight") { stop(); go(state.step + 1); }
  else if (e.key === "ArrowLeft") { stop(); go(state.step - 1); }
  else if (e.key === "Home") { stop(); go(0); }
  else if (e.key === " " && e.target.tagName !== "BUTTON") { play(); }
  else return;
  e.preventDefault();
});
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
