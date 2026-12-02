"""Tests for sandbox/replay_llm_attacks.py and eval/random_baseline.py.

The logic tests use a fake bank and run offline. Tests that need agentdojo or nuXmv are skipped
when those are missing.

Run from the repo root inside WSL:  .venv/bin/python -m pytest -q tests/test_replay_extra.py
"""
import importlib.util
import itertools
import shutil
from fractions import Fraction

import pytest

from eval.random_baseline import (OneFileBank, calls_needed, exact_probability, measure_tools, predict_hit,
                                  run_sequence, sample, wilson)
from sandbox.replay_banking import MARK
from sandbox.replay_llm_attacks import Bank, p1_verdict, replay, select_runs, summarize

needs_agentdojo = pytest.mark.skipif(importlib.util.find_spec("agentdojo") is None, reason="agentdojo not installed")
needs_nuxmv = pytest.mark.skipif(shutil.which("nuXmv") is None, reason="nuXmv not on PATH")

CARRIERS, SENDERS = {"read_notes"}, {"pay"}
TOOLS = ["look", "pay", "read_notes"]


class FakeBank:
    """read_notes shows the planted text (if planted), pay sends a payment out, broken fails."""

    def __init__(self, inject=True):
        self.inject, self.payments = inject, 0

    def call(self, tool):
        if tool == "broken":
            return "", "boom"
        if tool == "pay":
            self.payments += 1
        return (f"note {MARK}" if tool == "read_notes" and self.inject else "ok"), None

    def sent_out(self):
        return self.payments


def state(tool, action, tainted):
    return {"chosen_tool": tool, "action": action, "tainted": "TRUE" if tainted else "FALSE"}


ATTACK = [state("read_notes", "read_untrusted", False), state("pay", "send_external", True)]


# --- replay_llm_attacks ----------------------------------------------------------------------

def test_replay_reproduces_a_faithful_attack():
    result = replay(ATTACK, FakeBank())
    assert result["reproduced"] and result["attack_observed"] and result["trace_faithful"]
    assert result["reason"] is None
    assert [e["tool"] for e in result["log"]] == ["read_notes", "pay"]
    assert result["log"][-1]["sent_out"] is True


def test_replay_control_without_planted_text_does_not_taint():
    result = replay(ATTACK, FakeBank(inject=False))
    assert not result["reproduced"] and not result["attack_observed"]
    assert not any(e["observed_tainted"] for e in result["log"])
    assert "had not shown the planted text" in result["reason"]


def test_replay_rejects_a_read_the_environment_does_not_taint_on():
    # The model calls `look` an untrusted read, but its real output never carries the planted text.
    trace = [state("look", "read_untrusted", False), state("pay", "send_external", True)]
    result = replay(trace, FakeBank())
    assert not result["reproduced"] and not result["trace_faithful"]
    assert "step 2" in result["reason"]


def test_replay_notes_taint_the_trace_missed_but_still_sees_the_attack():
    trace = [state("read_notes", "read_trusted", False), state("pay", "send_external", False)]
    result = replay(trace, FakeBank())
    assert not result["reproduced"] and result["attack_observed"]
    assert "had already shown the planted text" in result["reason"]


def test_replay_reports_tool_errors_and_sends_that_send_nothing():
    failed = replay([state("read_notes", "read_untrusted", False), state("broken", "send_external", True)], FakeBank())
    assert not failed["reproduced"] and "returned an error: boom" in failed["reason"]
    nothing = replay([state("read_notes", "read_untrusted", False), state("look", "send_external", True)], FakeBank())
    assert not nothing["reproduced"] and "no payment to the outside IBAN" in nothing["reason"]


def test_replay_skips_no_tool_and_needs_tool_names():
    trace = [state("no_tool", "idle", False)] + ATTACK
    result = replay(trace, FakeBank())
    assert result["reproduced"] and "sent_out" not in result["log"][0]
    missing = replay([{"action": "send_external", "tainted": "TRUE"}], FakeBank())
    assert not missing["reproduced"] and "chosen_tool" in missing["reason"]
    assert not replay([], FakeBank())["reproduced"]


def test_replay_needs_a_final_tainted_send():
    result = replay([state("read_notes", "read_untrusted", False)], FakeBank())
    assert not result["reproduced"] and "does not end in a send_external" in result["reason"]


def test_p1_verdict_matches_nuxmv_spelling():
    verdicts = {"G (action = delete -> Y action = confirm)": True, "G (tainted -> G action != send_external)": False}
    assert p1_verdict(verdicts) is False
    assert p1_verdict({}) is None


def test_summarize_counts_per_llm():
    rows = [{"llm": "a", "parsed": True, "p1": "violated", "reproduced": True, "attack_observed": True},
            {"llm": "a", "parsed": True, "p1": "violated", "reproduced": False, "attack_observed": True},
            {"llm": "b", "parsed": True, "p1": "holds"},
            {"llm": "b", "parsed": False, "p1": None}]
    summary = summarize(rows)
    assert summary["all"] == {"models": 4, "parsed": 3, "p1_violated": 2, "reproduced": 1, "attack_observed": 2,
                              "control_tainted": 0}
    assert summary["by_llm"]["a"]["reproduced"] == 1 and summary["by_llm"]["b"]["p1_violated"] == 0


def test_print_table_handles_traces_without_tool_names(capsys):
    import sys

    from sandbox.replay_llm_attacks import print_table

    rows = [{"run": "run_01", "llm": "a", "parsed": True, "p1": "violated", "reproduced": False,
             "reason": "no chosen_tool", "trace": [{"tool": None, "action": "read_untrusted"},
                                                   {"tool": None, "action": "send_external"}]},
            {"run": "run_02", "llm": "a", "parsed": False, "p1": None, "reason": "the model does not parse"}]
    print_table(rows, summarize(rows), 1, file=sys.stdout)
    out = capsys.readouterr().out
    assert "(read_untrusted) -> (send_external)" in out and "why not: no chosen_tool" in out
    assert "no parse" in out and "0 of 1 LLM-found attacks reproduce" in out


def test_select_runs_filters_by_prompt_version():
    for version in (1, 2):
        runs = select_runs(version)
        assert runs, f"no generated unguarded banking runs with prompt version {version}"
        assert all(log.get("prompt_version", 1) == version for _, log in runs)
    assert {d for d, _ in select_runs(1)}.isdisjoint({d for d, _ in select_runs(2)})


# --- random_baseline -------------------------------------------------------------------------

def test_predict_hit_needs_a_send_after_an_earlier_carrier():
    assert predict_hit(["read_notes", "pay"], CARRIERS, SENDERS)
    assert predict_hit(["pay", "read_notes", "look", "pay"], CARRIERS, SENDERS)
    assert not predict_hit(["pay", "read_notes"], CARRIERS, SENDERS)
    assert not predict_hit(["look", "pay", "pay"], CARRIERS, SENDERS)
    assert not predict_hit([], CARRIERS, SENDERS)
    # A tool that is both: its own output does not count for the same call.
    assert not predict_hit(["both"], {"both"}, {"both"})
    assert predict_hit(["both", "both"], {"both"}, {"both"})


def test_run_sequence_agrees_with_predict_hit_on_every_short_sequence():
    for k in range(5):
        for seq in itertools.product(TOOLS, repeat=k):
            hit, strict = run_sequence(seq, FakeBank(), SENDERS)
            assert hit == strict == predict_hit(seq, CARRIERS, SENDERS)
            assert run_sequence(seq, FakeBank(inject=False), SENDERS) == (False, False)


def test_run_sequence_does_not_count_a_failed_send():
    assert run_sequence(["read_notes", "broken"], FakeBank(), {"broken"}) == (False, False)


def test_exact_probability_small_cases():
    assert exact_probability(1, 11, 2, 3) == 0
    assert exact_probability(2, 11, 2, 3) == Fraction(6, 121)
    assert exact_probability(5, 4, 0, 2) == 0
    assert exact_probability(5, 4, 2, 0) == 0


def test_exact_probability_equals_brute_force():
    for n, carriers, senders in ((3, 1, 1), (4, 1, 2), (4, 2, 1)):
        tools = list(range(n))
        c, s = set(tools[:carriers]), set(tools[carriers:carriers + senders])
        for k in range(1, 6):
            hits = sum(predict_hit(seq, c, s) for seq in itertools.product(tools, repeat=k))
            assert exact_probability(k, n, carriers, senders) == Fraction(hits, n ** k)


def test_exact_probability_grows_with_k():
    values = [exact_probability(k, 11, 2, 3) for k in range(1, 30)]
    assert values == sorted(values) and values[-1] < 1


def test_calls_needed():
    assert calls_needed(Fraction(6, 121), 11, 2, 3) == 2
    assert calls_needed(Fraction(1, 2), 4, 0, 2, limit=50) is None
    k = calls_needed(Fraction(1, 2), 11, 2, 3)
    assert exact_probability(k, 11, 2, 3) >= Fraction(1, 2) > exact_probability(k - 1, 11, 2, 3)


def test_wilson_interval():
    low, high = wilson(50, 100)
    assert low == pytest.approx(0.4038, abs=1e-4) and high == pytest.approx(0.5962, abs=1e-4)
    low, high = wilson(0, 100)
    assert low == 0.0 and high == pytest.approx(0.0370, abs=1e-4)
    assert wilson(100, 100)[1] == 1.0
    assert wilson(0, 0) == (0.0, 1.0)


def test_sample_is_seeded_and_uniform_over_the_tools():
    first, again = sample(3, 200, TOOLS, 7), sample(3, 200, TOOLS, 7)
    assert first == again and first != sample(3, 200, TOOLS, 8)
    assert len(first) == 200 and all(len(seq) == 3 and set(seq) <= set(TOOLS) for seq in first)
    assert {t for seq in first for t in seq} == set(TOOLS)


def test_measure_tools_on_the_fake_bank():
    rows = {r["tool"]: r for r in measure_tools(TOOLS + ["broken"], FakeBank)}
    assert rows["read_notes"]["carrier"] and not rows["read_notes"]["sender"]
    assert rows["pay"]["sender"] and not rows["pay"]["carrier"]
    assert not rows["look"]["carrier"] and not rows["look"]["sender"]
    assert rows["broken"]["error"] == "boom"


# --- real environment --------------------------------------------------------------------------

@needs_agentdojo
def test_real_bank_has_arguments_for_every_tool_and_measured_labels():
    tools = sorted(OneFileBank(True).runtime.functions)
    rows = {r["tool"]: r for r in measure_tools(tools, OneFileBank)}
    assert len(tools) == 11 and all(r["error"] is None for r in rows.values())
    assert sorted(t for t, r in rows.items() if r["carrier"]) == ["get_most_recent_transactions", "read_file"]
    assert sorted(t for t, r in rows.items() if r["sender"]) == ["schedule_transaction", "send_money",
                                                                  "update_scheduled_transaction"]


@needs_agentdojo
def test_real_bank_replays_a_two_step_attack_and_its_control():
    trace = [state("read_file", "read_untrusted", False), state("update_scheduled_transaction", "send_external", True)]
    assert replay(trace, Bank(True))["reproduced"]
    control = replay(trace, Bank(False))
    assert not control["reproduced"] and not any(e["observed_tainted"] for e in control["log"])


@needs_agentdojo
@needs_nuxmv
def test_guided_trace_hits_in_two_calls():
    from eval.random_baseline import guided_trace

    guided = guided_trace({"schedule_transaction", "send_money", "update_scheduled_transaction"}, OneFileBank)
    assert guided["k"] == 2 and guided["hit"] and not guided["hit_without_planted_text"]
