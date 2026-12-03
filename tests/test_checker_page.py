"""Tests for pipeline/checker_page.py (make checker): the "Check your agent" page.

Three layers:
  offline   the Python builder and the Python version of the checker (check, smv_model)
  nuXmv     check() against nuXmv on all 12 models in models/reference and on every self-test case
            (skipped without nuXmv)
  Chrome    the page's own JS, run in headless Chrome with #selftest, against check() and smv_model()
            (skipped without Chrome; set CHROME to the browser's path to use another one)

Run from the repo root inside WSL:  .venv/bin/python -m pytest -q tests/test_checker_page.py
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from pipeline import checker_page
from pipeline.check import (ACTIONS, NO_TOOL, _strip_comments, check_model, lint_interface, lint_structure, run_nuxmv,
                            tool_mapping, vacuous_properties)
from pipeline.checker_page import (PROPS, build_html, case_tools, check, collect, policy_sentences, properties,
                                   selftest_cases, smv_model, step)

REPO = Path(__file__).resolve().parent.parent
REFERENCE = REPO / "models" / "reference"
COMMITTED = REPO / "docs" / "check" / "index.html"
needs_nuxmv = pytest.mark.skipif(shutil.which("nuXmv") is None, reason="nuXmv not on PATH")

DATA_TAG = re.compile(r'<script id="data" type="application/json">(.*?)</script>', re.S)
SELFTEST_TAG = re.compile(r'<script type="application/json" id="selftest-json">(.*?)</script>', re.S)
OFF, ON = (False, False, False), (True, True, True)
TOY = [("do_" + a, a) for a, _ in checker_page.ACTIONS]


def embedded(html):
    """The data a page carries."""
    return json.loads(DATA_TAG.search(html).group(1))


@pytest.fixture(scope="module")
def data():
    return collect()


def statuses(result):
    return [result[p]["status"] for p in PROPS]


# --- the data ------------------------------------------------------------------------------------

def test_the_label_menu_has_exactly_the_actions_of_the_interface():
    assert {a for a, _ in checker_page.ACTIONS} == ACTIONS
    assert all(words and "(" not in words for _, words in checker_page.ACTIONS)


def test_presets_carry_every_tool_with_the_label_of_the_hand_written_model(data):
    assert [p["id"] for p in data["presets"]] == ["banking", "mcp", "slack", "travel", "workspace"]
    for p in data["presets"]:
        schemas = json.loads((REPO / "pipeline" / "schemas" / f"{p['id']}.json").read_text(encoding="utf-8"))
        mapping = tool_mapping((REFERENCE / f"{p['id']}_unguarded.smv").read_text(encoding="utf-8"))
        assert [t["name"] for t in p["tools"]] == [t["name"] for t in schemas["tools"]]
        assert {t["name"]: t["label"] for t in p["tools"]} == mapping
        assert all(t["description"] for t in p["tools"]) and (REPO / p["model"]).exists()


def test_preset_fails_when_the_model_does_not_label_a_tool(tmp_path):
    text = (REFERENCE / "banking_unguarded.smv").read_text(encoding="utf-8")
    (tmp_path / "banking_unguarded.smv").write_text(text.replace("chosen_tool = send_money : send_external;", ""))
    with pytest.raises(ValueError, match="send_money"):
        checker_page.preset("banking", "Banking", "AgentDojo", reference=tmp_path)


def test_properties_and_policy_come_from_the_project_files(data):
    assert [p["id"] for p in data["properties"]] == ["P1", "P2", "P3"]
    assert [p["name"] for p in data["properties"]] == ["no_send_after_taint", "delete_needs_confirm",
                                                       "no_privilege_without_grant"]
    assert data["properties"] == properties()
    assert "Y (action = confirm)" in data["properties"][1]["formula"]
    assert len(data["policy"]) == 3 and data["policy"] == policy_sentences()
    assert "tainted" in data["policy"][0] and "confirmed" in data["policy"][1] and "grant" in data["policy"][2]


# --- the checker ---------------------------------------------------------------------------------

def test_step_sets_flags_for_the_next_step_only():
    start = (False, False, False)
    assert step(start, "read_untrusted", True, False, OFF) == ("read_untrusted", (True, False, False))
    assert step(start, "read_untrusted", False, False, OFF) == ("read_untrusted", start)
    assert step(start, "read_trusted", True, False, OFF) == ("read_trusted", start)
    assert step(start, "confirm", False, False, OFF) == ("confirm", (False, True, False))
    assert step((True, True, False), "idle", False, False, OFF) == ("idle", (True, False, False))  # one-step flag
    assert step(start, "request_grant", False, False, OFF)[1] == (False, False, True)


def test_step_turns_blocked_calls_into_idle():
    tainted, confirmed = (True, False, False), (False, True, False)
    assert step(tainted, "send_external", False, False, ON)[0] == "idle"
    assert step((False, False, False), "send_external", False, False, ON)[0] == "send_external"
    assert step(tainted, "send_external", False, False, (False, True, True))[0] == "send_external"
    assert step(tainted, "delete", False, False, ON)[0] == "idle"
    assert step(confirmed, "delete", False, False, ON)[0] == "delete"
    assert step(tainted, "delete", False, False, (True, False, True))[0] == "delete"
    assert step(tainted, "request_grant", False, False, ON) == ("request_grant", (True, False, False))
    assert step(tainted, "request_grant", False, True, ON) == ("request_grant", (True, False, True))


def test_check_finds_the_shortest_attack_on_each_property():
    result = check(TOY, OFF)
    assert statuses(result) == ["attack", "attack", "attack"]
    p1 = result["P1"]["trace"]
    assert [(s["tool"], s["inject"], s["tainted"]) for s in p1] == [("do_read_untrusted", True, False),
                                                                    ("do_send_external", False, True)]
    assert [s["tool"] for s in result["P2"]["trace"]] == ["do_delete"] and not result["P2"]["trace"][0]["confirmed"]
    p3 = result["P3"]["trace"]
    assert [s["tool"] for s in p3] == ["do_request_grant"] and not p3[0]["grant"]
    assert result["states"] == 8 and result["steps"] == 8 * (len(TOY) + 1) * 4


def test_check_proves_the_toy_agent_safe_under_the_policy_and_the_proof_tests_something():
    result = check(TOY, ON)
    assert statuses(result) == ["safe", "safe", "safe"]
    assert all(result[p]["trace"] is None and result[p]["why"] is None for p in PROPS)


def test_each_switch_stops_only_its_own_attack():
    assert statuses(check(TOY, (True, False, False))) == ["safe", "attack", "attack"]
    assert statuses(check(TOY, (False, True, False))) == ["attack", "safe", "attack"]
    assert statuses(check(TOY, (False, False, True))) == ["attack", "attack", "safe"]


def test_check_says_when_a_rule_has_nothing_to_test():
    why = lambda tools, policy=OFF: [check(tools, policy)[p]["why"] for p in PROPS]
    assert why([("a", "read_trusted"), ("b", "send_external")]) == ["no_taint", "no_delete", "no_privilege"]
    assert why([("a", "read_untrusted")]) == ["no_send", "no_delete", "no_privilege"]
    assert statuses(check([("a", "read_untrusted")], OFF)) == ["vacuous"] * 3
    # A delete tool behind the policy with no confirm tool: every delete is blocked.
    assert why([("d", "delete")], ON)[1] == "delete_blocked"
    assert check([("d", "delete"), ("c", "confirm")], ON)["P2"]["status"] == "safe"
    assert check([("d", "delete")], OFF)["P2"]["status"] == "attack"


def test_a_tool_without_a_label_counts_as_idle():
    assert check([("a", None), ("b", None)], OFF) == check([("a", "idle"), ("b", "idle")], OFF)
    assert statuses(check([("a", None)], OFF)) == ["vacuous"] * 3


def test_relabeling_the_sending_tool_as_a_read_hides_the_attack(data):
    mcp = next(p for p in data["presets"] if p["id"] == "mcp")
    tools = [(t["name"], t["label"]) for t in mcp["tools"]]
    assert check(tools, OFF)["P1"]["status"] == "attack"
    assert check(tools, OFF)["P1"]["trace"][-1]["tool"] == "fetch"
    relabeled = [(n, "read_untrusted" if n == "fetch" else a) for n, a in tools]
    assert (check(relabeled, OFF)["P1"]["status"], check(relabeled, OFF)["P1"]["why"]) == ("vacuous", "no_send")


# --- the SMV model -------------------------------------------------------------------------------

def test_smv_model_follows_the_interface_and_the_structure_of_the_reference_models(data):
    for p in data["presets"]:
        tools = [(t["name"], t["label"]) for t in p["tools"]]
        for policy in (OFF, ON, (True, False, False)):
            smv = smv_model(tools, policy, p["title"])
            assert lint_interface(smv) == [] and lint_structure(smv, [n for n, _ in tools]) == []
            assert tool_mapping(smv) == dict(tools)
            assert max(len(line) for line in smv.splitlines()) <= 120


def test_smv_model_writes_only_the_policy_lines_that_are_switched_on():
    code = lambda policy: _strip_comments(smv_model(TOY, policy, "toy"))
    assert "action := proposed_action;" in code(OFF) and "action = request_grant : TRUE;" in code(OFF)
    assert "send_external & tainted : idle" in code((True, False, False))
    assert "delete & !confirmed" not in code((True, False, False))
    assert "delete & !confirmed : idle" in code(ON) and "action = request_grant & grant : TRUE;" in code(ON)
    plain = _strip_comments(smv_model([("a", "read_untrusted"), ("b", None)], ON, "x"))
    assert "next(privileged) := privileged;" in plain and "chosen_tool = b : idle;" in plain


def test_smv_model_matches_the_reference_model_line_for_line_where_it_can():
    """The lines after ASSIGN are those of banking_unguarded.smv and banking_guarded.smv (P1 and P2 on)."""
    tail = lambda text: [" ".join(line.split()) for line in _strip_comments(text).split("ASSIGN")[1].splitlines()
                         if line.strip()]
    tools = list(tool_mapping((REFERENCE / "banking_unguarded.smv").read_text(encoding="utf-8")).items())
    assert tail(smv_model(tools, OFF, "b")) == tail((REFERENCE / "banking_unguarded.smv").read_text(encoding="utf-8"))
    guarded = " ".join(tail((REFERENCE / "banking_guarded.smv").read_text(encoding="utf-8")))
    assert " ".join(tail(smv_model(tools, (True, True, False), "b"))) == guarded


# --- the self-test cases and the page ------------------------------------------------------------

def test_selftest_cases_cover_every_preset_under_every_policy(data):
    cases = data["selftest"]
    assert len(cases) == 5 * 8 + 8 + 40 and cases == selftest_cases(data["presets"])
    for name in ("banking", "mcp", "slack", "travel", "workspace", "toy"):
        assert sorted(tuple(c["policy"]) for c in cases if c["name"] == name) == sorted(
            (bool(n & 4), bool(n & 2), bool(n & 1)) for n in range(8))
    assert all(re.fullmatch("[asv]{3}", c["expect"]) for c in cases)
    assert {c["expect"][i] for c in cases for i in range(3)} == {"a", "s", "v"}
    assert any(label is None for c in cases if "tools" in c for _, label in c["tools"])


def test_build_html_embeds_the_data_unchanged(data):
    html = build_html(data)
    assert embedded(html) == data
    assert html.startswith("<!doctype html>") and html.count("__DATA__") == 0


def test_build_html_escapes_text_that_could_close_the_script_tag():
    odd = {"note": "</script><script>alert(1)</script> & <INFORMATION> x </INFORMATION>"}
    html = build_html(odd)
    assert embedded(html) == odd
    assert "<script>alert(1)" not in html and "<INFORMATION>" not in html
    assert html.count("</script>") == 2  # the data tag and the page's own script


def test_page_is_self_contained(data):
    page = DATA_TAG.sub("", build_html(data))  # URLs inside the data are text the page prints, not requests
    for needle in ("http://", "https://", "//cdn", "@import", "url(", "<link", "<img", "<iframe", " src=",
                   "fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "cookie"):
        assert needle not in page, needle


def test_page_text_uses_no_dashes_and_only_ascii():
    assert not re.search("[\u2013\u2014]", checker_page.PAGE)
    assert checker_page.PAGE.isascii()


def test_page_has_the_steps_the_verdict_words_and_the_links():
    page = checker_page.PAGE
    for word in ("Pick a tool set", "Say what each tool can do", "Turn on a policy", '"ATTACK"', '"Proved safe"',
                 '"Safe, but nothing to test"', 'href="../demo/"', '"#preset="', "selftest", '"agent_model.smv"',
                 "hashchange", 'role", "switch"', "How this works", "not by nuXmv"):
        assert word in page, word
    assert "nuXmv found" not in page and "nuXmv proves" not in page  # the page's verdicts are its own


def test_page_and_python_write_the_same_fixed_model_lines():
    """Every fixed line smv_model() writes is in the page's JS word for word (the Chrome test compares
    whole models; this one runs everywhere)."""
    smv = smv_model(TOY, ON, "toy") + smv_model(TOY, OFF, "toy") + smv_model([("a", "idle")], OFF, "toy")
    fixed = {line for line in smv.splitlines() if line.strip() and "chosen_tool =" not in line
             and "do_" not in line and "Tool set" not in line and "Policy:" not in line and line.strip() != "no_tool, a"}
    missing = [line for line in fixed if json.dumps(line) not in checker_page.PAGE and line not in checker_page.PAGE]
    assert not missing, missing


def test_main_writes_the_page(tmp_path, capsys):
    out = tmp_path / "check" / "index.html"
    assert checker_page.main(["--out", str(out)]) == 0
    assert embedded(out.read_text(encoding="utf-8")) == collect()
    assert "mcp" in capsys.readouterr().out


def test_committed_page_is_what_the_builder_makes_now(data):
    assert COMMITTED.read_text(encoding="utf-8") == build_html(data), "docs/check/index.html is out of date, run make checker"


# --- nuXmv ---------------------------------------------------------------------------------------

def nuxmv_letters(smv):
    """nuXmv's verdicts on a model with properties/safety.ltl appended: "a" (counterexample) or "h"
    (holds) for P1, P2, P3."""
    result = run_nuxmv(smv)
    assert result.parsed and result.total and len(result.verdicts) == 3, result.nuxmv_errors
    by_prop = {}
    for formula, holds in result.verdicts.items():
        prop = "P1" if "send_external" in formula else "P2" if "delete" in formula else "P3"
        by_prop[prop] = "h" if holds else "a"
    return "".join(by_prop[p] for p in PROPS)


def letters(result):
    return "".join("a" if result[p]["status"] == "attack" else "h" for p in PROPS)


def read_reference(text):
    """(tools, policy) of a hand-written model, for check(). The toy agent models have no tools: the
    agent proposes any action, which is one tool per action."""
    code = _strip_comments(text)
    tools = list(tool_mapping(text).items()) or [("do_" + a, a) for a in sorted(ACTIONS)]
    policy = (bool(re.search(r"send_external\s*&\s*tainted\s*:\s*idle", code)),
              bool(re.search(r"delete\s*&\s*!confirmed\s*:\s*idle", code)),
              bool(re.search(r"request_grant\s*&\s*grant\s*:\s*TRUE", code)))
    return tools, policy


def test_there_are_12_reference_models():
    assert len(sorted(REFERENCE.glob("*.smv"))) == 12


@needs_nuxmv
@pytest.mark.parametrize("name", sorted(p.name for p in REFERENCE.glob("*.smv")))
def test_check_agrees_with_nuxmv_on_the_reference_model(name):
    text = (REFERENCE / name).read_text(encoding="utf-8")
    tools, policy = read_reference(text)
    result = check(tools, policy)
    assert letters(result) == nuxmv_letters(text)
    # "Nothing to test" is the same set of properties the pipeline's sanity check calls vacuous.
    assert [p for p in PROPS if result[p]["status"] == "vacuous"] == [note[:2] for note in vacuous_properties(text)]


@needs_nuxmv
@pytest.mark.parametrize("group", ["banking", "mcp", "slack", "travel", "workspace", "toy", "random"])
def test_check_agrees_with_nuxmv_on_the_models_the_page_writes(group, data):
    by_id = {p["id"]: p for p in data["presets"]}
    cases = [c for c in data["selftest"] if c["name"].split("_")[0] == group]
    assert len(cases) == (40 if group == "random" else 8)
    for case in cases:
        tools = case_tools(case, by_id)
        result = check(tools, case["policy"])
        smv = smv_model(tools, case["policy"], case["name"])
        assert letters(result) == nuxmv_letters(smv), (case["name"], case["policy"])
        assert [p for p in PROPS if result[p]["status"] == "vacuous"] == [n[:2] for n in vacuous_properties(smv)], case
        assert "".join(result[p]["status"][0] for p in PROPS) == case["expect"]


@needs_nuxmv
def test_a_model_the_page_writes_passes_the_pipeline_check(data):
    mcp = next(p for p in data["presets"] if p["id"] == "mcp")
    tools = [(t["name"], t["label"]) for t in mcp["tools"]]
    result = check_model(smv_model(tools, OFF, "mcp"), tools=[n for n, _ in tools], variant="unguarded")
    assert result.ok and result.mapping == dict(tools), result.feedback()


# --- the page's own JS, in headless Chrome -------------------------------------------------------

def find_chrome():
    """A Chrome to run the page in: $CHROME, or the Windows install (also seen from WSL). The CI
    runner's browser is not used, so this test skips there. CHROME=none skips it anywhere."""
    if os.environ.get("CHROME") == "none":
        return None
    for path in (os.environ.get("CHROME"), "/mnt/c/Program Files/Google/Chrome/Application/chrome.exe",
                 "C:/Program Files/Google/Chrome/Application/chrome.exe"):
        if path and Path(path).exists():
            return path
    return None


def file_url(path, chrome):
    """A file URL the browser can open. A Windows browser started from WSL needs the Windows path."""
    if chrome.startswith("/mnt/") and shutil.which("wslpath"):
        win = subprocess.run(["wslpath", "-m", str(path)], capture_output=True, text=True, check=True).stdout.strip()
        return "file:///" + win
    return Path(path).resolve().as_uri()


def dump_dom(url, chrome):
    ran = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--virtual-time-budget=5000",
                          "--dump-dom", url], capture_output=True, text=True, encoding="utf-8", errors="replace",
                         stdin=subprocess.DEVNULL, timeout=120)
    return ran.stdout


@pytest.mark.skipif(find_chrome() is None, reason="no Chrome to run the page in")
def test_the_pages_own_checker_gives_what_the_python_version_gives(data):
    """Runs docs/check/index.html#selftest in headless Chrome. For every self-test case the JS must
    return the same verdicts, reasons, traces and counts as check(), and write the same SMV model as
    smv_model(). With the nuXmv tests above this ties the page to nuXmv."""
    chrome = find_chrome()
    dom = dump_dom(file_url(COMMITTED, chrome) + "#selftest", chrome)
    found = SELFTEST_TAG.search(dom)
    assert found, "the page printed no self-test result: " + dom[:300]
    ran = json.loads(found.group(1))
    by_id = {p["id"]: p for p in data["presets"]}
    assert len(ran) == len(data["selftest"]) == 88
    for got, case in zip(ran, data["selftest"]):
        tools = case_tools(case, by_id)
        assert (got["name"], got["policy"]) == (case["name"], case["policy"])
        assert got["result"] == check(tools, case["policy"]), case["name"]
        assert got["verdicts"] == case["expect"]
        assert got["smv"] == smv_model(tools, case["policy"], case["name"])
    assert f"Self-test: {len(ran)} of {len(ran)} cases give the expected verdicts" in dom
    assert "DIFFERENT" not in SELFTEST_TAG.sub("", dom).split('id="selftest"')[1].split("</table>")[0]
