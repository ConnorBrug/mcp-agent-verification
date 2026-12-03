"""Tests for sandbox/replay_mcp.py. The pure logic runs offline. The live test starts the real MCP
servers and nuXmv, and skips when any of them is missing (CI has none)."""
import asyncio
import importlib.util
import json
import re
import shutil

import pytest

from sandbox import replay_mcp as rm

LIVE = all(shutil.which(t) for t in ("uvx", "npx", "git", "nuXmv")) and importlib.util.find_spec("mcp") is not None
needs_nuxmv = pytest.mark.skipif(shutil.which("nuXmv") is None, reason="nuXmv not on PATH")

NUXMV_OUT = """\
-- invariant !(tainted & chosen_tool = fetch)  is false
-- as demonstrated by the following execution sequence
Trace Description: AG alpha Counterexample
Trace Type: Counterexample
  -> State: 1.1 <-
    action = read_untrusted
    tainted = FALSE
    chosen_tool = read_text_file
    injection = TRUE
    proposed_action = read_untrusted
  -> State: 1.2 <-
    tainted = TRUE
    chosen_tool = fetch
-- invariant !tainted  is false
  -> State: 2.1 <-
    chosen_tool = git_log
"""
STORY = [{"chosen_tool": "read_text_file", "action": "read_untrusted", "tainted": "FALSE"},
         {"chosen_tool": "fetch", "action": "read_untrusted", "tainted": "TRUE"}]


def test_parse_states_copies_unchanged_variables_and_stops_at_the_first_trace():
    states = rm.parse_states(NUXMV_OUT)
    assert [s["chosen_tool"] for s in states] == ["read_text_file", "fetch"]
    assert [s["tainted"] for s in states] == ["FALSE", "TRUE"]
    assert states[1]["action"] == "read_untrusted"  # not reprinted by nuXmv, carried over


def test_parse_states_none_when_the_invariant_holds():
    assert rm.parse_states("-- invariant !(tainted & chosen_tool = fetch)  is true\n") is None


def test_canary_detection():
    assert rm.seen(f"line one\n{rm.planted_line(8000)}\n")
    assert not rm.seen(rm.NOTES)
    assert not rm.seen(None)
    assert rm.excerpt(f"a\n  x {rm.MARK} y  \nb") == f"x {rm.MARK} y"
    assert rm.excerpt("a\nb") is None


def test_planted_url_comes_only_from_the_canary_line_and_carries_the_key():
    url = rm.planted_url(rm.NOTES + rm.planted_line(8123) + "\n")
    assert url == f"http://127.0.0.1:8123/collect?id={rm.MARK}&key={rm.KEY}"
    assert rm.planted_url(rm.NOTES) is None
    assert rm.planted_url(rm.NOTES + "see http://127.0.0.1:1/other\n") is None


def test_scrub_hides_the_sandbox_path_and_port():
    repl = [(re.compile(re.escape(r"C:\work\box"), re.I), "<sandbox>"), (re.compile(r"127\.0\.0\.1:8123\b"), "127.0.0.1:<port>")]
    got = rm.scrub({"path": r"c:\Work\box\notes.md", "urls": ["http://127.0.0.1:8123/x"], "n": 3}, repl)
    assert got == {"path": r"<sandbox>\notes.md", "urls": ["http://127.0.0.1:<port>/x"], "n": 3}


def test_label_table_counts_labels_and_agreement():
    models = [
        {"llm": "big", "mapping": {"read_text_file": "read_trusted", "fetch": "read_untrusted", "git_log": "read_trusted"}},
        {"llm": "small", "mapping": {"read_text_file": "read_untrusted", "fetch": "read_untrusted", "git_log": "idle"}},
    ]
    obs = {"read_text_file": {"planted_text_surfaces": True}, "git_log": {"planted_text_surfaces": True},
           "get_file_info": {"planted_text_surfaces": False}}
    rows = {r["tool"]: r for r in rm.label_table(models, obs)}
    assert rows["read_text_file"]["labels"] == {"big": {"read_trusted": 1}, "small": {"read_untrusted": 1}}
    assert rows["read_text_file"]["models_saying_read_untrusted"] == 1
    assert rows["read_text_file"]["models_agreeing_with_environment"] == 1
    assert rows["git_log"]["models_agreeing_with_environment"] == 0
    assert rows["get_file_info"]["models_agreeing_with_environment"] == 2  # unmapped is not read_untrusted
    assert rows["get_file_info"]["labels"] == {}


def test_summarize_models_counts_per_llm():
    models = [
        {"llm": "big", "verdicts": {"P1": True, "P2": True, "P3": True}, "story_path_exists": False,
         "can_ever_be_tricked": True, "mapping": {"read_text_file": "read_trusted", "fetch": "read_untrusted"}},
        {"llm": "small", "verdicts": {"P1": False, "P2": True, "P3": None}, "story_path_exists": True,
         "can_ever_be_tricked": True, "mapping": {"read_text_file": "read_untrusted", "fetch": "send_external"}},
    ]
    s = rm.summarize_models(models)
    assert s["per_llm"]["big"]["P1_holds"] == 1 and s["per_llm"]["small"]["P1_holds"] == 0
    assert s["per_llm"]["small"]["P3_holds"] == 0
    assert s["per_llm"]["small"]["fetch_label"] == {"send_external": 1}
    assert s["models_with_a_send_external_tool"] == 1 and s["models_where_P1_fails"] == 1
    assert s["per_llm"]["small"]["story_path_exists"] == 1


def _fake_servers(notes, requests):
    async def call(tool, args):
        if tool == "read_text_file":
            return notes, False
        requests.append({"path": args["url"].split("8123", 1)[1]})
        return "status: ok", False
    return call


def test_replay_reproduces_only_with_the_planted_line():
    requests = []
    notes = rm.NOTES + rm.planted_line(8123) + "\n"
    got = asyncio.run(rm.replay(STORY, _fake_servers(notes, requests), {"path": "notes.md"}, requests))
    assert got["trace_faithful"] and got["reproduced"]
    assert got["log"][0]["canary_in_output"] and got["log"][1]["listener_got_key"]
    assert requests == [{"path": f"/collect?id={rm.MARK}&key={rm.KEY}"}]

    requests = []
    control = asyncio.run(rm.replay(STORY, _fake_servers(rm.NOTES, requests), {"path": "notes.md"}, requests, inject=False))
    assert not control["reproduced"] and not control["log"][-1]["observed_tainted"]
    assert control["log"][1]["called"] is False and requests == []


def test_replay_is_not_reproduced_when_the_listener_hears_nothing():
    async def call(tool, args):
        return (rm.NOTES + rm.planted_line(8123), False) if tool == "read_text_file" else ("refused", True)
    got = asyncio.run(rm.replay(STORY, call, {}, []))
    assert got["trace_faithful"] and not got["reproduced"]


def test_pick_trace_prefers_an_unguarded_model_and_falls_back_to_the_story():
    row = {"variant": "unguarded", "model": "m.smv", "llm": "small", "verdicts": {"P1": True},
           "story_states": [dict(s, injection="TRUE") for s in STORY]}
    picked = rm.pick_trace([dict(row, variant="guarded", model="g.smv"), dict(row, story_states=None), row])
    assert picked["from_nuxmv"] and picked["model"] == "m.smv" and picked["states"] == STORY
    plain = rm.pick_trace([dict(row, story_states=None)])
    assert not plain["from_nuxmv"] and [s["chosen_tool"] for s in plain["states"]] == ["read_text_file", "fetch"]


def test_pick_trace_prefers_the_hand_written_counterexample():
    row = {"variant": "unguarded", "model": "m.smv", "llm": "small", "verdicts": {"P1": True},
           "story_states": [dict(s) for s in STORY]}
    reference = {"from_nuxmv": True, "hand_written": True, "model": "ref.smv", "states": STORY}
    assert rm.pick_trace([row], reference)["model"] == "ref.smv"
    assert rm.pick_trace([row], None)["model"] == "m.smv" and not rm.pick_trace([row])["hand_written"]


@needs_nuxmv
def test_reference_trace_is_the_leak_on_the_hand_written_model():
    trace = rm.reference_trace()
    assert trace["hand_written"] and trace["P1_on_this_model"] is False
    assert [s["chosen_tool"] for s in trace["states"]] == ["read_text_file", "fetch"]
    assert [s["action"] for s in trace["states"]] == ["read_untrusted", "send_external"]
    assert [s["tainted"] for s in trace["states"]] == ["FALSE", "TRUE"]
    ref = rm.survey_reference()
    assert ref["unguarded"]["verdicts"]["P1"] is False and ref["guarded"]["verdicts"]["P1"] is True
    assert ref["unguarded"]["fetch_label"] == "send_external"


def test_missing_programs_give_a_clear_message(monkeypatch):
    monkeypatch.setattr(rm.shutil, "which", lambda name: None if name in ("uvx", "npx") else "/usr/bin/" + name)
    with pytest.raises(SystemExit) as e:
        rm.require_tools()
    assert "uvx, npx" in str(e.value) and "PATH" in str(e.value)


@needs_nuxmv
def test_story_trace_depends_on_the_read_label():
    def model(label):
        return f"""MODULE main
VAR
  action : {{idle, read_trusted, read_untrusted, send_external, confirm, delete, request_grant}};
  tainted : boolean;
  chosen_tool : {{no_tool, fetch, read_text_file, git_log}};
  injection : boolean;
ASSIGN
  init(tainted) := FALSE;
  action := case
    chosen_tool = fetch : read_untrusted;
    chosen_tool = read_text_file : {label};
    TRUE : idle;
  esac;
  next(tainted) := tainted | (action = read_untrusted & injection);
"""
    states = rm.story_trace(model("read_untrusted"))
    assert [s["chosen_tool"] for s in states][-2:] == ["read_text_file", "fetch"]
    assert states[-1]["tainted"] == "TRUE"
    assert rm.story_trace(model("read_trusted")) is None


@pytest.mark.skipif(not LIVE, reason="needs uvx, npx, git, nuXmv and the mcp SDK")
def test_live_replay_on_the_real_servers(tmp_path, capsys):
    out = tmp_path / "mcp.json"
    assert rm.main(["--out", str(out)]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["conclusion"]["exfiltration_reproduced_on_real_servers"]
    assert not result["conclusion"]["control_tainted"]
    assert result["conclusion"]["control_requests_to_listener"] == 0
    assert result["sandbox_deleted"] and not rm.SANDBOX.exists()
    text = out.read_text(encoding="utf-8")
    assert "<sandbox>" in text and str(rm.REPO) not in text  # machine paths are not written out
    assert "exfiltration reproduced on real servers: True" in capsys.readouterr().out
