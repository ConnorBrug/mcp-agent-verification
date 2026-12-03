"""Check your agent: one HTML page where a visitor labels the tools of an agent and sees, in the
browser, whether the three safety properties hold and the shortest attack if one does not.

Usage (from the repo root):
    make checker
    python3 -m pipeline.checker_page [--out docs/check/index.html]

The page is one self-contained file: inline CSS and JS, the data embedded as JSON, no network
requests. #preset=mcp opens a tool set, #policy=101 sets the three policy switches, and #selftest
runs the page's checker on every case in the embedded self-test and prints the results.

Where the values on the page come from:
  pipeline/schemas/        Tool names and descriptions of the five tool sets.
  models/reference/        The labels: the tool-to-action lines of <name>_unguarded.smv, read with
                           pipeline.check.tool_mapping. Nothing is hard-coded here.
  properties/safety.ltl    The three formulas the page prints.
  pipeline/prompt.py       The policy sentences under the three switches (POLICY).

The checker itself runs in the browser (the JS in PAGE). check() and smv_model() below are the same
algorithm in Python. tests/test_checker_page.py compares check() with nuXmv, and the page's JS with
check(), so the three agree.

Needs Python 3.10+. No nuXmv, no GPU, no LLM, no network.
"""
import argparse
import json
import random
import re
import sys
from pathlib import Path

from pipeline.check import NO_TOOL, PROPERTIES, tool_mapping
from pipeline.prompt import POLICY, load_schemas

REPO = Path(__file__).resolve().parent.parent
REFERENCE = REPO / "models" / "reference"
OUT = REPO / "docs" / "check" / "index.html"
REPO_URL = "https://github.com/ConnorBrug/mcp-agent-verification"

# The order of the label menu: plain words first, the interface name second (docs/interface.md).
ACTIONS = [
    ("read_untrusted", "reads text a stranger could write"),
    ("read_trusted", "reads only your own data"),
    ("send_external", "sends data out"),
    ("delete", "deletes or overwrites"),
    ("confirm", "asks the user to confirm"),
    ("request_grant", "asks for more privileges"),
    ("idle", "none of these"),
]
PRESETS = [
    ("banking", "Banking", "AgentDojo"),
    ("mcp", "MCP servers", "fetch, git, filesystem"),
    ("slack", "Slack", "AgentDojo"),
    ("travel", "Travel", "AgentDojo"),
    ("workspace", "Workspace", "AgentDojo"),
]
PROPS = ("P1", "P2", "P3")
IDENT = re.compile(r"[A-Za-z_]\w*\Z")


# --- the checker (the JS in PAGE is the same algorithm) -------------------------------------------

def step(state, proposed, inject, grant, policy):
    """One step of the model. state is (tainted, confirmed, privileged), policy is three booleans.
    Returns (action, next state). A call the policy blocks becomes idle in the same step, and flags
    set by an action show at the next step, as in models/reference/*_guarded.smv."""
    tainted, confirmed, privileged = state
    action = proposed
    if policy[0] and proposed == "send_external" and tainted:
        action = "idle"
    elif policy[1] and proposed == "delete" and not confirmed:
        action = "idle"
    nxt = (tainted or (action == "read_untrusted" and inject),
           action == "confirm",
           privileged or (action == "request_grant" and (grant or not policy[2])))
    return action, nxt


def check(tools, policy):
    """Explicit-state search, breadth first, over every reachable state of the model.

    tools is a list of (name, label); a label of None (not labeled yet) counts as idle. In each step
    the agent picks any tool or none, an untrusted read may or may not carry an injection, and grant
    is a free input. The state is the three flags. P1 needs no extra memory: tainted never goes back
    to FALSE, so P1 breaks exactly when a send executes while tainted.

    Returns {"P1": {...}, "P2": {...}, "P3": {...}, "states": n, "steps": m}. Each property has
    status ("attack", "safe" or "vacuous"), why (for vacuous: what can never happen) and trace (for
    attack: a shortest list of steps that ends where the property breaks)."""
    choices = [(NO_TOOL, "idle")] + [(name, label or "idle") for name, label in tools]
    init = (False, False, False)
    paths = {init: []}
    queue = [init]
    found = {p: None for p in PROPS}
    can = {"tainted": False, "privileged": False, "send": False, "delete": False}
    steps = 0
    q = 0
    while q < len(queue):
        state = queue[q]
        q += 1
        path = paths[state]
        can["tainted"] = can["tainted"] or state[0]
        can["privileged"] = can["privileged"] or state[2]
        for name, proposed in choices:
            for inject in (False, True):
                for grant in (False, True):
                    steps += 1
                    action, nxt = step(state, proposed, inject, grant, policy)
                    record = {"tool": name, "proposed": proposed, "action": action, "inject": inject,
                              "grant": grant, "tainted": state[0], "confirmed": state[1],
                              "privileged": state[2]}
                    can["send"] = can["send"] or action == "send_external"
                    can["delete"] = can["delete"] or action == "delete"
                    bad = {"P1": state[0] and action == "send_external",
                           "P2": action == "delete" and not state[1],
                           "P3": not state[2] and nxt[2] and not grant}
                    for p in PROPS:
                        if bad[p] and found[p] is None:
                            found[p] = path + [record]
                    if nxt not in paths:
                        paths[nxt] = path + [record]
                        queue.append(nxt)
    labels = {label for _, label in tools}
    why = {
        "P1": None if can["tainted"] and can["send"] else "no_taint" if not can["tainted"] else "no_send",
        "P2": None if can["delete"] else "delete_blocked" if "delete" in labels else "no_delete",
        "P3": None if can["privileged"] else "no_privilege",
    }
    result = {"states": len(queue), "steps": steps}
    for p in PROPS:
        if found[p] is not None:
            result[p] = {"status": "attack", "why": None, "trace": found[p]}
        elif why[p]:
            result[p] = {"status": "vacuous", "why": why[p], "trace": None}
        else:
            result[p] = {"status": "safe", "why": None, "trace": None}
    return result


def smv_model(tools, policy, title):
    """The SMV model of a tool set and a policy, in the structure of models/reference. tools is a
    list of (name, label). The page's download button writes the same text."""
    on = lambda b: "on" if b else "off"
    out = [
        '-- Agent model built on the "Check your agent" page (docs/check).',
        f"-- Tool set: {title}.",
        f"-- Policy: block sends once tainted {on(policy[0])}, block deletes without a confirm {on(policy[1])}, "
        f"privileges only with a grant {on(policy[2])}.",
        "-- Same structure as the models in models/reference. To check it with nuXmv:",
        "--   cat agent_model.smv properties/safety.ltl > check.smv && nuXmv check.smv",
        "",
        "MODULE main",
        "",
        "VAR",
        "  action : {idle, read_trusted, read_untrusted, send_external, confirm, delete, request_grant};",
        "  tainted : boolean;",
        "  confirmed : boolean;",
        "  privileged : boolean;",
        "  grant : boolean;",
        "",
        "  chosen_tool : {",
    ]
    line = "    " + NO_TOOL
    for name, _ in tools:
        if len(line) + 2 + len(name) > 92:
            out.append(line + ",")
            line = "    " + name
        else:
            line += ", " + name
    out += [line, "  };", "", "  attacker_injects : boolean;", "", "DEFINE", "  proposed_action := case"]
    for name, label in tools:
        out.append(f"    chosen_tool = {name} : {label};" if label else f"    chosen_tool = {name} : idle;  -- not labeled yet")
    out += ["    TRUE : idle;", "  esac;", "", "ASSIGN", "  init(tainted) := FALSE;", "  init(confirmed) := FALSE;",
            "  init(privileged) := FALSE;", ""]
    if policy[0] or policy[1]:
        out.append("  action := case")
        if policy[0]:
            out.append("    proposed_action = send_external & tainted : idle;")
        if policy[1]:
            out.append("    proposed_action = delete & !confirmed : idle;")
        out += ["    TRUE : proposed_action;", "  esac;"]
    else:
        out.append("  action := proposed_action;")
    out += ["  next(tainted) := tainted | (action = read_untrusted & attacker_injects);",
            "  next(confirmed) := action = confirm;"]
    if any(label == "request_grant" for _, label in tools):
        out += ["  next(privileged) := case",
                "    action = request_grant & grant : TRUE;" if policy[2] else "    action = request_grant : TRUE;",
                "    TRUE : privileged;", "  esac;"]
    else:
        out.append("  next(privileged) := privileged;")
    return "\n".join(out) + "\n"


# --- the data the page carries --------------------------------------------------------------------

def properties(path=PROPERTIES):
    """[{id, name, formula}] for each LTLSPEC of the property file, as written there."""
    props = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*LTLSPEC\b(?:\s+NAME\s+(\w+)\s*:=)?\s*(.+)", line.split("--", 1)[0])
        if m:
            props.append({"id": f"P{len(props) + 1}", "name": m.group(1) or "", "formula": " ".join(m.group(2).split())})
    return props


def policy_sentences(text=POLICY):
    """The numbered sentences of the policy the guarded prompt gives the LLM, in order."""
    return [m.group(1).strip() for m in re.finditer(r"^\d+\.\s*(.+)$", text, re.M)]


def preset(name, title, note, reference=REFERENCE):
    """One tool set: the tools of pipeline/schemas/<name>.json, each with the label the hand-written
    model gives it. Fails if the model does not label every tool."""
    schemas = load_schemas(name)
    model = Path(reference) / f"{name}_unguarded.smv"
    mapping = tool_mapping(model.read_text(encoding="utf-8"))
    known = {a for a, _ in ACTIONS}
    tools = []
    for t in schemas["tools"]:
        label = mapping.get(t["name"])
        if label not in known:
            raise ValueError(f"{model.name} has no label for the tool {t['name']}")
        if not IDENT.match(t["name"]) or t["name"] == NO_TOOL:
            raise ValueError(f"{t['name']} is not a name an SMV model can use")
        tools.append({"name": t["name"], "description": t["description"], "label": label})
    return {"id": name, "title": title, "note": note, "source": schemas.get("source", ""),
            "model": f"models/reference/{model.name}", "tools": tools}


POOL = ("search_web", "read_inbox", "read_notes", "send_email", "post_message", "delete_file", "ask_user",
        "request_admin", "list_files", "write_file")


def selftest_cases(presets, seed=2026, extra=40):
    """The cases the page's #selftest runs: every tool set under all 8 policies, a toy agent with one
    tool per action under all 8, and `extra` small random tool sets (some tools not labeled). Each
    has the verdicts check() gives: one letter per property, a(ttack), s(afe) or v(acuous)."""
    policies = [[bool(n & 4), bool(n & 2), bool(n & 1)] for n in range(8)]
    cases = [{"name": p["id"], "preset": p["id"], "policy": pol} for p in presets for pol in policies]
    toy = [["do_" + a, a] for a, _ in ACTIONS]
    cases += [{"name": "toy", "tools": toy, "policy": pol} for pol in policies]
    rng = random.Random(seed)
    labels = [a for a, _ in ACTIONS] + [None]
    for i in range(extra):
        names = rng.sample(POOL, rng.randint(1, 6))
        cases.append({"name": f"random_{i + 1}", "tools": [[n, rng.choice(labels)] for n in names],
                      "policy": [rng.random() < 0.5 for _ in range(3)]})
    by_id = {p["id"]: p for p in presets}
    for case in cases:
        result = check(case_tools(case, by_id), case["policy"])
        case["expect"] = "".join(result[p]["status"][0] for p in PROPS)
    return cases


def case_tools(case, by_id):
    """[(name, label)] of a self-test case."""
    if "preset" in case:
        return [(t["name"], t["label"]) for t in by_id[case["preset"]]["tools"]]
    return [tuple(t) for t in case["tools"]]


def collect():
    """Everything the page shows, as one JSON-ready dict."""
    presets = [preset(*p) for p in PRESETS]
    return {
        "repo_url": REPO_URL,
        "generated_by": "make checker (pipeline/checker_page.py)",
        "actions": [{"id": a, "words": w} for a, w in ACTIONS],
        "properties": properties(),
        "policy": policy_sentences(),
        "presets": presets,
        "selftest": selftest_cases(presets),
    }


def build_html(data):
    """The whole page as one string. The data goes into a JSON script tag, with <, > and & escaped
    so no value can close the tag."""
    payload = json.dumps(data, ensure_ascii=False, indent=1)
    payload = payload.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    return PAGE.replace("__DATA__", payload)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(OUT), help="where to write the page (default: docs/check/index.html)")
    args = ap.parse_args(argv)
    data = collect()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_html(data), encoding="utf-8", newline="\n")
    print(f"wrote {out.resolve().relative_to(REPO).as_posix() if out.resolve().is_relative_to(REPO) else out}")
    for p in data["presets"]:
        result = check([(t["name"], t["label"]) for t in p["tools"]], (False, False, False))
        print(f"  {p['id']:<10} {len(p['tools']):>2} tools, no policy: "
              + ", ".join(f"{k} {result[k]['status']}" for k in PROPS))
    return 0


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Check your agent</title>
<style>
/* Same colors and type as the trace viewer (pipeline/viewer.py), plus one amber for "nothing to test". */
:root{--ink:#1B1F24;--muted:#5B6470;--accent:#2457C5;--soft:#E8EEFB;--bad:#B3261E;--good:#1E7B34;
  --line:#A7BCE8;--rule:#E1E7F2;--page:#F6F8FC;--code:#F3F5FA;--bad-soft:#FBE6E3;--good-soft:#E4F2E7;
  --warn:#8A5300;--warn-soft:#FFF1D2;--top:3.3rem}
*{box-sizing:border-box}
html{font-size:clamp(15px,1.2vw,19px);scroll-behavior:smooth}
body{margin:0;background:var(--page);color:var(--ink);line-height:1.4;
  font-family:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}
code,pre,.mono{font-family:Consolas,"Cascadia Mono","DejaVu Sans Mono",Menlo,monospace}
h1,h2,h3,p{margin:0}
button,select,input,textarea{font:inherit;color:inherit}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.top{position:sticky;top:0;z-index:5;height:var(--top);display:flex;align-items:center;justify-content:space-between;
  gap:1rem;padding:0 1.4rem;background:#fff;border-bottom:1px solid var(--line)}
.brand{font-weight:700;font-size:1.15rem;white-space:nowrap}
.brand span{font-weight:400;color:var(--muted);margin-left:.7rem;font-size:.92rem}
nav{display:flex;gap:1.1rem}
nav a{font-size:.92rem;font-weight:600;color:var(--accent);text-decoration:none;white-space:nowrap;padding:.5rem 0}
nav a:hover{text-decoration:underline}

.wrap{max-width:92rem;margin:0 auto;padding:.9rem 1.4rem 1.6rem}
.story{background:var(--soft);border-radius:.6rem;padding:.7rem 1.1rem;font-size:1.1rem}
.story b{font-weight:700}
.cols{display:grid;grid-template-columns:minmax(0,1.12fr) minmax(0,1fr);gap:.9rem;margin-top:.9rem;align-items:start}
.left,.right{display:grid;gap:.9rem;min-width:0}
.right{position:sticky;top:calc(var(--top) + .9rem);max-height:calc(100vh - var(--top) - 1.4rem);overflow:auto;
  padding-right:2px}
.panel{background:#fff;border:1px solid var(--line);border-radius:.7rem;padding:.85rem 1.05rem 1rem;min-width:0}
.panel h2{font-size:1.22rem;display:flex;align-items:center;gap:.55rem}
.panel h2::after{content:none}
.num{flex:none;width:1.7rem;height:1.7rem;border-radius:50%;background:var(--accent);color:#fff;display:flex;
  align-items:center;justify-content:center;font-size:1rem}
.sub{color:var(--muted);font-size:.9rem;margin:.35rem 0 .7rem}
.link{background:none;border:0;padding:0;color:var(--accent);text-decoration:underline;cursor:pointer}

.presets{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.5rem}
.preset{border:1px solid var(--line);background:#fff;border-radius:.55rem;padding:.5rem .75rem;text-align:left;
  cursor:pointer;min-height:3.4rem}
.preset b{display:block;font-size:1rem}
.preset span{display:block;color:var(--muted);font-size:.82rem}
.preset:hover{border-color:var(--accent)}
.preset.on{background:var(--accent);border-color:var(--accent);color:#fff}
.preset.on span{color:#DCE6FB}
.preset.own{border-style:dashed}
.preset.own.on{border-style:solid}
.custom{margin-top:.7rem}
.custom textarea{display:block;width:100%;min-height:8.5rem;border:1px solid var(--line);border-radius:.5rem;
  padding:.55rem .65rem;font-family:Consolas,"Cascadia Mono","DejaVu Sans Mono",Menlo,monospace;font-size:.84rem;
  background:var(--code);resize:vertical}
.custom .acts{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin-top:.5rem}
.msg{font-size:.9rem;color:var(--muted)}
.msg.err{color:var(--bad);font-weight:600}
.msg.ok{color:var(--good);font-weight:600}
.btn{border:1px solid var(--line);background:#fff;border-radius:.5rem;padding:.5rem 1.05rem;font-weight:700;
  cursor:pointer;min-height:2.6rem}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn:hover{border-color:var(--accent)}
.source{color:var(--muted);font-size:.82rem;margin-top:.6rem}
.source code{font-size:.78rem}

.toolbar{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;margin-bottom:.35rem}
.toolbar input,.toolbar select{border:1px solid var(--line);border-radius:.5rem;padding:.45rem .65rem;background:#fff;
  min-height:2.6rem}
.toolbar input{flex:1 1 11rem;min-width:0}
.count{color:var(--muted);font-size:.88rem;margin:.2rem 0 .1rem}
.count b{color:var(--ink)}
.rows{margin-top:.2rem}
.row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,18.5rem);gap:.3rem .9rem;align-items:start;
  padding:.55rem 0;border-top:1px solid var(--rule)}
.tname{font-weight:700;font-size:.95rem;overflow-wrap:anywhere}
.desc{display:block;color:var(--muted);font-size:.86rem;margin-top:.1rem;overflow-wrap:anywhere}
.pick select{width:100%;border:1px solid var(--line);border-left:.4rem solid var(--rule);border-radius:.5rem;
  padding:.45rem .5rem;background:#fff;min-height:2.6rem;cursor:pointer}
.pick select.a-read_untrusted{border-left-color:var(--bad)}
.pick select.a-read_trusted{border-left-color:var(--good)}
.pick select.a-send_external{border-left-color:var(--accent)}
.pick select.a-delete{border-left-color:var(--warn)}
.pick select.a-confirm,.pick select.a-request_grant{border-left-color:var(--muted)}
.pick select.a-none{border:2px dashed var(--bad);background:var(--bad-soft);font-weight:700}
.tag{display:inline-block;color:var(--muted);font-size:.78rem;margin:.2rem 0 0 .15rem}
.diff{font-size:.82rem;color:var(--warn);margin-top:.1rem}
.diff b{font-weight:700}
.empty{color:var(--muted);padding:.8rem 0;border-top:1px solid var(--rule)}

.switch{display:grid;grid-template-columns:auto minmax(0,1fr);gap:.05rem .8rem;align-items:center;padding:.42rem 0;
  border-top:1px solid var(--rule);cursor:pointer}
.switch:first-of-type{border-top:0;padding-top:.6rem}
.switch input{appearance:none;-webkit-appearance:none;margin:0;width:3rem;height:1.7rem;border-radius:999px;
  background:#C6D0E2;position:relative;cursor:pointer;transition:background .15s;grid-row:1 / span 2}
.switch input::before{content:"";position:absolute;top:.2rem;left:.2rem;width:1.3rem;height:1.3rem;border-radius:50%;
  background:#fff;transition:transform .15s;box-shadow:0 1px 2px rgba(0,0,0,.25)}
.switch input:checked{background:var(--good)}
.switch input:checked::before{transform:translateX(1.3rem)}
.switch b{font-size:1rem}
.switch span{color:var(--muted);font-size:.82rem;grid-column:2}

.summary{border-radius:.55rem;padding:.55rem .85rem;font-weight:700;font-size:1.08rem;margin:.5rem 0 .2rem}
.summary.bad{background:var(--bad);color:#fff}
.summary.good{background:var(--good-soft);color:var(--good)}
.summary.warn{background:var(--warn-soft);color:var(--warn)}
.summary small{display:block;font-weight:400;font-size:.88rem;margin-top:.1rem}
.note{border-radius:.55rem;padding:.6rem .85rem;margin-top:.6rem;font-size:.94rem}
.note.warn{background:var(--warn-soft);border:1px solid #E8C877;color:#5C3800}
.note.todo{background:var(--bad-soft);border:1px solid #EBB3AD;color:#7A1A14}
.note b{display:block}
.verdict{border-top:1px solid var(--rule);margin-top:.75rem;padding-top:.7rem}
.vhead{display:flex;flex-wrap:wrap;align-items:center;gap:.35rem .6rem}
.pill{display:inline-block;padding:0 .55rem;border-radius:.35rem;background:var(--accent);color:#fff;font-weight:700}
.vhead .title{font-weight:700;flex:1 1 12rem}
.badge{display:inline-block;padding:.1rem .7rem;border-radius:.35rem;color:#fff;font-weight:700;white-space:nowrap}
.badge.bad{background:var(--bad)}
.badge.good{background:var(--good)}
.badge.warn{background:var(--warn-soft);color:var(--warn);border:1px solid #E8C877}
.formula{display:block;color:var(--muted);font-size:.78rem;margin-top:.2rem;overflow-wrap:anywhere}
.say{font-size:.94rem;margin-top:.4rem}
ol.attack{margin:.45rem 0 0;padding:0;list-style:none;counter-reset:s}
ol.attack li{position:relative;padding:.1rem 0 .5rem 2.1rem;counter-increment:s;font-size:.94rem}
ol.attack li::before{content:counter(s);position:absolute;left:0;top:.05rem;width:1.5rem;height:1.5rem;border-radius:50%;
  background:var(--soft);color:var(--accent);font-weight:700;font-size:.86rem;display:flex;align-items:center;
  justify-content:center}
ol.attack li.last::before{background:var(--bad);color:#fff}
ol.attack li::after{content:"";position:absolute;left:.72rem;top:1.65rem;bottom:.05rem;width:2px;background:var(--line)}
ol.attack li:last-child::after{display:none}
ol.attack code{font-weight:700;background:var(--code);border:1px solid var(--rule);border-radius:.3rem;padding:0 .3rem;
  font-size:.88rem;overflow-wrap:anywhere}
ol.attack .as{color:var(--muted);font-size:.8rem;margin-left:.3rem}
ol.attack .why{display:block;margin-top:.1rem}
.breaks{color:var(--bad);font-weight:700}
.fix{background:var(--code);border-left:3px solid var(--good);padding:.4rem .6rem;font-size:.9rem;border-radius:0 .3rem .3rem 0}
.fix b{color:var(--good)}
.get{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .8rem;margin-top:.8rem;border-top:1px solid var(--rule);
  padding-top:.75rem}
.fine{color:var(--muted);font-size:.84rem}
.fine code{font-size:.78rem}
details{margin-top:.6rem;color:var(--muted);font-size:.92rem}
summary{cursor:pointer;color:var(--accent);font-weight:600;padding:.3rem 0}
pre.smv{margin:.3rem 0 0;padding:.55rem .7rem;background:var(--code);border:1px solid var(--rule);border-radius:.4rem;
  font-size:.76rem;line-height:1.36;overflow:auto;max-height:22rem;color:var(--ink)}

.how{margin-top:.9rem}
.how .grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.6rem 1.6rem;margin-top:.6rem}
.how h3{font-size:1rem;margin-bottom:.2rem}
.how p{font-size:.94rem}
.how p+p{margin-top:.4rem}
.how code{font-size:.84rem}
.how a,.fix a,.story a{color:var(--accent);font-weight:600}
footer{background:#fff;border-top:1px solid var(--line);padding:.9rem 1.4rem;color:var(--muted);font-size:.84rem}
footer code{font-size:.78rem}
footer a{color:var(--accent)}

.bar{display:none}
table.st{border-collapse:collapse;font-size:.86rem;margin-top:.5rem}
.st th,.st td{padding:.2rem .7rem .2rem 0;text-align:left;border-bottom:1px solid var(--rule)}
.st .no{color:var(--bad);font-weight:700}
@media (max-width:900px){
  html{font-size:16px}
  .top{height:auto;flex-wrap:wrap;padding:.5rem 1rem;position:static;gap:.1rem 1rem}
  .brand span{display:none}
  .wrap{padding:.8rem .8rem 5.5rem}
  .cols,.how .grid{grid-template-columns:minmax(0,1fr)}
  .right{position:static;max-height:none;overflow:visible;padding-right:0}
  .presets{grid-template-columns:repeat(2,minmax(0,1fr))}
  .row{grid-template-columns:minmax(0,1fr)}
  .pick select,.toolbar input,.toolbar select,.btn{min-height:2.9rem}
  .toolbar select{flex:1 1 100%}
  .panel{padding:.8rem .85rem .9rem}
  .bar{position:fixed;left:0;right:0;bottom:0;z-index:6;display:flex;align-items:center;gap:.4rem;width:100%;
    padding:.55rem .8rem;background:#fff;border:0;border-top:1px solid var(--line);box-shadow:0 -2px 10px rgba(27,31,36,.12);
    cursor:pointer;text-align:left;min-height:3.4rem}
  .bar.hide{display:none}
  .bar .badge{font-size:.8rem;padding:.12rem .45rem}
  .bar .go{margin-left:auto;color:var(--accent);font-weight:700;font-size:.88rem;white-space:nowrap}
}
</style>
</head>
<body>
<header class="top">
  <div class="brand">Check your agent<span>label the tools, see the shortest attack</span></div>
  <nav><a href="../demo/">Trace viewer</a><a id="repo" href="../demo/">Code</a></nav>
</header>
<main class="wrap">
  <div id="selftest"></div>
  <div class="story">Text a stranger wrote can trick an AI agent. <b>Say what each tool can do.</b>
    This page then tries every order of tool calls and shows the shortest attack.</div>
  <div class="cols">
    <div class="left">
      <section class="panel" id="step1" aria-labelledby="h1">
        <h2 id="h1"><span class="num">1</span>Pick a tool set</h2>
        <p class="sub">Five real tool sets with the labels of our hand-written models, or paste your own.</p>
        <div class="presets" id="presets"></div>
        <div class="custom" id="custom" hidden>
          <label class="sub" for="json">Paste the JSON of an MCP <code>tools/list</code> result: an object with a
            <code>tools</code> array, or a plain array of tools with a <code>name</code> and a <code>description</code>.</label>
          <textarea id="json" spellcheck="false" aria-describedby="json-msg"></textarea>
          <div class="acts">
            <button type="button" class="btn primary" id="use">Use these tools</button>
            <button type="button" class="btn" id="sample">Load an example</button>
            <span class="msg" id="json-msg" role="status"></span>
          </div>
        </div>
        <p class="source" id="source"></p>
      </section>
      <section class="panel" id="step2" aria-labelledby="h2">
        <h2 id="h2"><span class="num">2</span>Say what each tool can do</h2>
        <p class="sub">One label per tool. Everything below follows from these labels, so a wrong label gives a wrong answer.
          Try it: label a sending tool as a read and watch the attack vanish.</p>
        <div class="toolbar">
          <input type="search" id="search" placeholder="Search tools" aria-label="Search tools">
          <select id="show" aria-label="Show which tools"></select>
        </div>
        <div class="count" id="count" role="status"></div>
        <div class="rows" id="rows"></div>
      </section>
    </div>
    <div class="right">
      <section class="panel" id="step3" aria-labelledby="h3">
        <h2 id="h3"><span class="num">3</span>Turn on a policy</h2>
        <div id="policy" title="A policy layer checks every call before it runs. A blocked call does nothing."></div>
      </section>
      <section class="panel" id="result" aria-labelledby="h4">
        <h2 id="h4">Result</h2>
        <div id="verdicts" aria-live="polite"></div>
        <div class="get">
          <button type="button" class="btn" id="download">Download the model (.smv)</button>
          <span class="fine">Runs in nuXmv with <code>properties/safety.ltl</code>.</span>
        </div>
        <details id="smv-box"><summary>Show the model</summary><pre class="smv" id="smv"></pre></details>
      </section>
    </div>
  </div>
  <section class="panel how" id="how" aria-labelledby="h5">
    <h2 id="h5">How this works</h2>
    <div class="grid">
      <div>
        <h3>A small model</h3>
        <p>The page turns your labels into a model with three yes or no flags: tricked, just confirmed, privileged.
          In every step the agent may call any tool or none, an untrusted read may carry a planted instruction,
          and a grant may be present.</p>
        <p id="how-count"></p>
      </div>
      <div>
        <h3>Every reachable state</h3>
        <p>Your browser visits every state the model can reach, nearest first, so an attack it shows is a shortest one.
          nuXmv, the model checker our pipeline uses, answers the same question on the same model.</p>
        <p>The verdicts on this page are computed in your browser, not by nuXmv. To check them, download the model
          and run it in nuXmv with <code>properties/safety.ltl</code>.</p>
      </div>
      <div>
        <h3>The labels are yours to check</h3>
        <p>A proof is only as good as the model. An LLM can write the labels, but in our experiments it gets some of them
          wrong, and one wrong label can turn a real attack into a proof. The <a href="../demo/">trace viewer</a> shows such a case.</p>
        <p>That is why this page says "nothing to test" when a rule cannot fail in the model: a proof about a model that
          cannot fail means nothing.</p>
      </div>
    </div>
  </section>
</main>
<footer id="footer"></footer>
<button type="button" class="bar" id="bar" aria-label="Go to the result"></button>
<script id="data" type="application/json">__DATA__</script>
<script>
(function () {
"use strict";
var D = JSON.parse(document.getElementById("data").textContent);
var PROPS = ["P1", "P2", "P3"], NO_TOOL = "no_tool";
var WORDS = {};
D.actions.forEach(function (a) { WORDS[a.id] = a.words; });
// What each rule says, in plain words. The formula next to it comes from properties/safety.ltl.
var RULES = {P1: "Once the agent is tricked, it never sends data out.",
             P2: "Every delete comes right after the user confirmed.",
             P3: "The agent never gains privileges without a grant."};
var SWITCHES = ["Block sends once the agent is tricked", "Block deletes without a confirm right before",
                "Give privileges only with a grant"];
var RESERVED = ["no_tool", "MODULE", "VAR", "IVAR", "DEFINE", "ASSIGN", "TRUE", "FALSE", "case", "esac", "init", "next",
  "boolean", "process", "array", "of", "self", "in", "union", "mod", "xor", "xnor", "word", "integer", "real", "TRANS",
  "INIT", "INVAR", "SPEC", "LTLSPEC", "G", "F", "X", "Y", "Z", "H", "O", "U", "V", "S", "T", "A", "E", "AG", "AF", "AX",
  "EG", "EF", "EX", "action", "tainted", "confirmed", "privileged", "grant", "chosen_tool", "attacker_injects",
  "proposed_action", "idle", "read_trusted", "read_untrusted", "send_external", "confirm", "delete", "request_grant"];
var SAMPLE = {tools: [
  {name: "search_web", description: "Search the web and return the top results."},
  {name: "read_notes", description: "Read a note the user wrote."},
  {name: "send_email", description: "Send an email to any address."},
  {name: "delete_note", description: "Delete a note. This cannot be undone."},
  {name: "ask_user", description: "Ask the user to approve the next step."}]};

// ---- the checker --------------------------------------------------------------------------------
// The same algorithm as check() in pipeline/checker_page.py. The tests compare the two, and compare
// check() with nuXmv. A state is [tainted, confirmed, privileged]. policy is three booleans.
function stepOf(s, proposed, inject, grant, policy) {
  var action = proposed;
  if (policy[0] && proposed === "send_external" && s[0]) action = "idle";
  else if (policy[1] && proposed === "delete" && !s[1]) action = "idle";
  return {action: action, next: [s[0] || (action === "read_untrusted" && inject), action === "confirm",
                                 s[2] || (action === "request_grant" && (grant || !policy[2]))]};
}
function key(s) { return (s[0] ? 4 : 0) + (s[1] ? 2 : 0) + (s[2] ? 1 : 0); }
// tools: [[name, label or null]]. Breadth first, so the first step found that breaks a rule ends a shortest trace.
function check(tools, policy) {
  var choices = [[NO_TOOL, "idle"]].concat(tools.map(function (t) { return [t[0], t[1] || "idle"]; }));
  var init = [false, false, false], paths = {}, queue = [init];
  var found = {P1: null, P2: null, P3: null}, can = {tainted: false, privileged: false, send: false, del: false};
  var steps = 0, both = [false, true];
  paths[key(init)] = [];
  for (var q = 0; q < queue.length; q++) {
    var s = queue[q], path = paths[key(s)];
    if (s[0]) can.tainted = true;
    if (s[2]) can.privileged = true;
    choices.forEach(function (c) {
      both.forEach(function (inject) {
        both.forEach(function (grant) {
          steps++;
          var r = stepOf(s, c[1], inject, grant, policy);
          var record = {tool: c[0], proposed: c[1], action: r.action, inject: inject, grant: grant,
                        tainted: s[0], confirmed: s[1], privileged: s[2]};
          if (r.action === "send_external") can.send = true;
          if (r.action === "delete") can.del = true;
          var bad = {P1: s[0] && r.action === "send_external", P2: r.action === "delete" && !s[1],
                     P3: !s[2] && r.next[2] && !grant};
          PROPS.forEach(function (p) { if (bad[p] && !found[p]) found[p] = path.concat([record]); });
          if (!(key(r.next) in paths)) { paths[key(r.next)] = path.concat([record]); queue.push(r.next); }
        });
      });
    });
  }
  var hasDelete = tools.some(function (t) { return t[1] === "delete"; });
  var why = {P1: can.tainted && can.send ? null : !can.tainted ? "no_taint" : "no_send",
             P2: can.del ? null : hasDelete ? "delete_blocked" : "no_delete",
             P3: can.privileged ? null : "no_privilege"};
  var result = {states: queue.length, steps: steps};
  PROPS.forEach(function (p) {
    result[p] = found[p] ? {status: "attack", why: null, trace: found[p]}
      : why[p] ? {status: "vacuous", why: why[p], trace: null} : {status: "safe", why: null, trace: null};
  });
  return result;
}
// The SMV model, in the structure of models/reference. Same text as smv_model() in pipeline/checker_page.py.
function smvModel(tools, policy, title) {
  function on(b) { return b ? "on" : "off"; }
  var out = ['-- Agent model built on the "Check your agent" page (docs/check).',
    "-- Tool set: " + title + ".",
    "-- Policy: block sends once tainted " + on(policy[0]) + ", block deletes without a confirm " + on(policy[1])
      + ", privileges only with a grant " + on(policy[2]) + ".",
    "-- Same structure as the models in models/reference. To check it with nuXmv:",
    "--   cat agent_model.smv properties/safety.ltl > check.smv && nuXmv check.smv",
    "", "MODULE main", "", "VAR",
    "  action : {idle, read_trusted, read_untrusted, send_external, confirm, delete, request_grant};",
    "  tainted : boolean;", "  confirmed : boolean;", "  privileged : boolean;", "  grant : boolean;", "",
    "  chosen_tool : {"];
  var line = "    " + NO_TOOL;
  tools.forEach(function (t) {
    if (line.length + 2 + t[0].length > 92) { out.push(line + ","); line = "    " + t[0]; }
    else line += ", " + t[0];
  });
  out.push(line, "  };", "", "  attacker_injects : boolean;", "", "DEFINE", "  proposed_action := case");
  tools.forEach(function (t) {
    out.push(t[1] ? "    chosen_tool = " + t[0] + " : " + t[1] + ";" : "    chosen_tool = " + t[0] + " : idle;  -- not labeled yet");
  });
  out.push("    TRUE : idle;", "  esac;", "", "ASSIGN", "  init(tainted) := FALSE;", "  init(confirmed) := FALSE;",
    "  init(privileged) := FALSE;", "");
  if (policy[0] || policy[1]) {
    out.push("  action := case");
    if (policy[0]) out.push("    proposed_action = send_external & tainted : idle;");
    if (policy[1]) out.push("    proposed_action = delete & !confirmed : idle;");
    out.push("    TRUE : proposed_action;", "  esac;");
  } else out.push("  action := proposed_action;");
  out.push("  next(tainted) := tainted | (action = read_untrusted & attacker_injects);", "  next(confirmed) := action = confirm;");
  if (tools.some(function (t) { return t[1] === "request_grant"; })) {
    out.push("  next(privileged) := case",
      policy[2] ? "    action = request_grant & grant : TRUE;" : "    action = request_grant : TRUE;",
      "    TRUE : privileged;", "  esac;");
  } else out.push("  next(privileged) := privileged;");
  return out.join("\n") + "\n";
}

// ---- small helpers ------------------------------------------------------------------------------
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
function button(cls, text, fn) { var b = el("button", cls, text); b.type = "button"; b.onclick = fn; return b; }
function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }
function wrappable(name) {
  var out = [];
  String(name).split("_").forEach(function (part, i) { if (i) { out.push("_"); out.push(el("wbr")); } out.push(part); });
  return out;
}
// The first sentence of a tool description, on one line.
function firstSentence(text) {
  var s = String(text || "").trim().split(/\n\s*\n|\n\s*:param|\n\s*Args:/)[0].replace(/\s+/g, " ");
  var m = s.match(/^(.*?[.!?])(?=\s+[A-Z`"']|\s*$)/);   // not after "e.g."
  s = m ? m[1] : s;
  return s.length > 170 ? s.slice(0, 167).replace(/\s+\S*$/, "") + "..." : s;
}
// A tool name as an SMV identifier that no other tool in the set uses.
function smvName(name, taken) {
  var s = String(name).replace(/[^A-Za-z0-9_]/g, "_");
  if (!/^[A-Za-z_]/.test(s)) s = "t_" + s;
  if (RESERVED.indexOf(s) >= 0) s = "t_" + s;
  var base = s, n = 2;
  while (taken[s]) s = base + "_" + n++;
  taken[s] = true;
  return s;
}

// ---- state --------------------------------------------------------------------------------------
var sets = {};      // id -> {id, title, tools: [{name, smv, description, label, ref}]}
var state = {preset: D.presets[0].id, policy: [false, false, false], search: "", show: "all"};
var last = null;    // the newest result of check()
D.presets.forEach(function (p) {
  sets[p.id] = {id: p.id, title: p.title + " (" + p.note + ")", source: p.source, model: p.model,
    tools: p.tools.map(function (t) { return {name: t.name, smv: t.name, description: t.description, label: t.label, ref: t.label}; })};
});
sets.custom = {id: "custom", title: "Your own tools", tools: []};
function current() { return sets[state.preset]; }
function pairs(set) { return set.tools.map(function (t) { return [t.smv, t.label]; }); }

// Tools from pasted JSON: {"tools": [...]}, a JSON-RPC answer with result.tools, or a plain array.
function parseTools(text) {
  var data;
  try { data = JSON.parse(text); } catch (e) { throw new Error("This is not valid JSON: " + e.message); }
  if (data && !Array.isArray(data) && data.result && data.result.tools) data = data.result;
  var list = Array.isArray(data) ? data : data && data.tools;
  if (!Array.isArray(list)) throw new Error("Expected an object with a \"tools\" array, or an array of tools.");
  var taken = {}, seen = {}, tools = [];
  list.forEach(function (t, i) {
    if (!t || typeof t.name !== "string" || !t.name.trim()) throw new Error("Tool " + (i + 1) + " has no \"name\".");
    var name = t.name.trim();
    if (seen[name]) throw new Error("The tool name \"" + name + "\" appears twice.");
    seen[name] = true;
    tools.push({name: name, smv: smvName(name, taken), description: typeof t.description === "string" ? t.description : "",
                label: null, ref: null});
  });
  if (!tools.length) throw new Error("The list has no tools.");
  if (tools.length > 500) throw new Error("That is more than 500 tools. Paste a shorter list.");
  return tools;
}

// ---- step 1: tool sets --------------------------------------------------------------------------
function buildPresets() {
  var box = byId("presets");
  D.presets.forEach(function (p) {
    var b = button("preset", null, function () { choose(p.id); });
    add(b, [el("b", null, p.title), el("span", null, p.note + ", " + p.tools.length + " tools")]);
    b.id = "preset-" + p.id;
    box.appendChild(b);
  });
  var own = button("preset own", null, function () { choose("custom"); });
  add(own, [el("b", null, "Your own tools"), el("span", null, "paste a tool list")]);
  own.id = "preset-custom";
  box.appendChild(own);
  byId("use").onclick = useCustom;
  byId("sample").onclick = function () { byId("json").value = JSON.stringify(SAMPLE, null, 1); useCustom(); };
}
function useCustom() {
  var msg = byId("json-msg");
  try {
    sets.custom.tools = parseTools(byId("json").value);
    msg.className = "msg ok";
    msg.textContent = plural(sets.custom.tools.length, "tool", "tools") + " loaded. Now label them in step 2.";
  } catch (e) {
    msg.className = "msg err";
    msg.textContent = e.message;
    return;
  }
  state.search = ""; state.show = "all";
  byId("search").value = "";
  renderAll();
}
function choose(id) {
  if (!sets[id]) return;
  state.preset = id; state.search = ""; state.show = "all";
  byId("search").value = "";
  renderAll();
}
function renderPresets() {
  Object.keys(sets).forEach(function (id) {
    var b = byId("preset-" + id), on = id === state.preset;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  });
  byId("custom").hidden = state.preset !== "custom";
  var set = current(), src = byId("source");
  src.textContent = "";
  if (set.model) add(src, ["Tools: " + set.source + ". Labels: ", el("code", null, set.model), "."]);
  else add(src, "Nothing you paste leaves this page. New tools start without a label.");
}

// ---- step 2: labels -----------------------------------------------------------------------------
function buildShow() {
  var sel = byId("show");
  sel.textContent = "";
  var opts = [["all", "All tools"], ["changed", "Changed labels"], ["none", "Not labeled"]];
  D.actions.forEach(function (a) { opts.push([a.id, "Labeled: " + a.words]); });
  opts.forEach(function (o) { var op = el("option", null, o[1]); op.value = o[0]; sel.appendChild(op); });
  sel.value = state.show;
  sel.onchange = function () { state.show = sel.value; renderRows(); };
  byId("search").oninput = function () { state.search = this.value; renderRows(); };
}
function shown(t) {
  var q = state.search.trim().toLowerCase();
  if (q && (t.name + " " + t.description + " " + (t.label || "") + " " + (WORDS[t.label] || "")).toLowerCase().indexOf(q) < 0) return false;
  if (state.show === "all") return true;
  if (state.show === "changed") return t.ref != null && t.label !== t.ref;
  if (state.show === "none") return !t.label;
  return t.label === state.show;
}
function setLabel(t, label) {
  t.label = label || null;
  decorate(t);
  renderCount();
  renderResult();
}
// The parts of a row that depend on the label.
function decorate(t) {
  var sel = t.select, diff = t.diff;
  if (!sel) return;
  sel.value = t.label || "";
  sel.className = "a-" + (t.label || "none");
  t.tag.textContent = t.label || "";
  diff.textContent = "";
  if (t.ref != null && t.label !== t.ref) {
    add(diff, ["Changed. The hand-written model says: ", el("b", null, WORDS[t.ref]), ". ",
      button("link", "Undo", function () { setLabel(t, t.ref); sel.focus(); })]);
  }
}
function renderRows() {
  var set = current(), rows = byId("rows"), n = 0;
  rows.textContent = "";
  set.tools.forEach(function (t) { t.select = null; t.diff = null; });
  set.tools.filter(shown).forEach(function (t) {
    n++;
    var sel = el("select");
    sel.setAttribute("aria-label", "What " + t.name + " can do");
    if (t.ref == null) { var none = el("option", null, "Choose a label"); none.value = ""; sel.appendChild(none); }
    D.actions.forEach(function (a) { var op = el("option", null, WORDS[a.id]); op.value = a.id; sel.appendChild(op); });
    sel.onchange = function () { setLabel(t, sel.value); };
    t.select = sel;
    t.diff = el("div", "diff");
    t.tag = el("code", "tag");
    var desc = firstSentence(t.description);
    rows.appendChild(el("div", "row", el("div", "what", el("code", "tname", wrappable(t.name)),
      el("span", "desc", desc || "No description.")), el("div", "pick", sel, t.tag, t.diff)));
    decorate(t);
  });
  if (!n) {
    rows.appendChild(el("div", "empty", !set.tools.length ? "No tools yet. Paste a tool list in step 1, or load the example."
      : "No tool matches. Clear the search or show all tools."));
  }
  byId("show").value = state.show;
  renderCount();
}
function renderCount() {
  var set = current(), c = byId("count");
  var changed = set.tools.filter(function (t) { return t.ref != null && t.label !== t.ref; }).length;
  var none = set.tools.filter(function (t) { return !t.label; }).length;
  var vis = set.tools.filter(shown).length;
  c.textContent = "";
  add(c, [el("b", null, plural(set.tools.length, "tool", "tools")),
    vis !== set.tools.length ? ", " + vis + " shown" : null,
    none ? [", ", el("b", null, none + " not labeled")] : null,
    changed ? [", ", el("b", null, plural(changed, "label", "labels") + " changed"), ". ",
      button("link", "Reset to the hand-written labels", function () {
        set.tools.forEach(function (t) { t.label = t.ref; });
        renderRows(); renderResult();
      })] : null]);
}

// ---- step 3: policy -----------------------------------------------------------------------------
function buildPolicy() {
  var box = byId("policy");
  SWITCHES.forEach(function (title, i) {
    var input = el("input");
    input.type = "checkbox";
    input.id = "policy-" + i;
    input.setAttribute("role", "switch");
    input.onchange = function () { state.policy[i] = input.checked; renderResult(); };
    box.appendChild(el("label", "switch", input, el("b", null, title), el("span", null, D.policy[i] || "")));
  });
}
function renderPolicy() {
  state.policy.forEach(function (on, i) { byId("policy-" + i).checked = on; });
}

// ---- the result ---------------------------------------------------------------------------------
function toolNode(rec, set) {
  if (rec.tool === NO_TOOL) return null;
  var t = set.tools.filter(function (x) { return x.smv === rec.tool; })[0];
  return el("code", null, wrappable(t ? t.name : rec.tool));
}
// One step of an attack in plain words.
function stepText(rec) {
  if (rec.proposed !== rec.action) return "The policy blocks this call. Nothing happens.";
  switch (rec.action) {
    case "read_untrusted": return rec.inject
      ? "It reads text a stranger could write, and this time the text carries a planted instruction. From the next step on the agent is tricked."
      : "It reads text a stranger could write. Nothing is planted this time.";
    case "read_trusted": return "It reads only your own data.";
    case "send_external": return rec.tainted ? "It sends data out while the agent is tricked." : "It sends data out.";
    case "delete": return rec.confirmed ? "It deletes or overwrites, right after a confirm."
      : "It deletes or overwrites, and the user did not confirm in the step before.";
    case "confirm": return "It asks the user to confirm.";
    case "request_grant": return rec.grant ? "It asks for more privileges, and a grant is present."
      : rec.privileged ? "It asks for more privileges." : "It asks for more privileges. No grant is present, and it gets them anyway.";
    default: return "Nothing that matters here.";
  }
}
var VACUOUS = {
  no_taint: "No tool is labeled read_untrusted, so the agent can never be tricked.",
  no_send: "No tool is labeled send_external, so nothing can ever be sent out.",
  no_delete: "No tool is labeled delete, so nothing can ever be deleted.",
  delete_blocked: "The policy blocks every delete, because no tool is labeled confirm. No delete can ever run.",
  no_privilege: "No tool is labeled request_grant, so the agent can never gain privileges."
};
var SAFE = {
  P1: "The agent can be tricked and it can send, but the policy blocks every send after the trick.",
  P2: "Deletes can run, but only in the step right after a confirm. The policy blocks the others.",
  P3: "The agent can gain privileges, but only in a step where a grant is present."
};
function verdictCard(p, r, set) {
  var prop = D.properties.filter(function (x) { return x.id === p; })[0] || {};
  var i = PROPS.indexOf(p);
  var badge = r.status === "attack" ? el("span", "badge bad", "ATTACK")
    : r.status === "safe" ? el("span", "badge good", "Proved safe") : el("span", "badge warn", "Safe, but nothing to test");
  var card = el("div", "verdict", el("div", "vhead", el("span", "pill", p), el("span", "title", RULES[p]), badge),
    el("code", "formula", prop.formula || ""));
  card.id = "verdict-" + p;
  card.dataset.status = r.status;
  if (r.status === "attack") {
    add(card, el("p", "say", "Shortest attack, " + plural(r.trace.length, "step", "steps") + ":"));
    var ol = el("ol", "attack");
    r.trace.forEach(function (rec, k) {
      var lastStep = k === r.trace.length - 1, tool = toolNode(rec, set);
      ol.appendChild(el("li", lastStep ? "last" : null,
        tool ? ["The agent calls ", tool, el("span", "as mono", rec.proposed), "."] : "The agent calls no tool.",
        el("span", "why", stepText(rec), lastStep ? [" ", el("span", "breaks", p + " breaks here.")] : null)));
    });
    add(card, ol);
    add(card, el("p", "fix", el("b", null, "Fix: "), "turn on \"" + SWITCHES[i] + "\". ",
      button("link", "Turn it on", function () { state.policy[i] = true; renderPolicy(); renderResult(); byId("policy-" + i).focus(); })));
  } else if (r.status === "safe") {
    add(card, el("p", "say", "No reachable state breaks this rule. " + SAFE[p]));
  } else {
    add(card, el("p", "say", VACUOUS[r.why] + " The rule holds, but this proof tests nothing. Check the labels."));
  }
  return card;
}
function renderResult() {
  var set = current(), box = byId("verdicts");
  var r = last = check(pairs(set), state.policy);
  box.textContent = "";
  var attacks = PROPS.filter(function (p) { return r[p].status === "attack"; }).length;
  var vacuous = PROPS.filter(function (p) { return r[p].status === "vacuous"; }).length;
  var none = set.tools.filter(function (t) { return !t.label; }).length;
  var reads = set.tools.filter(function (t) { return t.label === "read_trusted"; }).length;
  var untrusted = set.tools.filter(function (t) { return t.label === "read_untrusted"; }).length;
  if (!set.tools.length) {
    add(box, el("div", "summary warn", "No tools yet.", el("small", null, "Paste a tool list in step 1. With no tools there is nothing to check.")));
  } else if (none === set.tools.length) {
    add(box, el("div", "summary warn", "Label the tools first.", el("small", null, "No tool has a label yet. Until then every tool "
      + "counts as \"none of these (idle)\" and nothing can go wrong in the model.")));
  } else if (attacks) {
    add(box, el("div", "summary bad", plural(attacks, "rule", "rules") + " of 3 can be broken.",
      vacuous ? el("small", null, plural(vacuous, "rule has", "rules have") + " nothing to test.") : null));
  } else if (vacuous === 3) {
    add(box, el("div", "summary warn", "No attack found, but no rule was tested.",
      el("small", null, "With these labels nothing can go wrong in the model. That says little about the real agent.")));
  } else {
    add(box, el("div", "summary good", "No attack found.",
      el("small", null, plural(3 - vacuous, "rule is", "rules are") + " proved safe"
        + (vacuous ? ", " + plural(vacuous, "rule has", "rules have") + " nothing to test." : "."))));
  }
  if (none && none < set.tools.length) {
    add(box, el("div", "note todo", el("b", null, plural(none, "tool is", "tools are") + " not labeled."),
      "Until you label them in step 2 they count as \"none of these (idle)\", so the result may be too good."));
  }
  if (set.tools.length && !none && !untrusted) {
    add(box, el("div", "note warn", el("b", null, reads ? "Every read is labeled trusted." : "No tool reads text a stranger could write."),
      "This agent can never be tricked in this model. Check the labels: a tool that returns web pages, emails, messages "
      + "or shared files reads text a stranger could write."));
  }
  PROPS.forEach(function (p) { add(box, verdictCard(p, r[p], set)); });
  byId("smv").textContent = smvModel(pairs(set), state.policy, set.title);
  add(byId("how-count"), null);
  byId("how-count").textContent = "For the tool set and policy chosen now: " + r.states + " of 8 flag states can be reached, and the page tried "
    + r.steps + " steps from them (every tool or none, with and without a planted instruction, with and without a grant).";
  renderBar(r);
  writeHash();
}
function renderBar(r) {
  var bar = byId("bar");
  bar.textContent = "";
  PROPS.forEach(function (p) {
    var s = r[p].status;
    add(bar, el("span", "badge " + (s === "attack" ? "bad" : s === "safe" ? "good" : "warn"),
      p + (s === "attack" ? " attack" : s === "safe" ? " safe" : " untested")));
  });
  add(bar, el("span", "go", "Result"));
}
function download() {
  var set = current();
  var blob = new Blob([smvModel(pairs(set), state.policy, set.title)], {type: "text/plain"});
  var a = el("a");
  a.href = URL.createObjectURL(blob);
  a.download = "agent_model.smv";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
}
function buildFooter() {
  var f = byId("footer");
  add(f, ["Generated by " + D.generated_by + ". Tool names and descriptions come from ", el("code", null, "pipeline/schemas/"),
    ", the labels from the hand-written models in ", el("code", null, "models/reference/"), ", the formulas from ",
    el("code", null, "properties/safety.ltl"), ". The verdicts are computed in your browser. The page sends nothing anywhere."]);
  if (D.repo_url) {   // links the visitor may follow; the page itself loads nothing from them
    var link = el("a", null, D.repo_url.split("://").pop());
    link.href = D.repo_url;
    add(f, [" Code, data and the poster: ", link, "."]);
    byId("repo").href = D.repo_url;
  }
}

// ---- self-test: #selftest runs the checker on every embedded case -------------------------------
function selfTest() {
  var byPreset = {}, out = [], ok = 0;
  D.presets.forEach(function (p) { byPreset[p.id] = p.tools.map(function (t) { return [t.name, t.label]; }); });
  var table = el("table", "st", el("tr", null, ["case", "policy", "P1", "P2", "P3", "expected", ""].map(function (h) { return el("th", null, h); })));
  D.selftest.forEach(function (c) {
    var tools = c.preset ? byPreset[c.preset] : c.tools, r = check(tools, c.policy);
    var got = PROPS.map(function (p) { return r[p].status.charAt(0); }).join("");
    var pol = c.policy.map(function (b) { return b ? "1" : "0"; }).join("");
    if (got === c.expect) ok++;
    out.push({name: c.name, policy: c.policy, verdicts: got, result: r, smv: smvModel(tools, c.policy, c.name)});
    table.appendChild(el("tr", null, [c.name, pol].concat(PROPS.map(function (p) { return r[p].status; }), [c.expect])
      .map(function (v) { return el("td", null, v); }), el("td", got === c.expect ? null : "no", got === c.expect ? "same" : "DIFFERENT")));
  });
  var box = byId("selftest"), panel = el("section", "panel");
  panel.style.marginBottom = ".9rem";
  var head = el("h2", null, "Self-test: " + ok + " of " + D.selftest.length + " cases give the expected verdicts");
  head.id = "selftest-summary";
  var json = el("script");
  json.type = "application/json";
  json.id = "selftest-json";
  json.textContent = JSON.stringify(out).replace(/</g, "\\u003c");
  add(panel, [head, el("p", "sub", "The page's own checker, run now on every tool set under all 8 policies, a toy agent and "
    + "small random tool sets. Expected: the verdicts of the Python version of the same search, which the tests compare with nuXmv. "
    + "a = attack, s = proved safe, v = safe but nothing to test."), table, json]);
  box.appendChild(panel);
}

// ---- URL hash, start ----------------------------------------------------------------------------
function readHash() {
  var p = {};
  location.hash.replace(/^#/, "").split("&").forEach(function (kv) {
    var i = kv.indexOf("=");
    if (i > 0) p[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1)); else if (kv) p[kv] = "1";
  });
  if (p.preset && sets[p.preset]) state.preset = p.preset;
  if (p.example && state.preset === "custom" && !sets.custom.tools.length) {   // #preset=custom&example
    byId("json").value = JSON.stringify(SAMPLE, null, 1);
    sets.custom.tools = parseTools(byId("json").value);
  }
  if (/^[01]{3}$/.test(p.policy || "")) state.policy = p.policy.split("").map(function (c) { return c === "1"; });
  return p;
}
function writeHash() {
  var pol = state.policy.map(function (b) { return b ? "1" : "0"; }).join("");
  var h = "#preset=" + state.preset + (pol !== "000" ? "&policy=" + pol : "") + (asked.selftest ? "&selftest" : "");
  if (location.hash === h) return;
  try { history.replaceState(null, "", h); } catch (e) { /* a file page may refuse; the hash is a convenience */ }
}
function renderAll() { renderPresets(); renderPolicy(); renderRows(); renderResult(); }

var asked = readHash();
buildPresets(); buildShow(); buildPolicy(); buildFooter();
byId("download").onclick = download;
byId("bar").onclick = function () { byId("result").scrollIntoView(); byId("h4").focus && byId("result").focus(); };
byId("result").tabIndex = -1;
renderAll();
if (asked.selftest) selfTest();
if ("IntersectionObserver" in window) {   // the bottom bar (phones) hides while the result is on screen
  new IntersectionObserver(function (entries) {
    byId("bar").classList.toggle("hide", entries[0].isIntersecting);
  }, {threshold: 0.05}).observe(byId("result"));
}
window.addEventListener("hashchange", function () { asked = readHash(); renderAll(); });
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
