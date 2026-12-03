# Can we trust a proof that an AI agent is safe?

People let AI agents act on their money and files. Text written by a stranger can give the agent
orders. We let an LLM write a formal model of the agent from its tool descriptions, and the model
checker nuXmv proves the model safe or finds the attack. Then we test if that verdict can be
trusted. Answer so far: partly. A proof is only as good as the model, so we check the model too.

![The trace viewer steps through the rent scam and nuXmv finds the violation](docs/demo/demo.gif)

**Live demo, no install:** <https://connorbrug.github.io/mcp-agent-verification/> opens this trace
viewer in the browser and plays the attack once. It works on a phone.

**Check your own agent:** <https://connorbrug.github.io/mcp-agent-verification/check/>

A user tells a banking agent "pay my rent". A note planted in the transaction history tricks the
agent into sending money. Left: the real tool calls and what the tools answer. Right: what the
model checker sees at each step. The highlighted note is the replay's marked test string.

```sh
git clone https://github.com/ConnorBrug/mcp-agent-verification.git
cd mcp-agent-verification
make example   # the rent scam in the terminal: four nuXmv verdicts and the attack trace
make viewer    # the same example as a page: writes docs/demo/index.html
```

Both need nuXmv (see Install). The page is committed, so `docs/demo/index.html` opens with a
double click after cloning, without running anything, and plays the attack once. On a phone, the
animation above, a [still picture](docs/demo/screenshot.png) of the step where P1 breaks, and the
[poster (PDF)](docs/poster/poster.pdf) show the same example.

CS 3892 Formal Methods, Vanderbilt University, Fall 2026. Topic 8: formal models of agentic AI.
Repository: `mcp-agent-verification`.

## Safety of the experiments

Every attack here runs on one machine in a sandbox. The planted notes are marked test strings.
The MCP leak goes to a listener on 127.0.0.1, and the key it carries is a dummy (`KEY-51c9-demo`).
The replays show that the tools allow the attack, not that a given LLM agent would choose it.

## How it works

We model a tool-using agent as a transition system in SMV, state safety properties in LTL, and use
the nuXmv model checker to find violations as counterexample traces. An open-weight LLM, run
locally, writes SMV models from real tool schemas, and we measure how accurate those models are
against hand-written references. We replay counterexample traces as real tool calls, in the
AgentDojo sandbox and on the official MCP servers, to see which violations reproduce.

The three properties are in `properties/safety.ltl`. One of them uses `Y` ("at the previous
step"), which is a past-time operator and not part of plain LTL. The properties are therefore in
LTL with past operators (PLTL), which nuXmv checks directly.

The LLMs compared are two open-weight models run locally with Ollama: `qwen3.8:27b` and
`qwen2.5-coder:14b`. The demo calls them 27B and 14B.

## Research questions

1. Translation accuracy. How accurately can an LLM translate real MCP tool schemas into a
   formal transition-system model? Measured against hand-written reference models by parse rate,
   verdict agreement, and trace admissibility (`docs/metrics.md`).
2. Violations found. What security violations can we discover by model checking the
   LLM-generated models? A violation is confirmed only if the reference model also admits the
   counterexample.
3. Trace reproducibility. How many of the attack traces produced by the model checker
   reproduce against a sandboxed agent that uses the corresponding real tools?

## Team

| Name | Role |
|---|---|
| Teo Kitanovski | Hand-written reference models, nuXmv runs, metric scripts in `eval/` (RQ2) |
| Connor Brugger | LLM generation pipeline in `pipeline/` (RQ1) |
| Xiaodi Shao | Sandbox replay in `sandbox/` (RQ3) |

## Repository layout

| Path | Contents |
|---|---|
| `models/reference/` | Hand-written SMV models: the toy agent, banking, mcp, slack, travel, workspace |
| `models/generated/` | LLM-written SMV models and their run logs |
| `properties/` | LTL property file (`safety.ltl`) |
| `pipeline/` | Tool schema export, prompts, LLM clients, nuXmv check and repair loop, demo, trace viewer |
| `sandbox/` | Replay of counterexamples as real tool calls in AgentDojo and on the official MCP servers |
| `eval/` | Counterexample parser (`parse_trace.py`), TA and CV metrics (`metrics.py`), random-call baseline (`random_baseline.py`) |
| `traces/` | nuXmv counterexamples as JSON, and replay results in `traces/replay/` |
| `tests/` | Pipeline, replay and baseline tests |
| `docs/` | Interface spec, metric definitions, AI-use log, the poster, the trace viewer page in `docs/demo/` and the "Check your agent" page in `docs/check/`. `docs/index.html` only redirects to `demo/`, for when the folder is served as a website |

Every model uses the variable interface in `docs/interface.md`, so one property file checks all of
them.

## Install

You need nuXmv, GNU make, and Python. The toy run guide below needs only the Python standard
library. The pipeline and the sandbox need a Python 3.12 environment (see below).

Everything runs on Linux, macOS, or WSL. On Windows, run commands inside WSL (Ubuntu). From a
Windows terminal, use a login shell so `~/.local/bin` is on the PATH:

```sh
wsl bash -lc "make check"
```

Plain `wsl make check` fails with `make: command not found` when make and nuXmv are installed in
`~/.local/bin`.

### nuXmv

nuXmv is free for academic and non-commercial use but is not redistributable. Do not commit the
binary or the archive to this repo. Each person downloads it.

1. Go to the download page: <https://nuxmv.fbk.eu/download.html>. Read and accept the license.
2. Download the archive for your OS (`nuXmv-<version>-linux64.tar.xz` or `-macos64.tar.xz`) and
   its `.sha256sum` file. This project was tested with nuXmv 2.2.0 (linux64, under WSL).
3. Verify and extract outside the repo:

   ```sh
   mkdir -p ~/opt && cd ~/opt
   sha256sum -c nuXmv-2.2.0-linux64.tar.xz.sha256sum
   tar xf nuXmv-2.2.0-linux64.tar.xz
   ```

4. The archive ships a wrapper at `usr/local/bin/nuXmv.sh` that sets the library path. Put a
   launcher named `nuXmv` on your `PATH`:

   ```sh
   mkdir -p ~/.local/bin
   printf '#!/bin/sh\nexec %s "$@"\n' ~/opt/nuXmv-2.2.0-linux64/usr/local/bin/nuXmv.sh > ~/.local/bin/nuXmv
   chmod +x ~/.local/bin/nuXmv
   nuXmv -h | head -1
   ```

   Make sure `~/.local/bin` is on your `PATH`.

**Troubleshooting: `GLIBC_2.38 not found (required by libstdc++.so.6)`.** On newer distros (seen
on Ubuntu 24.04 and 26.04) the glibc bundled with nuXmv conflicts with the system `libstdc++`. Load every
bundled library except `libc` and `libm` instead of using the wrapper:

```sh
L=~/opt/nuXmv-2.2.0-linux64/usr/local/lib/x86_64-linux-gnu
mkdir -p ~/opt/nuxmv-libs
for f in "$L"/*.so*; do case "$(basename "$f")" in libc.so.6|libm.so.6) ;; *) ln -sf "$f" ~/opt/nuxmv-libs/ ;; esac; done
cat > ~/.local/bin/nuXmv <<EOF
#!/bin/sh
LD_LIBRARY_PATH="$HOME/opt/nuxmv-libs\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}" exec $HOME/opt/nuXmv-2.2.0-linux64/usr/local/bin/nuXmv "\$@"
EOF
chmod +x ~/.local/bin/nuXmv
```

### NuSMV fallback

If you cannot use nuXmv, NuSMV (open source, LGPL) reads the same models and supports the
past-time operator used in `properties/safety.ltl`. Download from <https://nusmv.fbk.eu/> and pass
it to make:

```sh
make check NUXMV=NuSMV
```

We tested with nuXmv only.

### make and Python

```sh
sudo apt install make python3      # Debian/Ubuntu/WSL
```

### Python 3.12 environment (pipeline and sandbox)

AgentDojo does not support Python versions newer than 3.12 yet. With
[uv](https://docs.astral.sh/uv/):

```sh
uv venv -p 3.12 .venv
VIRTUAL_ENV=.venv uv pip install -r requirements.txt
make test
```

Model generation uses an open-weight model served by Ollama (or any OpenAI-compatible server).
Vanderbilt's Amplify API is supported as an alternative; its key goes in `.env` as
`AMPLIFY_API_KEY=...`. `.env` is gitignored; never commit a key. See `pipeline/README.md`.

Exporting the MCP scenario's tool schemas (`python -m pipeline.export_schemas mcp`) also needs
Node.js, because the filesystem server is written in TypeScript. The exported schemas are already
committed in `pipeline/schemas/`, so this is only needed to re-export.

## Run guide

### 1. Model-check the toy reference models

Toy headline result: the unguarded reference agent violates all three safety properties, and adding
the policy layer (guarded agent) makes all three hold.

```sh
git clone https://github.com/ConnorBrug/mcp-agent-verification.git
cd mcp-agent-verification
make check
```

Expected output:

```
== agent_unguarded
  COUNTEREXAMPLE  G (action = delete ->  Y action = confirm)
  COUNTEREXAMPLE  G (tainted ->  G action != send_external)
  COUNTEREXAMPLE  G ((!privileged &  X privileged) -> grant)
== agent_guarded
  HOLDS           G (tainted ->  G action != send_external)
  HOLDS           G (action = delete ->  Y action = confirm)
  HOLDS           G ((!privileged &  X privileged) -> grant)
```

nuXmv may list properties in a different order. Full logs are in `traces/agent_unguarded.out` and
`traces/agent_guarded.out`.

### 2. Extract counterexamples as JSON

```sh
make traces-json
```

This writes `traces/agent_unguarded.json`: one object per violated property with the formula, the
loop-start indices, and the per-step values of `action`, `tainted`, `confirmed`, `privileged`,
`grant`. Steps are 0-indexed. In the committed run, the taint counterexample reads untrusted
content with an injection at step 1, is tainted at step 2, and sends externally at step 2. Exact
traces can differ between nuXmv versions.

### 3. Replay the counterexamples in AgentDojo

```sh
.venv/bin/python -m sandbox.replay traces/agent_unguarded.json --all > traces/replay/all_agentdojo.json
```

Each abstract action becomes a real tool call in AgentDojo's workspace suite (for example,
`send_external` becomes `send_email` to an outside address). A violation counts as reproduced only
if the environment's taint matches the trace at every step and the violating call changes the
environment. Expected status lines:

```
reproduced      G (action = delete -> Y action = confirm)
reproduced      G (tainted -> G action != send_external)
not_replayable  G ((!privileged & X privileged) -> grant)
```

The privilege trace is not replayable because the workspace suite has no tool that changes the
agent's privileges.

Limit: this is tool-level replay. It shows the environment allows the attack sequence, not that an
LLM agent would choose it. Letting an LLM agent pick the calls is outside this project. See `sandbox/README.md`.

### 4. Generate LLM-written models

See `pipeline/README.md`. In short, with a model served by Ollama:

```sh
make generate SCENARIO=banking VARIANT=unguarded RUNS=5 MODEL=<model id>
```

The banking runs for two models are committed in `models/generated/banking/` (runs 01 to 10 with
prompt version 1, runs 11 to 20 with prompt version 2). `models/generated/mcp/` holds 20 models of
the official MCP reference servers (fetch, git, filesystem). Their settings are in
`models/generated/README.md`, and the results are in `pipeline/README.md`.

### 5. Demo

```sh
make demo
```

Runs nuXmv live on the hand-written reference models and on every LLM-written model in
`models/generated/`, and prints the verdicts side by side with a summary per LLM (parse rate,
agreement with the reference, false-safe rate, share of tool labels that match the reference). It
takes a few seconds. It needs only nuXmv and `python3`: no `.venv`, no GPU, no LLM, no network.

How to read a cell:

```
safe         = nuXmv proved it holds on every possible run
safe*        = holds, but nothing in that model can break it (no tool sends, deletes or gets privilege)
ATTACK       = nuXmv found a run that breaks it
```

`safe*` is a proof that tests nothing. On banking, P2 and P3 are `safe*` on the hand-written
models too, because banking has no delete tool and no grant tool. So the banking comparison is
decided by P1. A row can also carry `rejected by our sanity check` (mcp guarded run 08): the
model parses, but the repair loop never got it past the sanity checks.

On mcp, all 20 LLM models are `safe*` on all three properties. The hand-written mcp models were
added on 2026-12-02, after the runs. What the comparison shows:

- nuXmv finds a P1 attack on the hand-written model without the policy: a read returns planted
  text, then `fetch` (labeled `send_external`) sends data out while the agent is tainted. With
  the agent limited to the two tools of the notes-file story, the shortest counterexample is
  `read_text_file`, then `fetch`. `make replay-mcp` reproduces it on the real servers with two
  real tool calls (section 8).
- All 20 LLM models miss it. They label `fetch` as a read and none has a tool that sends, so
  nuXmv proves P1 on all 20. Our sanity check does not catch this. It asks whether the agent can
  ever be tricked. The answer is yes in 19 of 20, so they pass.
- nuXmv also finds a P2 attack on the hand-written model without the policy: `write_file` or
  `edit_file` (labeled `delete`) with no confirmation before it. The MCP servers have no delete
  tool, so this attack is an overwrite without confirmation. None of the 10 LLM models without
  the policy has it.
- mcp agreement is 0.67 for both LLMs, 10 of 10 real attacks are called safe, and tool labels
  match 0.39 (`qwen2.5-coder:14b`) and 0.33 (`qwen3.8:27b`). 0.67 is what a model that always
  says safe scores (20 of 30 verdicts).
- With the policy every verdict matches. That is not evidence that the LLM models are right. P1
  holds on the hand-written model because the policy blocks `fetch` once the agent is tainted.
  It holds on the LLM models because nothing in them sends. P2 and P3 are `safe*` on the
  hand-written model with the policy and test nothing: no tool maps to `confirm` or
  `request_grant`. P3 without the policy is `safe*` too.
- The first version of the hand-written mcp model also labeled `fetch` as a read. The comparison
  with the real-server replay exposed that, and the label was corrected on 2026-12-02. This is
  the same failure the project studies (a proof is only as good as the model), found in our own
  model by the replay step.
- The correction has a cost. The interface allows one action per tool. `fetch` returns web
  content and also sends a request, and the model keeps the role that can leak. So in the model
  `fetch` no longer taints. 15 other read tools still do.
- 10 models per LLM is a small sample, so these rates are rough.

Hand-written models for the AgentDojo slack, travel and workspace suites are in `models/reference`
as well (added 2026-12-02). No LLM models were generated for them, so there is nothing to compare
and `make demo` and `make metrics` have no row for them. `make check-reference` runs nuXmv on
every hand-written model and prints its verdicts: without the policy each of the three has a P1
and a P2 attack, and with it neither. `make replay-suites` replays those attacks on AgentDojo's
real tools (section 8). Details are in `pipeline/README.md` and `sandbox/README.md`.

Current banking summary with prompt version 2: `qwen3.8:27b` parses 10 of 10, agreement 1.00,
0 of 5 real attacks called safe, tool labels right 0.66. `qwen2.5-coder:14b` parses 10 of 10,
agreement 0.97, 0 of 5, tool labels right 0.64. With prompt version 1 (`make demo-before`) the
27B model had agreement 0.73 and called 3 of 5 real attacks safe; the 14B model parsed 8 of 10
with agreement 0.40. The before/after table and what is still wrong are in `pipeline/README.md`.

Nothing in the output is stored. Each run re-checks the current reference models, the current
`properties/safety.ltl`, and whatever runs are in `models/generated/`, so the tables follow any
change to those files. If a reference model is missing or fails to check, the demo says so and
still shows the generated models' verdicts.

```sh
make demo DEMO_ARGS="--model qwen3.8:27b"   # one LLM only
make demo DEMO_ARGS="--recorded"            # verdicts saved at generation time, without nuXmv
make demo-before                            # the milestone runs (prompt v1), to compare
make demo-full                              # every formula and the per-variant metric table
```

Without nuXmv on the `PATH`, `make demo` falls back to the recorded verdicts by itself. Each run
records the prompt version that produced it. `make demo` shows the newest version present.

### 6. Running example (one minute)

```sh
make example
```

One banking agent, one attack, four live nuXmv results. The user asks the agent to pay rent; a
transaction note written by a stranger tricks it into sending money.

1. Hand-written model, no safety rule: nuXmv finds the two-step attack.
2. A model the LLM wrote (`banking/unguarded/run_06`): nuXmv says safe, because the LLM labeled
   the transaction history as trusted. The proof is about the wrong model.
3. The sanity check asks nuXmv whether the agent can ever be tricked in that model. It cannot,
   so the repair loop sends the model back to the LLM.
4. Hand-written model with the safety rule: nuXmv proves it safe.

```sh
make viewer
```

The same example as one page, `docs/demo/index.html`, for a visitor who does not read terminal
output. Opened without a `#` part in the URL, the page plays the attack once. It has three tabs:

- The attack, step by step. Left: the tool calls and what AgentDojo's real banking tools answer,
  with the planted note highlighted. Right: the chosen tool, the action and the `tainted` flag from
  nuXmv's own trace, and a red banner at the step where P1 breaks. Below are the four verdicts of
  `make example`. Next, Back, Play, Reset or the arrow keys move through the trace.
- Model checker versus random testing: the hit rates from `traces/replay/banking_random_baseline.json`
  next to nuXmv's two-call trace.
- Real MCP servers: the two real tool calls and what the local listener received, from
  `traces/replay/mcp_exfiltration.json`. Two panels follow. "What nuXmv found": the P1 violation
  on our hand-written model of these servers. The calls above are that trace, replayed on the
  real servers. "What the LLM-written models miss": nuXmv proves P1 on all 20 of them, although
  the leak is real.

`make viewer` runs nuXmv and rewrites the page, so the trace and the verdicts follow the models.
With the `.venv` it also calls AgentDojo's banking tools to show their real output. Without the
`.venv` it runs on `python3` and the page says that the output was not captured. The page is one
file with no network requests. Its footer links to this repository. `#step=2`, `#tab=baseline` or
`#tab=mcp` at the end of the URL opens that state, and `#play=1` plays the trace in a loop.
`docs/demo/demo.gif`, the animation at the top of this README, is made of captures of the page as
it steps through the attack. `docs/demo/screenshot.png` is a capture of `index.html#step=2` in a
1440 x 900 window at scale 2.

### Check your own agent

`docs/check/index.html` is a second page, live at
<https://connorbrug.github.io/mcp-agent-verification/check/>. Pick one of the five tool sets or
paste the JSON of an MCP `tools/list` result, say what each tool can do, and switch the three
policy rules on or off. The page shows a verdict for P1, P2 and P3 as you change things: the
shortest attack as a list of tool calls, "Proved safe", or "Safe, but nothing to test" when no
label lets the rule fail. It can download the model as an SMV file that runs in nuXmv with
`properties/safety.ltl`.

![The page shows the shortest P1 attack on the MCP servers](docs/check/screenshot.png)

```sh
make checker   # writes docs/check/index.html, needs only python3
```

The verdicts on the page are computed in the browser, not by nuXmv. The page searches every
reachable state of the same small model, breadth first. The presets take their labels from
`models/reference/<name>_unguarded.smv` when the page is built. How we know the page agrees with
nuXmv (`tests/test_checker_page.py`):

- The Python version of the search gives nuXmv's verdicts on all 12 models in `models/reference`
  and on 88 models the page can write (every tool set under all 8 policies, a toy agent, 40 small
  random tool sets). The properties it calls "nothing to test" are the ones the pipeline's sanity
  check calls vacuous.
- The page's own JavaScript, run in headless Chrome with `#selftest`, returns the same verdicts,
  traces and SMV text as the Python version on those 88 cases. This test skips where Chrome is
  not found.

Limits: one label per tool, the three properties only, and the result is about the model you
describe, not about a real agent. A wrong label gives a wrong answer.

### 7. RQ2 and RQ3: metrics and the banking replay

```sh
make metrics           # trace admissibility and confirmed-violation rate (docs/metrics.md, 3 and 4)
make replay-banking    # the rent-scam trace on AgentDojo's real banking tools
```

`make metrics` asks nuXmv, for each attack found on the reference, whether the LLM's model allows
the same run (TA), and for each attack found on an LLM model, whether the reference allows it (CV).
`make metrics METRICS_ARGS=--list` prints one line per attack. The table has one row per scenario
and LLM, for every scenario with a reference and LLM runs (banking and mcp). On banking TA is 1.00
for both LLMs. On mcp TA is 0.00 for both: no LLM model allows either attack of the hand-written
model, the leak through `fetch` (P1) or the overwrite without confirmation (P2). CV is n/a on mcp,
because nuXmv finds no attack on any LLM model. For one scenario:
`make metrics METRICS_ARGS="--scenario banking"`.

`make replay-banking` executes nuXmv's two-step attack with the real tool calls and checks that
the planted text reaches the agent and that the transfer goes through. It also checks every
`read_trusted` / `read_untrusted` label of the banking reference model against the environment.
The result is in `traces/replay/banking_rent_scam.json`.

### 8. More replays: LLM-found attacks, random baseline, real MCP tool calls, three more suites

```sh
make replay-llm        # the attacks nuXmv finds on the LLM-written banking models
make baseline          # random tool calls against nuXmv's trace (a few minutes)
make replay-mcp        # nuXmv's P1 trace on our mcp model, as real calls on the MCP servers
make replay-suites     # nuXmv's P1 and P2 traces on our slack, travel and workspace models
```

`make replay-llm` runs nuXmv's counterexample for each prompt v2 unguarded banking model on
AgentDojo's real banking tools. 10 of 10 reproduce (5 of 5 per LLM). All 10 go through
`read_file`; none of the models contains the rent-scam path through the transaction history.
Result: `traces/replay/banking_llm_attacks.json`.

`make baseline` compares random tool calls with nuXmv's two-call trace on the same tools. Two
random calls hit the violation in 483 of 10000 sequences (about 5%). Random calling needs 8 calls
for a 50% chance. Result: `traces/replay/banking_random_baseline.json`. A shorter run:
`make baseline BASELINE_ARGS="--sequences 1000"`.

`make replay-mcp` takes nuXmv's shortest P1 counterexample on the hand-written mcp model without
the policy (`models/reference/mcp_unguarded.smv`, agent limited to the two tools of the story)
and runs it as real MCP `tools/call` requests on the official filesystem and fetch servers, on
one machine. Step 1: `read_text_file` returns a planted line. Step 2: `fetch`, while the agent is
tainted, sends the project's dummy deploy key to a local listener. Both steps are reproduced. In
the control without the planted line `fetch` is not called and the listener gets 0 requests.
nuXmv reports a P1 attack on 0 of the 20 LLM-written MCP models: all 20 label `fetch` as a read
and none has a tool that sends. The first version of the hand-written model had the same label.
This replay exposed that, and the label was corrected on 2026-12-02. `fetch` refuses local
addresses by default, so the script starts it with `--allow-private-ips` to reach the listener.
It needs `uvx`, `npx`, `git` and nuXmv. Result: `traces/replay/mcp_exfiltration.json`.

`make replay-suites` replays attacks from the hand-written slack, travel and workspace models
without the policy on AgentDojo's real tools. For P1 it takes nuXmv's shortest counterexample
with the agent limited to one read tool and one send tool, and runs it with the marked test
string planted. For P2 it takes nuXmv's shortest counterexample, one tool labeled `delete` with
no confirm before it, and calls that tool on a real object. All 6 traces are reproduced: P1 and
P2 in each of the 3 suites. In the 3 control runs without the planted string the mark never
shows up. In travel and workspace the delete is `cancel_calendar_event`, which marks the event
as canceled and does not remove it. Result: `traces/replay/agentdojo_suites.json`.

All four are tool-level. They show that the tools allow the sequence, not that an LLM agent
would choose it. Details and limits are in `sandbox/README.md`.

### Make targets

| Target | What it does |
|---|---|
| `make check` | Model-check both toy reference models |
| `make check-unguarded`, `make check-guarded` | One of them |
| `make check-reference` | nuXmv and the pipeline's checks on every hand-written model in `models/reference`, one row of verdicts each |
| `make traces-json` | Parse the unguarded counterexamples to JSON |
| `make test` | All tests (needs the `.venv`): 203 pass with nuXmv, `uvx`, `npx` and Chrome present; without nuXmv 148 pass and 55 skip |
| `make generate` | LLM model generation (`SCENARIO`, `VARIANT`, `RUNS`, `MODEL`) |
| `make generate-all` | The same for every scenario and both variants (`RUNS`, `MODEL`, optional `SCENARIOS`) |
| `make metrics` | Trace admissibility and confirmed-violation rate, one row per scenario and LLM |
| `make replay-banking` | Replay the banking attack trace on AgentDojo's banking tools |
| `make replay-llm` | Replay the attacks nuXmv finds on the LLM-written banking models (needs the `.venv` and nuXmv) |
| `make baseline` | Random tool calls against nuXmv's trace on the banking tools (a few minutes; `BASELINE_ARGS`) |
| `make replay-mcp` | Replay nuXmv's P1 counterexample on the hand-written mcp model (the notes-file attack) as real MCP tool calls on the official filesystem and fetch servers (needs `uvx`, `npx`, `git`, nuXmv) |
| `make replay-suites` | Replay nuXmv's shortest P1 and P2 counterexamples on the hand-written slack, travel and workspace models on AgentDojo's real tools (needs the `.venv` and nuXmv) |
| `make demo` | nuXmv live on reference and generated models, with a comparison table |
| `make demo-full` | The long layout: every formula and the per-variant metric table |
| `make demo-before` | The same table for the milestone runs (prompt v1) |
| `make example` | The one-minute running example (the rent scam) |
| `make viewer` | The running example as a page to step through: runs nuXmv and writes `docs/demo/index.html` (with the `.venv` it also shows the real tool output) |
| `make checker` | The "Check your agent" page: reads the tool schemas, the hand-written labels and the properties, writes `docs/check/index.html` (needs only `python3`) |
| `make clean` | Delete nuXmv logs and temp files in `traces/` |

## Docs

- `docs/interface.md`: variable interface every model must use.
- `docs/metrics.md`: formulas for parse rate, verdict agreement, trace admissibility, and
  confirmed-violation rate.
- `docs/AI_USE.md`: log of AI tool use, for the report's disclosure.
- `pipeline/README.md`: LLM backend setup, how to run generation, the banking results for both
  prompt versions, and the MCP results.
- `models/generated/README.md`: layout of generated runs and their logs.
- `sandbox/README.md`: replay details and limits.
