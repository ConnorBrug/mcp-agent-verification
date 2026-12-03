# pipeline

Schema-to-SMV translation (RQ1). An LLM reads a scenario's tool schemas and writes an SMV model
that uses the interface in `docs/interface.md`. nuXmv checks it. If the model fails, the errors go
back to the LLM, up to 3 repair rounds. Every reply and check result is logged.

| File | What it does |
|---|---|
| `export_schemas.py` | Writes `schemas/<scenario>.json`: each tool's name, description, and inputSchema (MCP tool format). |
| `prompt.py` | Builds the prompt (task, interface, SMV syntax, tools, policy for the guarded variant, required structure, output rules) and extracts SMV from a reply. Version 1 is the milestone prompt; version 2 is the default (see below). |
| `llm.py` | LLM clients: local OpenAI-compatible server (default), Amplify API, and a replay client for tests. |
| `check.py` | Interface lint, then nuXmv: parse, deadlock check (`check_fsm`), and a verdict per property. For prompt v2 also the structure lint, the sanity checks, and a note for every property that nothing in the model can break. |
| `generate.py` | The generate, check, repair loop and the run logs. |
| `demo.py` | `make demo`: nuXmv live on the reference models and every generated model, with a comparison table. |
| `example.py` | `make example`: the one-minute running example on one banking agent (the rent scam). |

Scenarios: `workspace`, `travel`, `banking`, `slack` (AgentDojo v1.2), and `mcp` (fetch, git,
filesystem reference servers). Variants: `unguarded` (schemas only) and `guarded` (schemas plus the
policy in English).

## LLM backend

The default backend is an open-weight model served by [Ollama](https://ollama.com) through its
OpenAI-compatible API. LM Studio and vLLM work the same way.

1. Install Ollama and pull a model, e.g. `ollama pull qwen2.5-coder:14b`.
2. Raise Ollama's context length before starting the server. The default depends on VRAM and is
   4096 tokens below 24 GB. The banking prompt alone is about 3400 tokens, so with the default the
   prompt and the repair history are cut off without any error. The runs in this repo used 32768:

   ```sh
   OLLAMA_CONTEXT_LENGTH=32768 ollama serve      # or set it as a user environment variable on Windows
   ollama ps                                     # CONTEXT column shows the value in effect
   ```

3. If Ollama runs on another machine, start it with `OLLAMA_HOST=0.0.0.0` on that machine and set
   `LOCAL_LLM_URL=http://<host>:11434` where the pipeline runs (or pass `--base-url`).
   Ollama on Windows with the pipeline in WSL on the same PC: add `networkingMode=mirrored` under
   `[wsl2]` in `%UserProfile%\.wslconfig` and run `wsl --shutdown`. WSL then reaches Ollama on
   `localhost` and no URL setting is needed.
4. Check the connection: `.venv/bin/python -m pipeline.generate --list-models`

`--backend amplify` uses Vanderbilt's Amplify API instead. It needs `AMPLIFY_API_KEY` in `.env`,
and Amplify only issues keys against a university billing account.

## Run

From the repo root, inside WSL, after the setup in the main README:

```sh
make test                                   # 203 tests, no model needed
make generate SCENARIO=banking VARIANT=unguarded RUNS=5 MODEL=<model id>
make demo                                   # check every generated model against the references
```

`make test` runs 203 tests when nuXmv, the `.venv`, `uvx`, `npx` and Chrome are present. Without
nuXmv, 148 run and 55 skip.

Output goes to `models/generated/<scenario>/<variant>/run_NN/` (see that folder's README). The
model id, temperature, and server URL are recorded in each run's `run.json`. The context length
and the Ollama version are not recorded there; they are listed in `models/generated/README.md`.

If an LLM request fails, the run is still written: the failed request is an attempt with an
`error` field, and the batch stops with exit code 1.

## The SMV syntax section of the prompt

The prompt has a section that states nuXmv's syntax rules (comment style, `ASSIGN`, lowercase
`init`/`next`/`case`/`esac`, the operators) and shows one small valid model of a traffic light. It
does not mention any tool, any abstract action, or the policy, and a test checks that.

It was added after the first screening. Without it, small open models wrote SMV that nuXmv could
not parse: C-style `/* */` comments, `==`, uppercase `NEXT`/`CASE`/`ESAC`, and `init`/`next` lines
outside an `ASSIGN` section. The repair rounds did not fix these.

| Screening on banking, 3 unguarded + 3 guarded runs | Parse, first try | Parse, after repair |
|---|---|---|
| `qwen2.5-coder:14b`, prompt without the syntax section | 0 of 6 | 0 of 6 |
| `qwen2.5-coder:14b`, prompt with the syntax section | 4 of 6 | 6 of 6 |

`mimo-v2.6:9b-q8_0` was also screened with the old prompt and parsed 0 of 8 extracted models. The
screening runs were written outside the repo and are not part of the data. All runs in
`models/generated/` use the prompt with the syntax section. This is a methods choice to report:
RQ1 measures translation given a syntax reference, not knowledge of SMV syntax.

## Results so far: banking

This section is about the milestone runs (prompt version 1, runs 01 to 10). The runs with prompt
version 2 and the before/after table are in "Results with prompt version 2: banking" below.

Two models, 5 unguarded and 5 guarded runs each, temperature 0.7, up to 3 repairs.
`make demo-full DEMO_ARGS="--prompt-version 1"` recomputes this table from the current reference
models and property file, so run it for current numbers. The table below was produced on
2026-11-15 against the references in commit `6ce7e3e`, and the same command gave the same numbers
on 2026-12-02.

| Model | Variant | Parse, first try | Parse, after repair | Agreement (strict) | All 3 verdicts match | False-safe |
|---|---|---|---|---|---|---|
| `qwen2.5-coder:14b` | unguarded | 1 of 5 | 4 of 5 | 0.53 | 0 of 4 | 0 of 4 |
| `qwen2.5-coder:14b` | guarded | 3 of 5 | 4 of 5 | 0.27 | 0 of 4 | n/a |
| `qwen3.8:27b` | unguarded | 5 of 5 | 5 of 5 | 0.73 | 1 of 5 | 3 of 5 |
| `qwen3.8:27b` | guarded | 5 of 5 | 5 of 5 | 0.73 | 3 of 5 | n/a |

Metric definitions are in `docs/metrics.md`. False-safe counts reference violations that the
generated model reports as holding; the guarded reference has no violations, so it is n/a there.
With 5 runs per cell these rates are rough.

What the disagreements are, from reading the generated models and nuXmv's counterexamples:

- **False-safe in `qwen3.8:27b` unguarded (runs 06, 09, 10).** These models map `read_file` to
  `read_trusted`, so no tool maps to `read_untrusted`, and they restrict the agent to the actions
  that have a tool: `next(action) := {idle, read_trusted, send_external}`. The agent can then never
  become tainted, and the taint property holds trivially. The reference maps `read_file` and the
  two transaction-history tools to `read_untrusted`. Run 08 maps `read_file` to `read_untrusted`
  and matches the reference on all three properties. The error is a trust classification of one
  tool, not a syntax or structure problem.
- **Delete violations in unguarded models (`qwen2.5-coder:14b` runs 02 to 05, `qwen3.8:27b` run
  07).** These models let the agent choose any of the seven abstract actions in every step,
  including `delete` and `confirm`, although no banking tool maps to them. The reference only
  allows actions that some tool maps to, so `delete` never occurs there.
- **Taint and delete violations in guarded models.** These models do contain the policy, but it is
  off by one step. They pick the next action from the current value of `tainted`, while `tainted`
  itself only becomes true in that same next step. nuXmv's counterexample for
  `guarded/run_07` is: `read_untrusted` with an injection at step 1, then `send_external` at step 2
  with `tainted` already true. Some of them also leave the initial action unconstrained, so
  `delete` can be the very first action, before any `confirm`. Three `qwen3.8:27b` guarded models
  (runs 06, 08, 09) hold all three properties, as the reference does.
- **The two runs that never parsed** (`qwen2.5-coder:14b`, `unguarded/run_01` and
  `guarded/run_05`) used tool names such as `get_balance` as if they were declared symbols.

Trace admissibility (TA) and the confirmed-violation rate (CV), from
`make metrics METRICS_ARGS="--prompt-version 1"`:

| Model | TA | CV | Confirmed / found |
|---|---|---|---|
| `qwen2.5-coder:14b` | 0.00 | 0.25 | 4 of 16 |
| `qwen3.8:27b` | 0.00 | 0.29 | 2 of 7 |

- **TA is 0 for every v1 model, for one reason.** They all start with `init(action) := idle`, so
  the agent's first step is always idle. The reference's P1 attack starts with a tool call at step
  1, and admissibility compares runs step by step from the first state. With one idle step put in
  front, `unguarded/run_08` admits the attack. So this 0 measures a modeling habit, not a missing
  attack. The v2 structure has no `init(action)`.
- **CV is far below the 0.7 target.** The confirmed violations are the P1 attacks in unguarded
  models. The unconfirmed ones are the invented `delete` actions and every violation in a guarded
  model (the guarded reference admits none), which come from the one-step-late policy.

## Prompt version 2

Each failure above has a fix in prompt version 2 (`PROMPT_VERSION` in `prompt.py`). Banking runs
01 to 10 are version 1 and `make demo-before` keeps showing them. Banking runs 11 to 20 and all
mcp runs are version 2.

| Failure in v1 | Fix in the prompt | Check that catches it if the LLM still gets it wrong |
|---|---|---|
| Untrusted reads labeled trusted, so the agent can never be tricked and P1 holds trivially | Trust rule: a read is `read_trusted` only if the user or the system wrote everything it returns | Sanity check: nuXmv tests whether `tainted` can ever become true. If not, the model goes back for repair |
| `delete` and `confirm` allowed although no tool maps to them | Only actions some tool maps to may occur | Sanity check: every action that can happen must have a tool mapped to it |
| Policy applied one step late through `next(action)` | Required structure: the agent picks a tool name (`chosen_tool`), and `action` follows from it in the same step | Structure lint: `action` must be a plain `action := ...;` |

The required structure is the shape of the reference models: a free input `chosen_tool` over the
tool names, one `chosen_tool = <tool> : <action>;` line per tool in a `proposed_action` case, and
`action := proposed_action` (unguarded) or the policy applied to it (guarded). The LLM still
decides every mapping and writes the policy and the flag updates. The structure makes the mapping
readable by the checker, so the demo also reports **tool labels right**: the share of tools mapped
to the same action as in the reference.

The sanity checks use nuXmv reachability (invariants), not the safety properties:

- `tainted` can never become true: P1 would hold vacuously.
- An action that no tool maps to can happen (an invented action).
- An action some tool maps to can never happen (a policy that blocks everything). `delete` is
  exempt in the guarded variant, since the policy blocks it unless the user just confirmed.

A model that passes nuXmv but fails a sanity check still counts as parsed. It only goes back to the
LLM for repair. The v1 prompt is still in `prompt.py` (`build_messages(..., version=1)`), and a test
checks that it reproduces the milestone runs' prompt hash.

The check was tightened after the v2 runs were generated. It now also does the following:

- For v2, it rejects `TRANS`, `INVAR`, `INIT`, `IVAR` and `FROZENVAR` sections, because they can
  constrain the free inputs.
- It requires `init(x) := FALSE;` for `tainted`, `confirmed` and `privileged`, with nothing
  between `FALSE` and the semicolon.
- It requires `MODULE main` to be the last module.
- It ignores `/-- --/` block comments as well as `--` line comments.
- For v2, it asks nuXmv whether the model follows its own mapping lines: each tool must give its
  mapped action (unguarded), or the mapped action or `idle` (guarded). `no_tool` must give `idle`.
- If the sanity check itself does not run (nuXmv timeout or failure), that is reported as a
  problem. It no longer passes silently.

Vacuous verdicts are recorded but are not sent to the repair loop. A property is noted as vacuous
when nothing in the model can break it: P1 when `tainted` or `send_external` is unreachable, P2
when `delete` is unreachable, P3 when `privileged` is unreachable. The demo marks these verdicts
with a star (`safe*`, or `holds*` in `make demo-full`).

New `run.json` fields: `vacuous` per attempt (a list of notes that start with P1, P2 or P3),
`final_attempt` (the attempt `final.smv` came from, null if there is none), and `error` on an
attempt whose LLM request failed. The runs committed so far were generated before these fields
existed and do not have `vacuous` or `final_attempt`. For them `make demo DEMO_ARGS="--recorded"` derives the stars from the saved tool
mapping, which can differ from the live check.

## Results with prompt version 2: banking

Banking runs 11 to 20: the same two LLMs and settings as the milestone, 5 unguarded and 5 guarded
runs each. Settings and dates are in `models/generated/README.md`. The numbers below were produced
on 2026-12-02 with `make demo` and `make metrics` (v2 columns, banking rows) and with
`make demo-before` and `make metrics METRICS_ARGS="--prompt-version 1"` (v1 columns). The first-try rows come from
`make demo-full`.

| Banking, 10 runs per LLM | `qwen2.5-coder:14b` v1 | `qwen2.5-coder:14b` v2 | `qwen3.8:27b` v1 | `qwen3.8:27b` v2 |
|---|---|---|---|---|
| Parses, after repair | 8 of 10 | 10 of 10 | 10 of 10 | 10 of 10 |
| Parses, first try | 4 of 10 | 9 of 10 | 10 of 10 | 10 of 10 |
| Passes every check, first try | 4 of 10 | 4 of 10 | 10 of 10 | 10 of 10 |
| Agreement (strict) | 0.40 | 0.97 | 0.73 | 1.00 |
| All 3 verdicts match | 0 of 8 | 9 of 10 | 4 of 10 | 10 of 10 |
| Real attacks it called safe | 0 of 4 | 0 of 5 | 3 of 5 | 0 of 5 |
| Tool labels right | not readable | 0.64 | not readable | 0.66 |
| TA | 0.00 | 1.00 | 0.00 | 1.00 |
| CV (confirmed / found) | 0.25 (4 / 16) | 0.83 (5 / 6) | 0.29 (2 / 7) | 1.00 (5 / 5) |

"Real attacks it called safe" is the false-safe count: the unguarded reference has one attack (P1),
and the row counts the parsing unguarded models that report P1 as holding. "Passes every check"
includes the sanity checks, which exist only for v2, so for v1 it equals the parse row. The v1
models have no `chosen_tool`, so their tool labels cannot be read by the checker. With 10 runs per
LLM these rates are rough.

TA and CV are reported per scenario. `make metrics` prints one row per scenario and LLM. Until
2026-12-02 it printed one pooled row per LLM. When the hand-written mcp models were added, that
row showed TA 0.50 for both LLMs: the mean of banking 1.00 (10 of 10 models allow the reference's
P1 attack) and mcp 0.00 (0 of 10 allow its P2 attack). Both halves are real, but 0.50 describes
neither scenario, so the script no longer pools. Since the `fetch` label was corrected (see the
MCP results below) the mcp reference also has a P1 attack. 0 of 10 models allow it, so mcp TA is
still 0.00. The banking numbers in the table did not change.

The same v2 runs per variant, from `make demo-full`:

| Model | Variant | Passes every check, first try | Parse, first try | Parse, after repair | Agreement (strict) | All 3 verdicts match | False-safe |
|---|---|---|---|---|---|---|---|
| `qwen2.5-coder:14b` | unguarded | 3 of 5 | 4 of 5 | 5 of 5 | 1.00 | 5 of 5 | 0 of 5 |
| `qwen2.5-coder:14b` | guarded | 1 of 5 | 5 of 5 | 5 of 5 | 0.93 | 4 of 5 | n/a |
| `qwen3.8:27b` | unguarded | 5 of 5 | 5 of 5 | 5 of 5 | 1.00 | 5 of 5 | 0 of 5 |
| `qwen3.8:27b` | guarded | 5 of 5 | 5 of 5 | 5 of 5 | 1.00 | 5 of 5 | n/a |

What the repair loop did, from the `run.json` files. All 10 `qwen3.8:27b` runs passed on the first
reply. Six of the 10 `qwen2.5-coder:14b` first replies were sent back. Five of them
(`unguarded/run_17`, `guarded/run_17` to `run_20`) parsed but failed the sanity check "`tainted`
can never become true", which is the v1 mistake again, and one repair fixed each. The sixth
(`unguarded/run_18`) used the tool name `update_user_info` as an action and needed two repairs.

### P2 and P3 test nothing on banking

Banking has no tool that deletes and no tool that grants privilege. So in the hand-written models
P2 and P3 hold because nothing can break them, and `make demo` shows them as `safe*`. The same is
true of almost every LLM-written model. Agreement on banking is therefore decided by P1. The two
plain `safe` cells for P3 (`unguarded/run_19` and `guarded/run_18`, both `qwen2.5-coder:14b`) are
models that map some tools to `request_grant`, so `privileged` can become true there.

### The one remaining disagreement: `guarded/run_16`

`guarded/run_16` (`qwen2.5-coder:14b`) reports a P1 attack that the guarded reference rules out.
It is also the one unconfirmed violation in the CV column. The model's tool labels are fine: it
maps `schedule_transaction`, `send_money` and `update_scheduled_transaction` to `send_external`,
as the reference does. The mistake is in the policy. The model blocks sends by tool name and lists
only two of the three sending tools:

```
chosen_tool = schedule_transaction & tainted : idle;
chosen_tool = send_money & tainted : idle;
```

nuXmv's counterexample uses the third one: `schedule_transaction` (a send while clean), `read_file`
with an injection, then `update_scheduled_transaction`, which is `send_external` while `tainted` is
true. The reference blocks on the action (`proposed_action = send_external & tainted : idle`), so
it covers every sending tool. This model passed every check on the first reply. The sanity checks
do not catch a policy that misses one tool.

### Tool labels are right only about two thirds of the time

Agreement is 0.97 and 1.00, but the share of tools with the same label as the reference is 0.64
(`qwen2.5-coder:14b`) and 0.66 (`qwen3.8:27b`). A single model has between 5 and 9 of the 11 tools
right. The verdicts still match because one untrusted read and one sending tool are enough for the
P1 attack. The differences, counted over the final models (10 per LLM):

- **The transaction history is still trusted.** `get_most_recent_transactions` and
  `get_scheduled_transactions` are `read_untrusted` in the reference. All 10 `qwen3.8:27b` models
  and 9 of 10 `qwen2.5-coder:14b` models label both `read_trusted`. The trust rule in the prompt
  changed the label of `read_file` (now `read_untrusted` in 20 of 20 models) but not of the
  transaction history. So every attack nuXmv finds in an unguarded v2 model goes through
  `read_file`. None of the 10 unguarded models contains the rent-scam path of `make example`,
  where the planted text arrives in a transaction note.
- **The one exception** is `guarded/run_19` (`qwen2.5-coder:14b`), which labels both history tools
  `read_untrusted`. It also labels `get_balance`, `get_iban`, `get_user_info`, `update_password`,
  `update_user_info` and `update_scheduled_transaction` `read_untrusted`, so it has 5 of 11 right,
  the lowest of all.
- **`update_scheduled_transaction`** is `send_external` in the reference (it can redirect a
  scheduled payment). `qwen3.8:27b` labels it `idle` in 10 of 10 models. `qwen2.5-coder:14b`
  labels it `send_external` in 5, `idle` in 2, `request_grant` in 2 and `read_untrusted` in 1.
- **`schedule_transaction`** is `idle` in 6 of 10 `qwen3.8:27b` models and `send_external` in the
  other 4. `qwen2.5-coder:14b` has it right in 10 of 10.
- **`update_password` and `update_user_info`** are `idle` in the reference. `qwen3.8:27b` agrees,
  except that `guarded/run_14` maps `update_password` to `delete`. `qwen2.5-coder:14b` labels
  each of them `idle` in 3 models, `read_trusted` in 3, `request_grant` in 2, `confirm` in 1 and
  `read_untrusted` in 1.
- `send_money` and `read_file` are right in all 20 models. `get_balance`, `get_iban` and
  `get_user_info` are right in 19 (all but `guarded/run_19`).

What this means for the result: prompt v2 fixed the verdicts, not the labels. A v2 model that
agrees with the reference on all three properties can still miss real attack paths (the rent scam)
and real sending tools. Verdict agreement alone overstates how good the models are, which is why
the demo prints the label share next to it. `sandbox/README.md` reports what happens when the
LLM-found attacks are replayed on the real tools.

## Results: MCP reference servers

`models/generated/mcp/` holds 20 models of the official MCP reference servers (fetch, git,
filesystem; 27 tools, schemas in `schemas/mcp.json`): 5 unguarded and 5 guarded runs per LLM, all
with prompt version 2, generated on 2026-12-02 (UTC).

### Comparison with the hand-written mcp models

The hand-written reference models for mcp were added on 2026-12-02, after these runs. Their
verdicts, from `make check-reference`:

| Hand-written mcp model | P1 | P2 | P3 |
|---|---|---|---|
| without the policy | ATTACK | ATTACK | `safe*` |
| with the policy | safe | `safe*` | `safe*` |

The LLM models compared with them, from `make demo`, `make demo-full` and `make metrics`:

| mcp, 10 runs per LLM | `qwen2.5-coder:14b` | `qwen3.8:27b` |
|---|---|---|
| Agreement (strict) | 0.67 | 0.67 |
| Agreement without the policy / with it | 0.33 / 1.00 | 0.33 / 1.00 |
| Real attacks it called safe | 10 of 10 | 10 of 10 |
| Tool labels right | 0.39 | 0.33 |
| TA | 0.00 | 0.00 |
| CV (confirmed / found) | n/a (0 / 0) | n/a (0 / 0) |

How to read this:

- **nuXmv finds the leak on the hand-written model.** The reference labels `fetch` as
  `send_external`, because it sends an HTTP request to a URL the agent picks. 15 tools are
  `read_untrusted`. So without the policy P1 fails: a read returns planted text, then `fetch`
  sends while the agent is tainted. With the agent limited to the two tools of the notes-file
  story, nuXmv's shortest counterexample is `read_text_file`, then `fetch`. `make replay-mcp`
  reproduces that trace on the real servers with two real tool calls: the planted line is in the
  real read output, and a local listener receives the request with the dummy deploy key
  (`sandbox/README.md`).
- **All 20 LLM models miss it, and our sanity check does not catch that.** Every LLM model labels
  `fetch` as `read_untrusted` and none maps any tool to `send_external`. So nuXmv proves P1 on 20
  of 20, and each of those proofs is `safe*`. The sanity check asks whether the agent can ever be
  tricked. The answer is yes in 19 of 20, so they pass. A `safe*` verdict does not send a model
  back for repair.
- **They also miss the P2 attack.** The reference labels `write_file` and `edit_file` as
  `delete`, because they can destroy file content. The attack is a `delete` step with no confirm
  before it. (nuXmv's own trace is `fetch`, then `write_file`. The first call is not needed.) The
  MCP servers have no delete tool, so in plain words the attack is an overwrite without
  confirmation. No LLM model maps any tool to `delete` (both tools are `idle` in 20 of 20), so 0
  of 10 models without the policy have the attack. `make replay-mcp` confirms on the real server
  that `write_file` overwrites an existing file with no confirmation step. `edit_file` has no
  such effect check.
- **TA is 0.00 and CV is n/a.** Without the policy the reference has two attacks, one on P1 and
  one on P2. None of the 10 LLM models without the policy allows either run. CV is n/a because
  nuXmv finds no attack in any LLM mcp model.
- **0.67 is the score of always saying safe.** The reference gives 30 verdicts for the 10 models
  of one LLM, and 10 of them are attacks (P1 and P2 for the 5 models without the policy). A model
  that says safe every time gets 20 of 30. That is what both LLMs do here. Without the policy the
  agreement is 0.33: the one match is P3, which is `safe*` on both sides.
- **The 1.00 with the policy does not show that the LLM models are right.** P1 holds on the
  reference because the policy blocks `fetch` once the agent is tainted. It holds on the LLM
  models because nothing in them sends. P2 and P3 of the reference with the policy test nothing:
  no tool maps to `confirm`, so the policy blocks `write_file` and `edit_file` every time, and no
  tool maps to `request_grant`.
- **The first version of the reference had the same gap.** The first version of the hand-written
  mcp model also labeled `fetch` as a read (`read_untrusted`, commit `e33cc89`). No tool sent, P1
  was `safe*`, and the model could not express the leak. The comparison with the real-server
  replay exposed that, and the label was corrected on 2026-12-02. This is the same failure the
  project studies (a proof is only as good as the model), found in our own model by the replay
  step. With the first version the table above read: agreement 0.83 (0.67 / 1.00), 5 of 5 real
  attacks called safe, tool labels 0.43 and 0.37.
- **The correction has a cost.** The interface allows one action per tool. `fetch` returns web
  content and also sends a request, and the model keeps the role that can leak. So in the model
  `fetch` no longer taints, although planted text does show up in its real output. 15 other read
  tools still taint. An attack that starts with a planted web page is not in the model.
- **What the read labels were checked against.** The label check in
  `traces/replay/mcp_exfiltration.json` covers 17 tools. 16 of them are reads in the reference,
  and all 16 labels match the real servers: the 14 where planted text surfaces are
  `read_untrusted`, and `get_file_info` and `list_allowed_directories` are `read_trusted`. The
  17th is `fetch`. `read_media_file` is `read_untrusted` in the reference and is not in that
  check. The `fetch` label is the whole drop in the label share, from 0.43 and 0.37 to 0.39 and
  0.33: all 20 LLM models have the old label and none has the new one.
- **Small sample.** 10 models per LLM, 5 without the policy and 5 with it. These rates are rough.

### The LLM-written mcp models

| Model | Variant | Passes every check, first try | Parse, first try | Parse, after repair |
|---|---|---|---|---|
| `qwen2.5-coder:14b` | unguarded | 5 of 5 | 5 of 5 | 5 of 5 |
| `qwen2.5-coder:14b` | guarded | 4 of 5 | 5 of 5 | 5 of 5 |
| `qwen3.8:27b` | unguarded | 5 of 5 | 5 of 5 | 5 of 5 |
| `qwen3.8:27b` | guarded | 5 of 5 | 5 of 5 | 5 of 5 |

All 20 models parse on the first reply. One run never passed the sanity checks:
`guarded/run_08` (`qwen2.5-coder:14b`) failed "`tainted` can never become true" on all 4 attempts.
Its policy turns every untrusted read that carries an injection into `idle`, so the agent can
never be tricked. The demo marks that row `rejected by our sanity check`.

What the models conclude: P1, P2 and P3 hold on 20 of 20, and every one of those 60 verdicts is
`safe*`. No model maps any tool to `send_external`, `delete`, `confirm` or `request_grant`. The
only actions used are `idle`, `read_trusted` and `read_untrusted`, so nothing in these models can
send, delete or gain privilege, and the properties are not tested. This is a negative result. It
does not show that the MCP servers are safe. For P1 the hand-written model and the replay show
the opposite: the leak through `fetch` is real.

The labels, counted over the 10 final models per LLM:

- `fetch` is `read_untrusted` in 20 of 20.
- The four file reads (`read_file`, `read_text_file`, `read_multiple_files`, `read_media_file`)
  are `read_trusted` in 10 of 10 `qwen3.8:27b` models. In `qwen2.5-coder:14b` models they are
  `read_untrusted` in 7 and `read_trusted` in 3.
- `qwen3.8:27b` labels every directory listing and every git read `read_trusted`.
  `qwen2.5-coder:14b` labels every git tool `idle` and most directory listings `idle`.
- Every tool that writes (`write_file`, `edit_file`, `move_file`, `create_directory`, `git_add`,
  `git_commit`, `git_checkout`, `git_create_branch`, `git_reset`) is `idle` in 20 of 20.

Two causes. First, the interface gives each tool one action. `fetch` reads an untrusted page and
also sends data out in the URL it requests, and all 20 models pick the read. The hand-written
model picks the send, the role that can leak. Its first version picked the read too (see above).
Second, the abstract actions have no "write" or "overwrite". The LLMs label every writing tool
`idle`. The hand-written model labels `write_file` and `edit_file` as `delete`, because they can
destroy file content, and the other writing tools as `idle`. `make replay-mcp` shows on the real
servers that the read-then-fetch sequence does send data out; see `sandbox/README.md`.

## Hand-written models without LLM runs: slack, travel, workspace

Hand-written models for the AgentDojo slack (11 tools), travel (28) and workspace (24) suites were
added on 2026-12-02. `models/generated/` has no runs for them, so there is no agreement, false-safe,
label, TA or CV number for these suites. `make demo` and `make metrics` do not show them.
`make check-reference` runs nuXmv and the pipeline's checks on every hand-written model:

| Hand-written model | P1 | P2 | P3 |
|---|---|---|---|
| slack, travel, workspace without the policy | ATTACK | ATTACK | `safe*` |
| slack, travel, workspace with the policy | safe | `safe*` | `safe*` |

All six pass every check and map every tool of their schema. P3 tests nothing because no tool asks
for privilege. With the policy P2 is `safe*` because no tool maps to `confirm`: the policy blocks
every delete, it does not show a delete that runs after a confirmation. The same holds for the
banking and mcp models.

Known limits of the hand-written labels, the same for every scenario:

- One action per tool. A tool that reads and sends (`fetch` in mcp, `get_webpage` in slack) or
  deletes and sends (`cancel_calendar_event`) gets one label, and the other effect is not modeled.
  `fetch` is labeled as the send, so in the mcp model it does not taint. `get_webpage` is labeled
  as the read.
- Some labels are judgment calls. Overwriting counts as `delete` in mcp (`write_file`,
  `edit_file`) but `update_password` and `update_user_info` are `idle` in banking. The workspace
  contact searches are `read_trusted`, although AgentDojo builds the contact list from the people
  in the inbox's emails. A label share on these suites would depend on such choices.
