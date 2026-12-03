# models/generated

SMV models produced by the LLM pipeline in `pipeline/`. Every model must follow `docs/interface.md`
so `properties/safety.ltl` runs against it unchanged.

Layout: `<scenario>/<variant>/run_NN/`

| File | Contents |
|---|---|
| `attempt_K.txt` | Raw LLM reply. K = 0 is the first try; 1 to 3 are repairs. |
| `attempt_K.smv` | SMV extracted from that reply, if any. |
| `final.smv` | The last extracted model. Metrics use this one. |
| `run.json` | Model id, temperature, prompt version and hash, schema source, and the check result of every attempt. |

## Runs in this folder

| Scenario | Runs | LLM | Prompt | Generated (UTC) |
|---|---|---|---|---|
| banking | `unguarded/run_01` to `run_05`, `guarded/run_01` to `run_05` | `qwen2.5-coder:14b` | v1 | 2026-11-16 |
| banking | `unguarded/run_06` to `run_10`, `guarded/run_06` to `run_10` | `qwen3.8:27b` | v1 | 2026-11-16 |
| banking | `unguarded/run_11` to `run_15`, `guarded/run_11` to `run_15` | `qwen3.8:27b` | v2 | 2026-12-02, 02:02 to 02:24 |
| banking | `unguarded/run_16` to `run_20`, `guarded/run_16` to `run_20` | `qwen2.5-coder:14b` | v2 | 2026-12-02, 02:24 to 02:27 |
| mcp | `unguarded/run_01` to `run_05`, `guarded/run_01` to `run_04` | `qwen3.8:27b` | v2 | 2026-12-02, 07:18 to 07:45 |
| mcp | `guarded/run_05` | `qwen3.8:27b` | v2 | 2026-12-02, 19:19 to 19:22 |
| mcp | `unguarded/run_06` to `run_10`, `guarded/run_06` to `run_10` | `qwen2.5-coder:14b` | v2 | 2026-12-02, 19:22 to 19:28 |

Note the run numbers: in the v1 banking runs the 14B model has the lower numbers; in the v2
banking runs and the mcp runs the 27B model has them. The times are `started_at` of the first run
to `finished_at` of the last run in each row. The v2 banking runs were made on 2026-12-01 local
time, which is 2026-12-02 in UTC.

mcp `guarded/run_05` was generated about 11.5 hours after `guarded/run_04`. `run.json` does not
record why the batch stopped there.

Settings shared by the v1 banking runs (01 to 10), including the ones `run.json` does not record:

| Setting | Value |
|---|---|
| Server | Ollama 0.40.16 on Windows 11, pipeline in WSL (Ubuntu 24.04), nuXmv 2.2.0 |
| Quantization | Q4_K_M (the default tag of both models) |
| Context length | 32768 tokens (`OLLAMA_CONTEXT_LENGTH`) |
| Temperature, reply cap | 0.7, 8000 tokens |
| Seed | none, so runs are not reproducible token for token |
| Repairs | up to 3 |
| Hardware | RTX 4080 16 GB. `qwen2.5-coder:14b` ran 93% on the GPU, `qwen3.8:27b` 65% GPU and 35% CPU |
| Prompt | version 1, with the SMV syntax section (`pipeline/README.md`). Hashes start `ecbdf3f0` (unguarded) and `0b64730c` (guarded) |

`guarded/run_10` was generated a few minutes after the others. The first attempt at it was lost
when the machine crashed before the run wrote any file, so it was run again. No run was discarded
for its content.

The model id in `run.json` is the Ollama tag. It names the model, not an exact build, so record
the digest from `ollama list` if a run has to be tied to one. For these runs: `9ec8897f747e`
(`qwen2.5-coder:14b`) and `aaee06c39dcf` (`qwen3.8:27b`).

Runs made with prompt version 2 or later record `prompt_version` in `run.json`; runs without it
are version 1.

### Settings of the prompt v2 runs

Banking runs 11 to 20 and mcp runs 01 to 10. Only the rows below differ from the table above.

| Setting | Value |
|---|---|
| Prompt | version 2 (trust rule, tool-only actions, required structure; `pipeline/README.md`) |
| Prompt hashes, banking | start `02f07eed` (unguarded) and `166c5151` (guarded) |
| Prompt hashes, mcp | start `69d3a7c7` (unguarded) and `5c6c7400` (guarded) |
| Schema source, banking | `agentdojo 0.1.35, suite banking, benchmark v1.2` (11 tools) |
| Schema source, mcp | `MCP reference servers via tools/list: mcp-fetch 2026.10.28, mcp-git 2026.10.28, secure-filesystem-server 2.1.0` (27 tools) |
| Server, banking runs 11 to 20 | Ollama 0.40.16 |
| Server, mcp runs | Ollama, version not recorded |

Unchanged: Q4_K_M quantization, context length 32768, temperature 0.7, reply cap 8000 tokens, no
seed, up to 3 repairs, the same PC and GPU.

What `run.json` records for these runs: the Ollama tag, temperature, reply cap, seed, server URL
(`http://localhost:11434`), prompt version and hash, schema source, start and end time, and every
attempt with its check result and tool mapping. What it does not record: the Ollama version, the
context length, the quantization, the model digest, and the GPU/CPU split. The digests and the
GPU/CPU split were not read again for these runs. The fields `vacuous` and `final_attempt`
(`pipeline/README.md`) were added to the pipeline after these runs, so they are not in these
files.

Repairs in these runs: none for `qwen3.8:27b`. For `qwen2.5-coder:14b`, banking
`unguarded/run_17` and `guarded/run_17` to `run_20` used 1 repair, banking `unguarded/run_18`
used 2, and mcp `guarded/run_08` used all 3 and still failed a sanity check, so its `final_ok` is
false. Its `final.smv` is the last attempt and is committed as generated.

To see the verdicts of every run next to the reference models, run `make demo` from the repo root
(newest prompt version) or `make demo-before` (version 1).

There are no runs for slack, travel or workspace. Their hand-written models are in
`models/reference/`; `make check-reference` prints their verdicts.

Commit runs exactly as generated. Do not hand-fix them; failures are data for the parse-rate
metric. Parse rate before repair comes from attempt 0, after repair from the last attempt.
