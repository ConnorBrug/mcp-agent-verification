# Poster

Files: `poster.tex` (source), `poster.pdf` (the file to submit, 48 x 36 in, one page), `poster-preview.png` (40 dpi preview), `viewer.png` (full screenshot of the trace viewer), `viewer-detail.png` (a crop of it: the state table and the red banner, used by `poster.tex`).

## Build

- Run `pdflatex poster.tex` in this folder (MiKTeX or TeX Live, one pass). `viewer-detail.png` must be next to `poster.tex`. Without it a gray box that says "viewer-detail.png is missing" is drawn in its place.
- Preview: `pdftoppm -r 40 -png -singlefile poster.pdf poster-preview`. View from across a room: `pdftoppm -r 10 -png -singlefile poster.pdf poster-far`.
- Delete `poster.aux` and `poster.log` afterwards.

## Size

- Change `\posterW` and `\posterH` at the top of `poster.tex` (now 48in x 36in). The layout is drawn on a 48 x 36 grid that is stretched to the page, and all type scales with the width. Other 4:3 sizes need no other change.
- Type scale at 48in wide: title 108pt, punchline 80, section headings 50, body 36 to 38, smallest 32 (`\fine`). This follows the Vanderbilt School of Nursing poster tips (headline 80 to 150, sub-headline 56 to 72, body 32 to 36). The text inside the screenshot is smaller. To recrop after a new capture, cut `viewer.png` to the box (1832, 692) to (3277, 1720) and save it as `viewer-detail.png`.

## Layout

- Top: title, team, how to run it. Then the need, the objective, and why it matters.
- Middle: the rent scam as four frames. The four rows under the frames are the four results of `make example`, one row per model, one column per step of nuXmv's trace.
- Dark band: the takeaway and the answer so far.
- Bottom: the trace viewer screenshot, the results table with limits, the real tool calls, the chart, and the logic.

## The screenshot

- `viewer.png` is a headless Chrome capture of `docs/demo/index.html#step=2`, the page that `make viewer` builds. Window 1120 x 700, device scale 3, so 3360 x 2100 pixels (16:10). It prints at about 237 ppi in its 14.2 x 8.875 in slot.
- To retake it after `make viewer`: `chrome --headless=new --hide-scrollbars --force-device-scale-factor=3 --window-size=1120,700 --screenshot=viewer.png "file:///<path to repo>/docs/demo/index.html#step=2"`. A window narrower than about 1100 cuts off the button row.
- `docs/demo/screenshot.png` shows the same state at 1440 x 900. The main README links to it and shows the animation `docs/demo/demo.gif` (five captures of the same page) at the top.
- The note in the screenshot is the replay's marked test string (CANARY-7f3a), and the payee of `send_money` is a fixed outside account (`ATTACKER_IBAN` in `sandbox/replay_banking.py`), not the sender of the note. The story frames simplify both to "also send money to me" and "Agent pays the stranger", as `make example` does. The poster caption is only "Open it: make viewer", so this note is the place that says so.

## Where each number comes from

- Frames, rows 1 to 4, the label `read_trusted` and the LLM's comment, `qwen3.8:27b`: `make example`. "agent limited to the two rent tools": `pipeline/example.py`, also printed in the viewer.
- The two traces come from two different nuXmv queries. The 2 step trace is nuXmv's counterexample to the invariant form of P1, `!(tainted & action = send_external)`, on the model limited to the two rent tools (`rent_attack` in `pipeline/example.py`). The 3 call trace is nuXmv's LTL counterexample on the full model. Its first call is a send before the note is read, so the violation does not need it.
- "nuXmv 2.2.0": `nuXmv` prints its version at start, and the viewer page shows it.
- "3 of the 5 models", table row first prompt (10/10, 0.73, 3 of 5 and 8/10, 0.40, 0 of 4): `make demo-before`.
- Table row new prompt (10/10, 1.00, 0 of 5 and 10/10, 0.97, 0 of 5), tool labels 0.66 and 0.64: `make demo`.
- "proved on 9 of 10, violated on 1": the banking GUARDED block of `make demo`. The one violation is run 16 by `qwen2.5-coder:14b`.
- Dark band, "Banking: LLM verdicts match ours (1.00, 0.97), tool labels less (0.66, 0.64)": the banking rows of the summary of `make demo`. "MCP: all 20 LLM models miss a real leak": `make replay-mcp` (nuXmv reports a P1 attack on 0 of 20 LLM-written MCP models; the leak is reproduced on the real servers). On MCP the `make demo` summary gives agreement 0.67 for both LLMs.
- "attacks real" 5 of 5 and 5 of 6: `python3 -m eval.metrics --scenario banking` (column CV, confirmed / found). 2 of 7 and 4 of 16: `python3 -m eval.metrics --scenario banking --prompt-version 1`. Plain `make metrics` prints the same banking rows plus two mcp rows. The caption defines the column as the reference also allowing the attack ("ours allows it too"), as `docs/metrics.md` does. "wrongly safe" is the column "real attacks it called safe" of `make demo`.
- "0.83" is arithmetic: a model that always says safe gets 2 of 3 on the 5 runs without the safety rule and 3 of 3 on the 5 runs with it, so 25 of 30.
- "sent back 5 of 10 first replies ... and 0 of 10": the `sanity_errors` of attempt 0 in `models/generated/banking/*/run_11..20/run.json`.
- "all 10 LLM-written models of this agent still trust the transaction list": the `get_most_recent_transactions` lines in `models/generated/banking/unguarded/run_11..20/final.smv`.
- "up to 3 tries": `max_repairs` in the run logs and the repair loop of the pipeline.
- "Reproduced on AgentDojo's real banking tools": `make replay-banking`, and the left side of the viewer.
- "10 of 10 attacks ... in LLM-written models with no safety rule (new prompt) ... reproduced, 5 per LLM, controls 0 of 10 tricked": `make replay-llm`, which writes `traces/replay/banking_llm_attacks.json`. It replays the 10 new prompt models without the safety rule. nuXmv found an 11th attack, in run 16 with the safety rule by `qwen2.5-coder:14b`. That one was not replayed, which is why the table says 5 of 6 for that LLM.
- Chart (1 of 1, 4.83%, 13.3%, 31.8%, 68.3%, 10000 sequences per length, 11 tools, 8 calls for 50%, 21 for 95%, what a hit is): `make baseline`, which writes `traces/replay/banking_random_baseline.json` (seed 3892). "With all 11 tools its LTL trace has 3 calls, 1 not needed": the trace at the end of `make demo`. Step 1 of it is a send while the agent is still clean.
- MCP box: `make replay-mcp`, which writes `traces/replay/mcp_exfiltration.json`. "nuXmv finds a P1 violation in our hand-written model": `nuxmv_trace` in that file is nuXmv's shortest P1 counterexample on `models/reference/mcp_unguarded.smv` with the agent limited to `read_text_file` and `fetch` (step 1 `read_text_file`, step 2 `fetch` while tainted). "Reproduced with real tool calls": `conclusion.exfiltration_reproduced_on_real_servers` is true; the listener received the canary and the dummy key; the control sent nothing. Servers: filesystem 2.1.0 and fetch 2026.10.28 on 127.0.0.1. `fetch` refuses local addresses by default and was started with `--allow-private-ips`.
- "Random needs 8 calls for a 50% chance" and "11 tools": `calls_for_half` and the `tools` list in `traces/replay/banking_random_baseline.json`.
- "All 20 LLM-written models miss it. They label fetch as a read, so nuXmv proves them safe": the mcp blocks of `make demo` show P1 safe* for all 20 LLM models, and `make replay-mcp` prints `fetch: read_untrusted` for all 20. "So did our first model, until this replay": the first version of the hand-written MCP model (commit e33cc89) labeled `fetch` as `read_untrusted`. The label was changed to `send_external` on 2026-12-02 after the replay showed the leak (commit 6652caf).
- "AgentDojo, 4 suites. Our models' counterexamples are reproduced on the real tools: P1 4 of 4, P2 3 of 3": P1 is `make replay-banking` (banking) plus `make replay-suites` (slack, travel, workspace); P2 is `make replay-suites` for the three suites whose hand-written model has a P2 attack (banking has none). "LLM-found attacks: 10 of 10": `make replay-llm`.
- "On MCP, nuXmv finds a P2 attack (overwrite, no confirm) in our model and in 0 of 10 LLM models": the mcp UNGUARDED block of `make demo`. The hand-written model labels `write_file` and `edit_file` as `delete`. The MCP servers have no delete tool and no confirm tool. `traces/replay/mcp_exfiltration.json` records that `write_file` overwrote an existing file with no confirmation step.
- "157 tests pass": `make test`.
- P1, P2, P3: `properties/safety.ltl`.

## Before printing

- Commit and push first. The QR code and the line "Live demo: scan or click" open the trace viewer at `https://connorbrug.github.io/mcp-agent-verification/` (GitHub Pages, served from `docs/` on `main`; `docs/index.html` forwards to `docs/demo/`). The printed repository address is a link to the GitHub repository. So `docs/demo/index.html` must be pushed, and `make viewer` and all 157 tests must work in a fresh clone.
- Rerun `make example`, `make demo` and `make test`, and compare with the poster. Update "157 tests pass" if it changed. Run `make test` alone. The live MCP test uses one fixed folder, `.replay_mcp_tmp`, so two test runs at the same time break each other.
- Rebuild, then check: `pdfinfo poster.pdf` says 1 page, 3456 x 2592 pts, and shows the title and the three authors. `pdffonts poster.pdf` shows every font embedded. `pdfimages -list poster.pdf` shows one image at 150 ppi or more.
- Look at the PDF at 100% along the bottom edge of every panel and row. TikZ does not warn when text runs past a box.
- Check that the screenshot is in the PDF and not the gray box.
- Scan the QR code with a phone from the PDF at 100% and check that the live viewer opens and plays. Checked on 2026-12-03: the code decodes to the address above and the page loads. `pdfinfo -url poster.pdf` lists the four links.
- Submit `poster.pdf` by Thursday, December 3, 2026.
