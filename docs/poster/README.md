# Poster

- Rebuild: run `pdflatex poster.tex` in this folder (MiKTeX or TeX Live, one pass). Preview: `pdftoppm -r 40 -png -singlefile poster.pdf poster-preview`. Delete `poster.aux` and `poster.log` afterwards.
- Size: change `\posterW` and `\posterH` at the top of `poster.tex` (now 48in x 36in). Other 4:3 sizes need no other change. The smallest type is 28pt at 48in wide, so below about 44in wide raise `\fine`.
- Results table, "3 of 5 -> 0 of 5", "0.73 -> 1.00", "10 of 10" in card 4 and "9 of 10" with the safety rule: `make demo` (prompt v2) and `make demo-before` (prompt v1). "attacks real": `make metrics` and `python3 -m eval.metrics --prompt-version 1`.
- Rent scam cards 1 to 3: `make example`. "5 of 10 first replies sent back" and "0 of 10": the `sanity_errors` of attempt 0 in `models/generated/banking/*/run_11..20/run.json`. Card 4 labels: the `get_most_recent_transactions` and `read_file` lines in the same runs' `final.smv`.
- Banking replay: `make replay-banking`. "10 of 10 reproduce, all through read_file": `make replay-llm`. "4.8% (483 of 10000)" and "8 calls for a 50% chance": `make baseline` (seed 3892).
- MCP box (leak reproduced, all 20 models safe, none with a sending tool, 19 of 20 pass the sanity check, fetch refuses local addresses by default): `make replay-mcp`, which writes `traces/replay/mcp_exfiltration.json`.
- "0.83" is arithmetic: a model that always says safe gets 2 of 3 on the 5 runs without the safety rule and 3 of 3 on the 5 runs with it. Tool counts (11 and 27) are from `pipeline/schemas/`. Q4_K_M is from `models/generated/README.md`.
- Before printing: scan the QR code with a phone and check that the repository is public.
