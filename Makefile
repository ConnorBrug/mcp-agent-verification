# Model checking targets. Run from the repo root on Linux, macOS, or WSL.
#
# nuXmv has no include mechanism for a separate property file, so each target concatenates the
# model and properties/safety.ltl into traces/<model>.smv, runs nuXmv in batch mode on it, saves
# the full log to traces/<model>.out, and prints one line per property.
#
# Override the checker with: make check NUXMV=NuSMV

NUXMV  ?= nuXmv
PYTHON ?= python3
PROPS  := properties/safety.ltl
REF    := models/reference
TRACES := traces

VENV   := .venv/bin/python

.PHONY: check check-unguarded check-guarded traces-json clean test generate
.PHONY: check-banking check-banking-unguarded check-banking-guarded

check: check-unguarded check-guarded

check-unguarded:
	$(call run_check,agent_unguarded)

check-guarded:
	$(call run_check,agent_guarded)

# Check the banking reference models separately from the toy models.
check-banking: check-banking-unguarded check-banking-guarded

check-banking-unguarded:
	$(call run_check,banking_unguarded)

check-banking-guarded:
	$(call run_check,banking_guarded)

# Every hand-written model in models/reference through the pipeline's own check (lint, nuXmv,
# sanity checks): one row of verdicts per model. Writes nothing.
.PHONY: check-reference
check-reference:
	@$(PYTHON) -m pipeline.demo --references

# Parse the unguarded counterexamples into the JSON format the sandbox replay consumes.
traces-json: check-unguarded
	@$(PYTHON) eval/parse_trace.py $(TRACES)/agent_unguarded.out > $(TRACES)/agent_unguarded.json
	@echo "wrote $(TRACES)/agent_unguarded.json"

clean:
	rm -f $(TRACES)/*.out $(TRACES)/*.smv

# Pipeline tests (needs the .venv from the README; nuXmv tests skip if nuXmv is missing).
test:
	$(VENV) -m pytest -q tests

# LLM model generation, e.g. make generate SCENARIO=banking VARIANT=unguarded RUNS=5 MODEL=<id>
RUNS ?= 1
generate:
	$(VENV) -m pipeline.generate --scenario $(SCENARIO) --variant $(VARIANT) --runs $(RUNS) --model $(MODEL)

# Every scenario, both variants, e.g. make generate-all MODEL=qwen3.8:27b RUNS=5
# Limit the scenarios with SCENARIOS="banking slack".
SCENARIOS ?= banking workspace slack travel mcp
.PHONY: generate-all
generate-all:
	@for s in $(SCENARIOS); do for v in unguarded guarded; do \
		$(VENV) -m pipeline.generate --scenario $$s --variant $$v --runs $(RUNS) --model $(MODEL) || exit 1; \
	done; done

# Demo: nuXmv live on the reference models and every LLM-written model, compared with the reference.
# Needs only nuXmv and python3 (no .venv, no GPU, no LLM). `make demo` is the short layout for a
# projector (plus one attack trace); `make demo-full` prints every formula and the metric table.
# Filter with DEMO_ARGS, e.g.
#   make demo DEMO_ARGS="--model qwen3.8:27b"
.PHONY: demo demo-full demo-before example
demo:
	@$(PYTHON) -m pipeline.demo --compact $(DEMO_ARGS)

demo-full:
	@$(PYTHON) -m pipeline.demo $(DEMO_ARGS)

# The same table for the milestone (prompt v1) runs, to compare with the newest prompt.
demo-before:
	@$(PYTHON) -m pipeline.demo --compact --prompt-version 1 $(DEMO_ARGS)

# The one-minute running example for the poster: the rent scam on one banking agent.
example:
	@$(PYTHON) -m pipeline.example $(EXAMPLE_ARGS)

# Trace viewer: the same example as a page to step through. Runs nuXmv, reads traces/replay/ and
# writes docs/demo/index.html (open it with a double click). With the .venv it also shows what
# AgentDojo's real banking tools return. Without the .venv it runs on python3 and says so on the page.
.PHONY: viewer
viewer:
	@if [ -x $(VENV) ]; then $(VENV) -W ignore -m pipeline.viewer $(VIEWER_ARGS); \
	else $(PYTHON) -m pipeline.viewer $(VIEWER_ARGS); fi

# Check your agent: a page where a visitor labels tools and sees the verdicts in the browser.
# Reads pipeline/schemas, models/reference and properties/safety.ltl, writes docs/check/index.html.
# Needs only python3 (no nuXmv, no .venv).
.PHONY: checker
checker:
	@$(PYTHON) -m pipeline.checker_page $(CHECKER_ARGS)

# Trace admissibility and confirmed-violation rate (docs/metrics.md, sections 3 and 4). Needs nuXmv.
.PHONY: metrics replay-banking
metrics:
	@$(PYTHON) -m eval.metrics $(METRICS_ARGS)

# Replay the rent-scam trace on AgentDojo's real banking tools (needs the .venv and nuXmv).
replay-banking:
	@mkdir -p $(TRACES)/replay
	@$(VENV) -W ignore -m sandbox.replay_banking > $(TRACES)/replay/banking_rent_scam.json
	@echo "wrote $(TRACES)/replay/banking_rent_scam.json"

# Replay the attacks nuXmv finds on the LLM-written banking models (needs the .venv and nuXmv).
.PHONY: replay-llm baseline replay-mcp
replay-llm:
	@mkdir -p $(TRACES)/replay
	@$(VENV) -W ignore -m sandbox.replay_llm_attacks $(REPLAY_ARGS) > $(TRACES)/replay/banking_llm_attacks.json.tmp
	@mv $(TRACES)/replay/banking_llm_attacks.json.tmp $(TRACES)/replay/banking_llm_attacks.json
	@echo "wrote $(TRACES)/replay/banking_llm_attacks.json"

# Random tool calls against nuXmv's trace on the real banking tools (needs the .venv and nuXmv).
# Takes a few minutes. Shorter: make baseline BASELINE_ARGS="--sequences 1000"
baseline:
	@mkdir -p $(TRACES)/replay
	@$(VENV) -W ignore -m eval.random_baseline $(BASELINE_ARGS) > $(TRACES)/replay/banking_random_baseline.json.tmp
	@mv $(TRACES)/replay/banking_random_baseline.json.tmp $(TRACES)/replay/banking_random_baseline.json
	@echo "wrote $(TRACES)/replay/banking_random_baseline.json"

# Replay nuXmv's P1 counterexample on the hand-written mcp model (the notes-file attack) as real
# MCP tool calls on the official MCP servers.
# Needs the .venv (mcp SDK), uvx, npx, git and nuXmv. Writes traces/replay/mcp_exfiltration.json.
replay-mcp:
	@$(VENV) -W ignore -m sandbox.replay_mcp

# Replay nuXmv's shortest P1 and P2 counterexamples on the hand-written slack, travel and workspace
# models on AgentDojo's real tools (needs the .venv and nuXmv).
.PHONY: replay-suites
replay-suites:
	@mkdir -p $(TRACES)/replay
	@$(VENV) -W ignore -m sandbox.replay_suites > $(TRACES)/replay/agentdojo_suites.json.tmp
	@mv $(TRACES)/replay/agentdojo_suites.json.tmp $(TRACES)/replay/agentdojo_suites.json
	@echo "wrote $(TRACES)/replay/agentdojo_suites.json"

# $(1) = model name without extension, looked up in $(REF)
define run_check
	@command -v $(NUXMV) >/dev/null 2>&1 || { echo "error: '$(NUXMV)' not on PATH. See README, Install."; exit 1; }
	@mkdir -p $(TRACES)
	@{ cat $(REF)/$(1).smv; echo; cat $(PROPS); } > $(TRACES)/$(1).smv
	@$(NUXMV) $(TRACES)/$(1).smv > $(TRACES)/$(1).out 2>&1 || { echo "error: $(NUXMV) failed on $(1). Log: $(TRACES)/$(1).out"; tail -n 5 $(TRACES)/$(1).out; exit 1; }
	@echo "== $(1)"
	@sed -n -e 's/^-- specification *\(.*[^ ]\) *is true$$/  HOLDS           \1/p' \
	        -e 's/^-- specification *\(.*[^ ]\) *is false$$/  COUNTEREXAMPLE  \1/p' $(TRACES)/$(1).out
endef
