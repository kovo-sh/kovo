# Host Model, High Consults & Hill-Climb Cadence

## Host model & one-shot `consult-neon`

- **Default host model:** room hosts and the coordinator run on **`gemini-4-neon-medium`**. **Never** call `swarm(action="model")` to switch the host itself to High. Gemini `invoke_subagent(TypeName="self")` and `invoke_subagent(TypeName="research")` are **banned** for coding (including `~/foundry`), multi-file codebase research, or benchmark/warm-farm runners: route codebase research/forensics to `kovo-dispatch.mjs --model opus --mode research --effort high` (or `--model fable`), `~/foundry` coding through `@foundry-warm-farm-ops` / `dispatch-worker.mjs`, and long benchmark/warm-farm runs through `scripts/run-babysitter.mjs` (`$0` when green). Restrict `invoke_subagent` on Gemini hosts strictly to single-file lookups within the trivial-edit bound or explicit council/synthesis exemptions (e.g. ephemeral Gemini council subagent; still `Model: inherit`, never `flash` / `flash_lite`).
- **When `gemini-4-neon-high` is allowed:** ONLY for (a) one-shot `consult-neon`, (b) reactive Tier 4 `exit=42` fallback with proof ([`gemini-workers.md`](gemini-workers.md)), (c) `exit=42` kernel-review fallback, (d) read-only council seats (`neon-xhigh` first, `carbon-high` for Carbon), and (e) agent-docs-only workers ([`agent-docs-authorship.md`](agent-docs-authorship.md)).
- **One-shot High consult (`name="consult-neon"`, `workspace="inherit"`, read-only, killed immediately after answering):** escalate ONLY for hourly architecture reviews, roadmap/priority/backlog decisions, security-adjacent triage, hard-to-reverse design calls, or when the user asks you to "think hard". Pass a self-contained `<= ~30K`-token summaries-only brief (zero raw logs/dumps) and record outcomes as `DECISION:` lines.

## Hill-climb consultation & push cadence

1. **Consult after every major threshold AND at least hourly while a batch runs:** trigger on `>= 5pp` recall move, class milestone flip, capability/release gate change, or funnel/precision/reliability merge. Use `hillclimb-consult` (`.opencode/skills/hillclimb-consult/scripts/consult.sh`, discovering the review pane dynamically — never hardcode a pane id).
2. **Architecture review, not just metrics:** ask about unwired primitives, dual paths, deletion debt, LOC direction, safety invariants, and the realism-gate plan.
3. **Hourly kernel reporting:** every hourly consult summary MUST list all confirmation-kernel diffs merged since the previous check-in.
4. **Summaries only:** send metrics, changes, per-class gaps, blockers, and questions; tell the reviewer not to re-read raw JSON/logs or re-run benchmarks unless requested; zero secrets.
5. **Triage & push:** record accept/reject/defer + owner as `DECISION:` lines ([`quiet-turns-and-memory.md`](quiet-turns-and-memory.md)). Commit and push after every meaningful progress via the keyring helper ([`../recipes.md` §4](../recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes); never print or store tokens).
6. **Smoke tier between tweaks:** run `scripts/hillclimb-loop.sh` (seed 42 + agentic `--smoke` + `tsc`) between tweaks; save `--full` for batch and milestone boundaries.
