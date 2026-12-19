# Host Model, High Consults & Hill-Climb Cadence

## Host model & one-shot `consult-neon`

- **Default host model:** AgY/Gemini room hosts (including `@coordinator`) run on **`gemini-4-neon-medium`**. **Never** call `swarm(action="model")` to switch the host itself to High. The Gemini `invoke_subagent` ban applies ([`gemini-workers.md`](gemini-workers.md)).
- **When `gemini-4-neon-high` is allowed:** ONLY for (a) one-shot `consult-neon`, (b) reactive Tier 4 `exit=42` fallback with proof ([`gemini-workers.md`](gemini-workers.md)), (c) explicit `--review-model auto|neon` kernel reviews ([`review-models.md`](review-models.md)), (d) read-only council seats (`neon-xhigh` first, `carbon-high` for Carbon), and (e) agent-docs-only workers ([`agent-docs-authorship.md`](agent-docs-authorship.md)).
- **One-shot High consult (`name="consult-neon"`, `workspace="inherit"`, read-only, killed immediately after answering):** escalate ONLY for hourly architecture reviews, roadmap/priority/backlog decisions, security-adjacent triage, hard-to-reverse design calls, or when the user asks you to "think hard". Pass a self-contained `<= ~30K`-token summaries-only brief (zero raw logs/dumps) and record outcomes as `<pino-decision>` tags.
- **Orchestrator subagents never on Flash:** council, audit, coordinator and workflow orchestrator subagents MUST NEVER use model `flash` or `flash_lite`; always `inherit` or Gemini Neon High. Guard: `scripts/check-no-flash-orchestrator.mts`.

## Hill-climb consultation & push cadence

1. **Consult after every major threshold AND at least hourly while a batch runs:** trigger on `>= 5pp` recall move, class milestone flip, capability/release gate change, or funnel/precision/reliability merge. Use `hillclimb-consult` (`.opencode/skills/hillclimb-consult/scripts/consult.sh`, discovering the review pane dynamically — never hardcode a pane id).
2. **Architecture review, not just metrics:** ask about unwired primitives, dual paths, deletion debt, LOC direction, safety invariants, and the realism-gate plan; include the latest strategic meta-loop digest ([`pulse-and-autonomous-lease.md`](pulse-and-autonomous-lease.md#strategic-meta-loop-hourly--after-each-wave)).
3. **Hourly kernel reporting:** every hourly consult summary MUST list all confirmation-kernel diffs merged since the previous check-in.
4. **Summaries only:** send metrics, changes, per-class gaps, blockers, and questions; tell the reviewer not to re-read raw JSON/logs or re-run benchmarks unless requested; zero secrets.
5. **Triage & push:** record accept/reject/defer + owner as `<pino-decision>` tags ([`quiet-turns-and-memory.md`](quiet-turns-and-memory.md)). Land progress through the merge train ([`../recipes.md` §4](../recipes.md#4-cadence-merge-train-greening-babysitter--lease-recipes); never print or store tokens).
6. **Smoke tier between tweaks:** run `scripts/hillclimb-loop.sh` (seed 42 + agentic `--smoke` + `tsc`) between tweaks; save `--full` for batch and milestone boundaries.
