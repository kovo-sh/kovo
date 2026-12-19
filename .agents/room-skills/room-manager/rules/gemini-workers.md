# Gemini Implementation Worker Ban & Exemptions

Both `swarm(action="add", model="gemini-*")` AND `node scripts/kovo-dispatch.mjs --model neon|neon-xhigh|neon-medium|neon-low|carbon --mode implement` (including exact/passthrough `gemini-*` IDs via `scripts/lib/dispatch-agy.mts`) are **banned** for ANY implementation, coding, test, script, or non-agent-doc stream — including negative-control corpus authoring, gate repairs, and "quick", "tiny", "trivial", "user-doc", "copy", "test-only", or "non-kernel" tasks (no `gemini-4-hydrogen-*` or native `self` coding workers) — unless one of the exemptions below holds.

**Direct Gemini dispatch (`scripts/lib/dispatch-agy.mts`; placement in [`routing-ladder.md`](routing-ladder.md#direct-gemini-dispatch-scriptslibdispatch-agymts)):**

- **Opt-in `--mode research` & `--mode ops`:**
  - `--mode research` requires `--allow-gemini-research` (or `"allowGeminiResearch": true` in DAG JSON); otherwise rejected with `GEMINI_RESEARCH_OPT_IN_REQUIRED`.
  - `--mode ops` requires `--allow-gemini-ops` (or `"allowGeminiOps": true` in DAG JSON); otherwise rejected with `GEMINI_OPS_OPT_IN_REQUIRED`.
- **Gated `--mode implement`:** rejected by default (`GEMINI_LADDER_SKIP_REFUSED`) unless **either** (a) a Neon agent-docs-only DAG lease + `--allow-gemini-implement` (or `"allowGeminiImplement": true` in DAG JSON), **or** (b) an exit-42 `.kovo-handoff.json` **with recorded failed Codex Tiers 2–3 (`sol-fast` and `sol-6`) in `codexAttempts`** (preventing the "Tier-2 Gemini" skip), and permitted **only** for the valid exemptions below (routine coding remains Opus-first).
- **Kernel reviews:** never on Gemini; R3-05 kernel reviews are Opus-only per [`review-models.md`](review-models.md).

**Gemini `invoke_subagent` ban:** Gemini `invoke_subagent(TypeName="self")` and `invoke_subagent(TypeName="research")` are **banned** for coding (including `~/foundry`), multi-file codebase research, or benchmark/warm-farm runners, except exemption 4. Route all codebase research/forensics to `kovo-dispatch.mjs --model opus --mode research --effort high` (or `--model fable`), `~/foundry` coding through `@foundry-warm-farm-ops` / `dispatch-worker.mjs`, and long benchmark/warm-farm runs through `scripts/run-babysitter.mjs` (`$0` when green). Restrict `invoke_subagent` on Gemini hosts strictly to single-file lookups within the trivial-edit bound, quick one-off data, log or census lookups on a Gemini Helium `research` subagent ([`host-model-and-consults.md`](host-model-and-consults.md)), or explicit council/synthesis exemptions (e.g. ephemeral Gemini council subagent; still `Model: inherit`, never `flash` / `flash_lite`).

## Valid exemptions

1. **Read-only council or sweep seat (`workspace="inherit"` or `kovo-dispatch.mjs --mode research --allow-gemini-research`):** `c*-carbon`, `c*-neon`, `ta*-carbon`, or `ta*-neon` read-only deliberation seats ([`council-plan/SKILL.md`](../../council-plan/SKILL.md)), killed immediately once their output file lands. A `workspace="share"` council writer is a violation. `council-plan` ALWAYS seats `c<N>-carbon` + `c<N>-neon` regardless of quota.
2. **Reactive Tier 4 escalation with `exit=42` proof:** ONLY after Tier 1 Opus exits `42` AND the stream's Codex tiers (`sol-fast` → `sol-6`) fail or refuse (via `swarm(action="add", model="gemini-4-neon-high")` or `kovo-dispatch.mjs --model neon` on the preserved worktree, which verifies the worktree's `.kovo-handoff.json`). The spawn/dispatch brief MUST cite **both**:
   - the exact `exit=42` worker log path under `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`; and
   - the `.kovo-handoff.json` path from that exact failed `scripts/dispatch-worker.mjs` Opus run on that same stream (plus the handoff `reason`, lease, and failed `[dispatch-codex] DONE` lines).
3. **Agent-docs-only worker (`workspace="share"` or `kovo-dispatch.mjs --model neon-low --mode implement --allow-gemini-implement`):** edits strictly to `AGENTS.md`, `CLAUDE.md`, or `.agents/**` ([`agent-docs-authorship.md`](agent-docs-authorship.md)), carrying `Agent-docs-author: gemini-4-neon` in the brief and commit trailers.
4. **Foundry Ops investigation fallback:** a read-only or ops Neon worker for a Foundry Ops investigation, only after Opus and `opus-cyber` both stopped on that same task ([`routing-ladder.md`](routing-ladder.md#foundry-ops-investigation-lane)); the brief cites both stop logs. Never for code or `case.v1.json` writes.

One-shot `consult-neon` ([`host-model-and-consults.md`](host-model-and-consults.md)) is read-only advisory (`workspace="inherit"`). Violations trip hygiene Playbook A's `unjustified_gemini_spawns > 0` anomaly card ([`hygiene-and-retro/playbooks.md`](../../hygiene-and-retro/playbooks.md#playbook-a--telemetry-grounded-velocity-retro-daily)).
