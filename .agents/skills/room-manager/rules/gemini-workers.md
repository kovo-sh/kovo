# Gemini Implementation Worker Ban & Exemptions

Both `swarm(action="add", model="gemini-*")` AND `node scripts/kovo-dispatch.mjs --model neon|neon-xhigh|carbon --mode implement` (including exact/passthrough `gemini-*` IDs via `scripts/lib/dispatch-agy.mts`) are **banned** for ANY implementation, coding, test, script, or non-agent-doc stream — including bypass-corpus authoring, gate repairs, and "quick", "tiny", "trivial", "user-doc", "copy", "test-only", or "non-kernel" tasks (no `gemini-4-hydrogen-*` or native `self` coding workers) — unless one of the three exemptions below holds.

**Direct Gemini dispatch (`scripts/lib/dispatch-agy.mts`, local-pinned `agy -p`):**

- **Open without extra flags:** `scripts/kovo-dispatch.mjs --model neon|neon-xhigh|carbon --mode research` and `--mode ops` are open for Claude-hosted rooms and scripts (e.g. read-only second opinions, council seats, or ops).
- **Gated `--mode implement`:** still blocked by default (`geminiImplementRefusal`) — requires `--allow-gemini-implement` (or `"allowGeminiImplement": true` in DAG JSON) OR an existing valid exit-42 `.kovo-handoff.json` proof in the stream worktree, and is permitted **only** for the three valid exemptions below (routine coding remains Opus-first).
- **No `--mode review`:** rejected outright (`AGY_REVIEW_FORBIDDEN`) so R3-05 kernel review stays strictly on a fresh Claude Opus session (`claude-opus-5-5`, `--model opus`).

## Valid exemptions

1. **Read-only council or sweep seat (`workspace="inherit"` or `kovo-dispatch.mjs --mode research`):** `c*-carbon`, `c*-neon`, `ta*-carbon`, or `ta*-neon` read-only deliberation seats ([`council-plan/SKILL.md`](../../council-plan/SKILL.md)), killed immediately once their output file lands. A `workspace="share"` council writer is a violation. `council-plan` ALWAYS seats `c<N>-carbon` + `c<N>-neon` regardless of quota.
2. **Reactive Tier 4 escalation with `exit=42` proof:** ONLY after Tier 1 Opus exits `42` AND the stream's Codex tiers (`sol-fast` → `sol-6`) fail or refuse (via `swarm(action="add", model="gemini-4-neon-high")` or `kovo-dispatch.mjs --model neon` on the preserved worktree, which verifies the worktree's `.kovo-handoff.json`). The spawn/dispatch brief MUST cite **both**:
   - the exact `exit=42` worker log path under `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`; and
   - the `.kovo-handoff.json` path from that exact failed `scripts/dispatch-worker.mjs` Opus run on that same stream (plus the handoff `reason`, lease, and failed `[dispatch-codex] DONE` lines).
3. **Agent-docs-only worker (`workspace="share"` or `kovo-dispatch.mjs --model neon --mode implement --allow-gemini-implement`):** edits strictly to `AGENTS.md`, `CLAUDE.md`, or `.agents/**` ([`agent-docs-authorship.md`](agent-docs-authorship.md)), carrying `Agent-docs-author: gemini-4-neon` in the brief and commit trailers.

One-shot `consult-neon` ([`host-model-and-consults.md`](host-model-and-consults.md)) is read-only advisory (`workspace="inherit"`). Violations trip hygiene Playbook A's `unjustified_gemini_spawns > 0` anomaly card ([`hygiene-and-retro/playbooks.md`](../../hygiene-and-retro/playbooks.md#playbook-a--telemetry-grounded-velocity-retro-daily)).
