# Gemini Implementation Worker Ban & Exemptions

`swarm(action="add", model="gemini-*")` is **banned** for ANY implementation, coding, test, script, or non-agent-doc stream — including bypass-corpus authoring, gate repairs, and "quick", "tiny", "trivial", "user-doc", "copy", "test-only", or "non-kernel" tasks (no `gemini-4-hydrogen-*` or native `self` coding workers) — unless one of these three exemptions holds:

1. **Read-only council or sweep seat (`workspace="inherit"`):** `c*-carbon`, `c*-neon`, `ta*-carbon`, or `ta*-neon` read-only deliberation seats ([`council-plan/SKILL.md`](../../council-plan/SKILL.md)), killed immediately once their output file lands. A `workspace="share"` council writer is a violation. `council-plan` ALWAYS seats `c<N>-carbon` + `c<N>-neon` regardless of quota.
2. **Reactive Tier 4 escalation with `exit=42` proof:** ONLY after Tier 1 Opus exits `42` AND the stream's Codex tiers (`sol-fast` → `sol-6`) fail or refuse. The spawn brief MUST cite **both**:
   - the exact `exit=42` worker log path under `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`; and
   - the `.kovo-handoff.json` path from that exact failed `scripts/dispatch-worker.mjs` Opus run on that same stream (plus the handoff `reason`, lease, and failed `[dispatch-codex] DONE` lines).
3. **Agent-docs-only worker (`workspace="share"`):** edits strictly to `AGENTS.md`, `CLAUDE.md`, or `.agents/**` ([`agent-docs-authorship.md`](agent-docs-authorship.md)), carrying `Agent-docs-author: gemini-4-neon` in the brief and commit trailers.

One-shot `consult-neon` ([`host-model-and-consults.md`](host-model-and-consults.md)) is read-only advisory (`workspace="inherit"`). Violations trip hygiene Playbook A's `unjustified_gemini_spawns > 0` anomaly card ([`hygiene-and-retro/playbooks.md`](../../hygiene-and-retro/playbooks.md#playbook-a--telemetry-grounded-velocity-retro-daily)).
