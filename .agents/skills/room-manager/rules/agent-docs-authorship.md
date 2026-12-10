# Agent-Docs Authorship (Gemini Neon Only)

- **Covered paths:** root `AGENTS.md`, `CLAUDE.md`, and `.agents/**`. User-facing `README.md` and `docs/**` remain editable by normal code PRs.
- **Canonical single-writer room:** `@meta-agent-docs-skills` is the sole single-writer owner for `AGENTS.md`, `CLAUDE.md`, and `.agents/**` in `~/guardian` — replacing `@coordinator` for agent-docs requests from `@merge-ops`, `@pino`, `@foundry-warm-farm-ops`, `@qa-bug-hunt-hygiene-ops`, Research rooms, and `@coordinator`.
- **Exclusive author:** ONLY **Gemini Neon** (`gemini-4-neon-high`, `workspace="share"`) may edit covered paths — never Opus, Fable, or Codex.
- **Operating contract (`@meta-agent-docs-skills`):**
  - Author exclusively in isolated `workspace="share"` Gemini Neon subagents on `agents/docs-<slug>-neon` with commit trailer `Agent-docs-author: gemini-4-neon`.
  - Stack concurrent edits targeting the same skill/rule file cleanly under the single writer; **never** edit production or test code.
  - Run mandatory pre-enqueue verification before queueing: `node scripts/check-agent-docs-author.mts`, `node scripts/check-skill-read-limits.ts`, and `node scripts/check-agents-md-size.ts` (when `AGENTS.md` is touched).
  - Enqueue directly via `node scripts/lib/merge-train-queue.mjs enqueue --branch agents/<branch>` (zero manual `@merge-ops` handoffs), then report back once to the requesting room with the merged SHA.
- **Required commit trailer:** every commit touching covered paths must include `Agent-docs-author: gemini-4-neon` (accepted variants: `-high`, `-xhigh`, `-medium`, or running on a `swarm-*-neon-*` / `agents/*-neon*` branch). Include `Agent-docs-author: gemini-4-neon` in the spawn brief so hygiene Playbook A recognizes the exemption from `unjustified_gemini_spawns` without `exit=42` proof.
- **Split out of code PRs:** when a code change also needs an `AGENTS.md` or `.agents/**` update, split the agent-doc edits out of the code PR and hand them off to `@meta-agent-docs-skills` so the code PR stays clean and the docs PR stays on the docs-only fast lane.
- **Enforcement:** `scripts/kovo-dispatch.mjs` (`AGENT_DOCS_NEON_ONLY`) rejects any dispatched `implement` job leasing or touching agent docs, and `scripts/worker-gate.sh` runs `scripts/check-agent-docs-author.mts` on every gate mode.
