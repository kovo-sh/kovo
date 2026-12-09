# Agent-Docs Authorship (Gemini Neon Only)

- **Covered paths:** root `AGENTS.md`, `CLAUDE.md`, and `.agents/**`. User-facing `README.md` and `docs/**` remain editable by normal code PRs.
- **Exclusive author:** ONLY **Gemini Neon** (`gemini-4-neon-high`, `workspace="share"`) may edit covered paths — never Opus, Fable, or Codex.
- **Required commit trailer:** every commit touching covered paths must include `Agent-docs-author: gemini-4-neon` (accepted variants: `-high`, `-xhigh`, `-medium`, or running on a `swarm-*-neon-*` / `agents/*-neon*` branch). Include `Agent-docs-author: gemini-4-neon` in the spawn brief so hygiene Playbook A recognizes the exemption from `unjustified_gemini_spawns` without `exit=42` proof.
- **Split out of code PRs:** when a code change also needs an `AGENTS.md` or `.agents/**` update, split the agent-doc edits into a parallel Neon stream so the code PR stays clean and the docs PR stays on the docs-only fast lane.
- **Enforcement:** `scripts/kovo-dispatch.mjs` (`AGENT_DOCS_NEON_ONLY`) rejects any dispatched `implement` job leasing or touching agent docs, and `scripts/worker-gate.sh` runs `scripts/check-agent-docs-author.mts` on every gate mode.
