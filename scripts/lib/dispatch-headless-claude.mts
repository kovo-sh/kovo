/**
 * dispatch-headless-claude: the context-hygiene contract of every headless `claude -p` worker spawned by
 * scripts/dispatch-worker.mjs (implement / research / review / ops).
 *
 * Pool nodes share one `~/.claude`: without these knobs a headless worker auto-loads the operator's
 * `~/.claude/projects/<slug>/memory/MEMORY.md` index (tens of KB) plus every user-level skill and slash command,
 * roughly doubling Turn-1 context and spend, and may write back into that shared memory.
 *
 * - `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1` keeps workers from reading or writing auto-memory.
 * - `--setting-sources project` loads only the tracked repo settings (`.claude/settings.json`, which wires the
 *   PreToolUse/PostToolUse/Stop worker hooks); user settings, user skills/commands, and untracked local settings
 *   stay out. Repo instructions (`AGENTS.md` / `CLAUDE.md`) are project-scoped and keep loading.
 */

/** Env forced into every headless Claude child (part of dispatch-worker's never-overridable kill-switch env). */
export const HEADLESS_CLAUDE_ENV: Readonly<Record<string, string>> = Object.freeze({
  CLAUDE_CODE_DISABLE_AUTO_MEMORY: '1',
})

/** CLI args appended to every headless Claude invocation (`claude --help`: user, project, local). */
export const HEADLESS_CLAUDE_ARGS: readonly string[] = Object.freeze([
  '--setting-sources',
  'project',
])
