/**
 * Markdown half of the zero-LLM PRE_GATE_OXFMT (`runPreGateOxfmtAll`, kovo-dispatch-results.mjs).
 *
 * Mirrors worker-gate.sh `static: Markdown formatting` exactly: every changed `.md` file (diff vs the
 * merge-base with `base`) is checked with `node_modules/.bin/oxfmt` run from the worktree root (the repo
 * `.oxfmtrc.json` is auto-discovered, as in the gate). Agent docs (AGENTS.md, CLAUDE.md, .agents/**) are
 * never auto-formatted: a kovo-dispatch commit carries no `Agent-docs-author: gemini-4-neon` trailer, so
 * it would trip the dispatcher's agent-docs job-done hold (`checkAgentDocsDispatch`).
 */

import { join } from 'node:path'
import { isAgentDocPath } from './agent-docs-dispatch.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'

const MARKDOWN_RE = /\.md$/i
/** A Markdown file the pass may format. */
export const isFormattedMarkdown = (path: string): boolean =>
  MARKDOWN_RE.test(path) && !isAgentDocPath(path)
const OXFMT_BIN = 'node_modules/.bin/oxfmt'

type Env = Record<string, string | undefined>
export type SpawnLike = (
  cmd: string,
  args: string[],
  opts: { cwd: string; env: Env; encoding: 'utf8'; maxBuffer: number },
) => { status: number | null; stdout?: string | null }
export type GitLike = (cwd: string, args: string[]) => { code: number; stdout: string }
export interface MarkdownFmtDeps {
  spawnSync: SpawnLike
  env: Env
}
/** Drifted Markdown to format, or why the plan failed closed (format nothing). */
export type MarkdownPlan = { ok: true; drifted: string[] } | { ok: false; error: string }

/** `oxfmt <flag> -- <files>` in `wt` -> `{ code, listed }` (`listed`: paths oxfmt echoed back). */
function oxfmt(wt: string, flag: string, files: string[], { spawnSync, env }: MarkdownFmtDeps) {
  const r = spawnSync(join(wt, OXFMT_BIN), [flag, '--', ...files], {
    cwd: wt,
    env: ensureKovoTmpEnv(env),
    encoding: 'utf8',
    maxBuffer: 16 << 20,
  })
  const out = String(r.stdout ?? '').split('\n')
  return { code: r.status ?? 2, listed: files.filter(f => out.includes(f)) }
}

/**
 * Drifted changed Markdown files of a clean worktree, or `{ ok: false, error }` (git diff or oxfmt failed):
 * callers fail closed and format nothing. No changed Markdown spawns nothing.
 */
export function planMarkdownFix(
  wt: string,
  base: string,
  deps: MarkdownFmtDeps & { git: GitLike },
): MarkdownPlan {
  const { git } = deps
  const diff = git(wt, ['diff', '--name-only', '--no-renames', '--diff-filter=d', `${base}...HEAD`])
  if (diff.code !== 0) return { ok: false, error: 'diff-failed' }
  const files = diff.stdout.split('\n').filter(isFormattedMarkdown)
  if (files.length === 0) return { ok: true, drifted: [] }
  const r = oxfmt(wt, '--list-different', files, deps)
  if (r.code === 0) return { ok: true, drifted: [] }
  if (r.code !== 1 || r.listed.length === 0) return { ok: false, error: 'check-error' }
  return { ok: true, drifted: r.listed }
}

/** `oxfmt --write` the drifted Markdown files, then re-check them: true iff they are canonical now. */
export function writeMarkdownFix(wt: string, files: string[], deps: MarkdownFmtDeps): boolean {
  oxfmt(wt, '--write', files, deps)
  return oxfmt(wt, '--list-different', files, deps).code === 0
}
