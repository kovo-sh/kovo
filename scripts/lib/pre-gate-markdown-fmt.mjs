/**
 * Markdown half of the zero-LLM PRE_GATE_OXFMT (`runPreGateOxfmtAll`, kovo-dispatch-results.mjs).
 *
 * Mirrors worker-gate.sh `static: Markdown formatting` exactly: every changed `.md` file (diff vs the
 * merge-base with `base`) is checked with `node_modules/.bin/oxfmt` run from the worktree root (the repo
 * `.oxfmtrc.json` is auto-discovered, as in the gate). Agent docs (AGENTS.md, CLAUDE.md, .agents/**) are
 * never auto-formatted: a kovo-dispatch commit carries no `Agent-docs-author: gemini-4-neon` trailer, so
 * it would trip check-agent-docs-author.mts. Kernel-manifest files are skipped like the code half.
 */

import { join } from 'node:path'
import { isAgentDocPath } from '../check-agent-docs-author.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'

const MARKDOWN_RE = /\.md$/i
const OXFMT_BIN = 'node_modules/.bin/oxfmt'

/** `oxfmt <flag> -- <files>` in `wt` -> `{ code, listed }` (`listed`: paths oxfmt echoed back). */
function oxfmt(wt, flag, files, { spawnSync, env }) {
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
 * Drifted changed Markdown files of a clean worktree -> `{ drifted }`, or `{ error }` (git diff or oxfmt
 * failed): callers fail closed and format nothing. No changed Markdown spawns nothing.
 */
export function planMarkdownFix(wt, base, { git, spawnSync, env, kernelFiles }) {
  const diff = git(wt, ['diff', '--name-only', '--no-renames', '--diff-filter=d', `${base}...HEAD`])
  if (diff.code !== 0) return { error: 'diff-failed' }
  const files = diff.stdout
    .split('\n')
    .filter(f => MARKDOWN_RE.test(f) && !isAgentDocPath(f) && !kernelFiles.has(f))
  if (files.length === 0) return { drifted: [] }
  const r = oxfmt(wt, '--list-different', files, { spawnSync, env })
  if (r.code === 0) return { drifted: [] }
  if (r.code !== 1 || r.listed.length === 0) return { error: 'check-error' }
  return { drifted: r.listed }
}

/** `oxfmt --write` the drifted Markdown files, then re-check them: true iff they are canonical now. */
export function writeMarkdownFix(wt, files, deps) {
  oxfmt(wt, '--write', files, deps)
  return oxfmt(wt, '--list-different', files, deps).code === 0
}
