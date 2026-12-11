#!/usr/bin/env node
/**
 * Manifest-only merge conflicts: the ONE resolution path shared by merge-batch.mjs (preflight worktree merge +
 * buildTip merge-tree tips) and merge-stream.sh (train build_train_tip + single-branch merge).
 *
 * `scripts/kernel-manifest.json` is generated, so two disjoint kernel streams that each regenerate it conflict
 * there even when their sources merge cleanly. When the conflicted set is EXACTLY that file, the merge takes our
 * side of it, regenerates it from the merged tree (`gen-kernel-manifest.ts --write`), stages it and completes the
 * merge commit; then `gen-kernel-manifest.ts --check` and the trusted `check-kernel-review.ts --root <wt> --base
 * <base> --fail-on-pending` must both exit 0. JSON is never hand-merged. Any other conflict set, tool exit, spawn
 * error or timeout fails closed: the worktree is reset to `base` and the caller keeps its conflict status
 * (CONFLICT_DEFERRED / TRAIN_CONFLICT / CONFLICT). The normal R3-05 range review still runs afterwards in the
 * callers. Every resolution prints `MANIFEST_AUTO_REGEN <branch> <sha>` on stderr (merge log / train summary).
 *
 * Tool commands are argv arrays; tests inject stubs via KOVO_MANIFEST_REGEN_CMD / KOVO_MANIFEST_CHECK_CMD /
 * KOVO_MANIFEST_REVIEW_CMD (JSON string arrays; a malformed value fails closed). The review command gets
 * `--root <wt> --base <base> --fail-on-pending` appended.
 *
 * CLI (merge-stream.sh; a merge of <branch> onto <base> is in progress and conflicted in <wt>):
 *   node scripts/lib/merge-train-manifest-conflict.mts --worktree <wt> --base <sha> --branch <name> --deps-source <repo>
 *   exit 0 + merge sha on stdout when resolved; exit 1 (worktree reset to <base>) otherwise.
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import {
  CHECK_KERNEL_REVIEW_SCRIPT,
  KERNEL_REVIEW_CHILD_TIMEOUT_MS,
} from './merge-train-kernel-review.mts'

export const KERNEL_MANIFEST_PATH = 'scripts/kernel-manifest.json'
const GEN_SCRIPT = 'scripts/gen-kernel-manifest.ts'

export type ManifestToolCommands = {
  readonly regen: readonly string[]
  readonly check: readonly string[]
  readonly review: readonly string[]
}
export type ManifestRegenOutcome =
  | { readonly ok: true; readonly sha: string }
  | { readonly ok: false; readonly reason: string }
type Env = Record<string, string | undefined>

function parseCmd(env: Env, key: string, fallback: readonly string[]): readonly string[] {
  const raw = env[key]
  if (raw === undefined || raw === '') return fallback
  const v: unknown = JSON.parse(raw)
  if (!Array.isArray(v) || v.length === 0 || !v.every(x => typeof x === 'string')) {
    throw new Error(`${key} must be a non-empty JSON array of strings`)
  }
  return v as string[]
}

/** Generator/check run the merged tree's own copy (cwd = worktree); the review runs this checkout's trusted copy. */
export function manifestToolCommands(env: Env = process.env): ManifestToolCommands {
  const node = [process.execPath, '--experimental-strip-types']
  return {
    regen: parseCmd(env, 'KOVO_MANIFEST_REGEN_CMD', [...node, GEN_SCRIPT, '--write']),
    check: parseCmd(env, 'KOVO_MANIFEST_CHECK_CMD', [...node, GEN_SCRIPT, '--check']),
    review: parseCmd(env, 'KOVO_MANIFEST_REVIEW_CMD', [...node, CHECK_KERNEL_REVIEW_SCRIPT]),
  }
}

/** True only for the exact conflicted set {scripts/kernel-manifest.json}. */
export function isManifestOnlyConflict(paths: readonly string[]): boolean {
  return new Set(paths).size === 1 && paths[0] === KERNEL_MANIFEST_PATH
}

function git(cwd: string, args: readonly string[], env: Env = process.env) {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
    maxBuffer: 64 << 20,
  })
  return {
    ok: r.status === 0,
    status: r.status,
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim(),
  }
}
const lines = (s: string) => s.split('\n').filter(Boolean)

/** Conflicted paths of an in-progress worktree merge. */
export function worktreeConflictPaths(worktree: string): readonly string[] {
  const r = git(worktree, ['diff', '--name-only', '--diff-filter=U'])
  if (!r.ok) throw new Error(`git diff --diff-filter=U failed: ${r.err}`)
  return lines(r.out)
}

/** Conflicted paths of merging `theirs` into `ours` without a worktree; null when merge-tree itself errored. */
export function mergeTreeConflictPaths(
  repo: string,
  ours: string,
  theirs: string,
): readonly string[] | null {
  const r = git(repo, ['merge-tree', '--write-tree', '--name-only', '--no-messages', ours, theirs])
  if (r.status !== 1) return null // 0 = clean (not a conflict), >1 = error
  return lines(r.out).slice(1) // line 1 is the (conflicted) tree id
}

function runTool(cmd: readonly string[], extra: readonly string[], cwd: string, env: Env): string {
  const r = spawnSync(cmd[0]!, [...cmd.slice(1), ...extra], {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
    timeout: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    maxBuffer: 64 << 20,
  })
  if (r.error) return `${cmd.join(' ')}: ${r.error.message}`
  if (r.status !== 0) {
    const tail = `${r.stderr || ''}${r.stdout || ''}`.trim().split('\n').slice(-3).join(' | ')
    return `${cmd.join(' ')} exited ${r.status ?? r.signal}: ${tail}`
  }
  return ''
}

/**
 * Resolve the in-progress, conflicted merge in `worktree` (HEAD = `base`) when only the manifest conflicts.
 * Fail closed: any failure resets the worktree to `base`.
 */
export function resolveManifestConflict(opts: {
  readonly worktree: string
  readonly base: string
  readonly branch: string
  readonly depsSource: string
  readonly env: Env
}): ManifestRegenOutcome {
  const { worktree: wt, base, branch, env } = opts
  const fail = (reason: string): ManifestRegenOutcome => {
    git(wt, ['merge', '--abort'], env)
    git(wt, ['reset', '--hard', '-q', base], env)
    process.stderr.write(`MANIFEST_AUTO_REGEN_REJECTED ${branch} (${reason})\n`)
    return { ok: false, reason }
  }
  try {
    const conflicted = worktreeConflictPaths(wt)
    if (!isManifestOnlyConflict(conflicted))
      return fail(`conflicts beyond ${KERNEL_MANIFEST_PATH}: ${conflicted.join(', ')}`)
    const cmds = manifestToolCommands(env)
    linkWorktreeDeps(opts.depsSource, wt)
    const steps: ReadonlyArray<readonly [string, () => string]> = [
      [
        'take ours',
        () =>
          git(wt, ['checkout', '--ours', '--', KERNEL_MANIFEST_PATH], env).ok
            ? ''
            : 'checkout --ours failed',
      ],
      ['regen', () => runTool(cmds.regen, [], wt, env)],
      [
        'stage',
        () => (git(wt, ['add', '--', KERNEL_MANIFEST_PATH], env).ok ? '' : 'git add failed'),
      ],
      [
        'unmerged',
        () => (worktreeConflictPaths(wt).length ? 'unmerged paths remain after regen' : ''),
      ],
      [
        'commit',
        () => {
          const c = git(wt, ['commit', '--no-edit', '-q'], env)
          return c.ok ? '' : `git commit failed: ${c.err}`
        },
      ],
      ['check', () => runTool(cmds.check, [], wt, env)],
      [
        'review',
        () => runTool(cmds.review, ['--root', wt, '--base', base, '--fail-on-pending'], wt, env),
      ],
    ]
    for (const [name, step] of steps) {
      const err = step()
      if (err) return fail(`${name}: ${err}`)
    }
    const sha = git(wt, ['rev-parse', 'HEAD'], env).out
    process.stderr.write(`MANIFEST_AUTO_REGEN ${branch} ${sha}\n`)
    return { ok: true, sha }
  } catch (err) {
    return fail(String((err as Error)?.message ?? err).split('\n')[0]!)
  }
}

/**
 * Worktree-less callers (merge-batch buildTip): merge `branch` onto `head` in a temporary detached worktree under
 * the kovo tmp dir (on disk, never /tmp), resolve, and drop the worktree. Returns the merge commit sha.
 */
export function resolveManifestConflictDetached(opts: {
  readonly repo: string
  readonly head: string
  readonly branch: { readonly name: string; readonly sha: string }
  readonly message: string
  readonly env: Env
}): ManifestRegenOutcome {
  const { repo, head, branch, env } = opts
  const wt = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-merge-manifest-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, head], env)
    if (!add.ok) return { ok: false, reason: `worktree add failed: ${add.err}` }
    const m = git(wt, ['merge', '--no-edit', '-q', '-m', opts.message, branch.sha], env)
    if (m.ok) return { ok: false, reason: 'merge unexpectedly clean in worktree' } // merge-tree disagreed: fail closed
    return resolveManifestConflict({
      worktree: wt,
      base: head,
      branch: branch.name,
      depsSource: repo,
      env,
    })
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt], env)
    rmSync(wt, { recursive: true, force: true })
  }
}

function main(argv: readonly string[]): number {
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 2) flags.set(argv[i]!, argv[i + 1] ?? '')
  const need = (k: string) => {
    const v = flags.get(k)
    if (!v)
      throw new Error(
        `usage: merge-train-manifest-conflict.mts --worktree <wt> --base <sha> --branch <name> --deps-source <repo> (missing ${k})`,
      )
    return v
  }
  const r = resolveManifestConflict({
    worktree: resolve(need('--worktree')),
    base: need('--base'),
    branch: need('--branch'),
    depsSource: resolve(need('--deps-source')),
    env: process.env,
  })
  if (r.ok) process.stdout.write(`${r.sha}\n`)
  return r.ok ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exit(main(process.argv.slice(2)))
  } catch (err) {
    process.stderr.write(`merge-train-manifest-conflict: ${(err as Error).message}\n`)
    process.exit(1)
  }
}
