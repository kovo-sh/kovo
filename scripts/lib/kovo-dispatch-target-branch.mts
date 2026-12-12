/**
 * kovo-dispatch `--target-branch` auto-sync + `--audit-branch` read-only mirror (git-injected, hermetic-testable).
 *
 *   1. `syncTargetBranch`: before a job launches onto an integration branch (and before `--promote-main`
 *      gates it), merge the upstream refs (`origin/main`, `main`) the branch does not yet contain. A pure
 *      fast-forward moves the ref by compare-and-swap; anything else is a `--no-edit` ort merge inside a
 *      clean temporary detached worktree (removed in `finally`), then a CAS `update-ref`. A branch checked
 *      out in a clean worktree merges in place; a dirty one, or a genuine conflict, fails with a clear line.
 *   2. `openAuditMirror`: a detached read-only worktree of `<ref>` with `<ref>.diff` (three-dot diff vs the
 *      newest upstream) written inside it; `close()` removes the worktree + scratch dir.
 *
 * Both upstreams are candidates because a fleet checkout's `origin` can lag its local `main` (the ref every
 * integration branch is cut from and every promotion lands on); an upstream already contained in another
 * candidate (or in the branch) is skipped, so the merge set is always the minimal one.
 */

import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'

type GitResult = { code: number; stdout: string; stderr?: string }
export type Git = (cwd: string, args: string[]) => GitResult
type Upstream = { ref: string; sha: string }

/** Upstreams an integration branch is kept current with (freshest wins; diverged ones both merge). */
export const TARGET_SYNC_UPSTREAMS: readonly string[] = Object.freeze(['origin/main', 'main'])
export const AUDIT_BRANCH_FLAG = '--audit-branch'
/** Read-only modes an `--audit-branch` mirror serves. */
export const AUDIT_BRANCH_MODES: readonly string[] = Object.freeze(['research', 'review'])
const SHA_RE = /^[0-9a-f]{40}$/
const REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const MAX_CONFLICT_FILES = 20

const revParse = (git: Git, cwd: string, ref: string): string | null => {
  const r = git(cwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
}
const isAncestor = (git: Git, cwd: string, a: string, b: string) =>
  a === b || git(cwd, ['merge-base', '--is-ancestor', a, b]).code === 0
const identArgs = (git: Git, cwd: string) =>
  git(cwd, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']

/** Error message for an unusable `--audit-branch` value, or null. */
export function auditBranchProblem(ref: unknown): string | null {
  const bad = `invalid branch name ${JSON.stringify(ref)}`
  if (typeof ref !== 'string' || !REF_RE.test(ref)) return bad
  if (/\/\/|\/$|\.\.|\.lock$|@\{/.test(ref) || ref.split('/').some(s => s.startsWith('.')))
    return bad
  return null
}

/** Resolvable upstreams with every candidate already contained in another candidate dropped. */
export function freshestUpstreams(git: Git, repoRoot: string): Upstream[] {
  const all: Upstream[] = []
  for (const ref of TARGET_SYNC_UPSTREAMS) {
    const sha = revParse(git, repoRoot, ref)
    if (sha && !all.some(u => u.sha === sha)) all.push({ ref, sha })
  }
  return all.filter(u => !all.some(o => o !== u && isAncestor(git, repoRoot, u.sha, o.sha)))
}

/** Upstreams `tip` does not contain yet (the merge set of a sync). */
export function pendingUpstreams(git: Git, repoRoot: string, tip: string): Upstream[] {
  return freshestUpstreams(git, repoRoot).filter(u => !isAncestor(git, repoRoot, u.sha, tip))
}

export type TargetSync =
  | { ok: true; status: 'up-to-date' | 'fast-forward' | 'merged'; sha: string; line: string }
  | { ok: false; status: 'conflict' | 'failed'; line: string }

type SyncInput = {
  repoRoot: string
  ref: string
  git: Git
  /** Parent dir for the temporary worktree (never the /tmp tmpfs: the caller passes the kovo tmp dir). */
  scratchRoot: string
  /** Worktree that has `<ref>` checked out (merge in place there), else null. */
  targetWorktree?: string | null
  isDirty?: (dir: string) => boolean
}

/** Merge `ups` into `dir`'s HEAD one by one; aborts a conflicting merge and reports its files. */
function mergeInto(git: Git, dir: string, ref: string, ups: Upstream[]): TargetSync | null {
  for (const u of ups) {
    const msg = `Merge ${u.ref} into ${ref} (kovo-dispatch target sync)`
    const r = git(dir, [...identArgs(git, dir), 'merge', '--no-edit', '-m', msg, u.sha])
    if (r.code === 0) continue
    const files = git(dir, ['diff', '--name-only', '--diff-filter=U'])
      .stdout.split('\n')
      .filter(Boolean)
    git(dir, ['merge', '--abort'])
    const why = files.length
      ? `conflicts with ${u.ref} in ${files.slice(0, MAX_CONFLICT_FILES).join(', ')}`
      : `git merge ${u.ref} failed: ${(r.stderr ?? r.stdout).split('\n')[0]}`
    return { ok: false, status: files.length ? 'conflict' : 'failed', line: `${ref}: ${why}` }
  }
  return null
}

/** Merge the pending upstreams into `refs/heads/<ref>` (see the module doc). Never throws on git failures. */
export function syncTargetBranch(input: SyncInput): TargetSync {
  const { repoRoot, ref, git, scratchRoot, targetWorktree = null, isDirty = () => false } = input
  const fail = (line: string): TargetSync => ({
    ok: false,
    status: 'failed',
    line: `${ref}: ${line}`,
  })
  const tip = revParse(git, repoRoot, `refs/heads/${ref}`)
  if (!tip) return fail('branch missing')
  const ups = pendingUpstreams(git, repoRoot, tip)
  const names = ups.map(u => u.ref).join('+')
  if (!ups.length)
    return { ok: true, status: 'up-to-date', sha: tip, line: `${ref} contains upstream` }
  if (targetWorktree) {
    if (isDirty(targetWorktree))
      return fail(`checked out at ${targetWorktree} with uncommitted changes`)
    const bad = mergeInto(git, targetWorktree, ref, ups)
    const sha = revParse(git, repoRoot, `refs/heads/${ref}`)
    if (bad || !sha) return bad ?? fail('tip unreadable after the merge')
    return { ok: true, status: 'merged', sha, line: `${ref} merged ${names} in ${targetWorktree}` }
  }
  const cas = (next: string, status: 'fast-forward' | 'merged'): TargetSync => {
    const msg = `kovo-dispatch target sync: ${names}`
    if (git(repoRoot, ['update-ref', '-m', msg, `refs/heads/${ref}`, next, tip]).code !== 0)
      return fail('moved during the sync (compare-and-swap refused)')
    return { ok: true, status, sha: next, line: `${ref} ${status} ${names} at ${next.slice(0, 8)}` }
  }
  if (ups.length === 1 && isAncestor(git, repoRoot, tip, ups[0].sha))
    return cas(ups[0].sha, 'fast-forward')
  const dir = mkdtempSync(join(scratchRoot, 'kovo-target-sync-'))
  const wt = join(dir, 'wt')
  try {
    const add = git(repoRoot, ['worktree', 'add', '--detach', '--quiet', wt, tip])
    if (add.code !== 0) return fail(`temporary worktree failed: ${add.stderr ?? add.stdout}`)
    const bad = mergeInto(git, wt, ref, ups)
    if (bad) return bad
    const next = revParse(git, wt, 'HEAD')
    return next ? cas(next, 'merged') : fail('merge head unreadable')
  } finally {
    git(repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(dir, { recursive: true, force: true })
    git(repoRoot, ['worktree', 'prune'])
  }
}

/** `<ref>.diff` file name (path separators flattened so it sits at the mirror root). */
export function auditDiffName(ref: string): string {
  return `${ref.replace(/[^A-Za-z0-9._-]/g, '_')}.diff`
}

/** Brief section telling a research/review worker where it runs and where the diff is. */
export function auditBriefSection(ref: string): string {
  return [
    '## Audit Mirror',
    `You run inside a detached read-only checkout of \`${ref}\` (removed when you exit).`,
    `\`./${auditDiffName(ref)}\` holds its three-dot diff vs the newest of ` +
      `${TARGET_SYNC_UPSTREAMS.join(' / ')}; never edit or commit here.`,
  ].join('\n')
}

export type AuditMirror =
  | { ok: true; dir: string; diffPath: string; base: string; close: () => void }
  | { ok: false; reason: string }

/** Detached worktree of `<ref>` + its `<ref>.diff`; the caller runs the worker inside and calls close(). */
export function openAuditMirror(input: {
  repoRoot: string
  ref: string
  git: Git
  scratchRoot: string
}): AuditMirror {
  const { repoRoot, ref, git, scratchRoot } = input
  const sha = revParse(git, repoRoot, ref)
  if (!sha) return { ok: false, reason: `${ref} does not resolve to a commit` }
  const base = freshestUpstreams(git, repoRoot)[0]
  if (!base) return { ok: false, reason: `none of ${TARGET_SYNC_UPSTREAMS.join(', ')} resolves` }
  const root = mkdtempSync(join(scratchRoot, 'kovo-audit-mirror-'))
  const dir = join(root, 'mirror')
  const close = () => {
    git(repoRoot, ['worktree', 'remove', '--force', dir])
    rmSync(root, { recursive: true, force: true })
    git(repoRoot, ['worktree', 'prune'])
  }
  const add = git(repoRoot, ['worktree', 'add', '--detach', '--quiet', dir, sha])
  if (add.code !== 0) {
    close()
    return { ok: false, reason: `worktree add failed: ${add.stderr ?? add.stdout}` }
  }
  const diffPath = join(dir, auditDiffName(ref))
  const diff = git(dir, [
    'diff',
    '--no-color',
    '--no-ext-diff',
    `--output=${diffPath}`,
    `${base.sha}...${sha}`,
  ])
  if (diff.code !== 0) {
    close()
    return {
      ok: false,
      reason: `git diff ${base.ref}...${ref} failed: ${diff.stderr ?? diff.stdout}`,
    }
  }
  return { ok: true, dir, diffPath, base: base.ref, close }
}
