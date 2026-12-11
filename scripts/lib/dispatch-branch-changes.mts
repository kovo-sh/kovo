/**
 * The one "branch's own changes" primitive for every kovo-dispatch post-run guard (kernel-manifest guard,
 * DAG lease audit, agent-docs guard).
 *
 * A repair worker dispatched at base B often merges current main, which has moved past B. Diffing
 * `B...branch` then attributes main's already-landed commits to the worker. Instead:
 *
 *  - own commits = `rev-list <tip> ^<baseSha> ^<each present trusted mainline>`, where trusted mainlines
 *    are `refs/heads/main`, `refs/remotes/origin/main` and any caller `targetRefs` (e.g. a DAG
 *    `--target-branch`). A mainline that already contains the tip (the branch landed) is replaced by its
 *    pre-merge head (first parent of the merge commit whose other parent is the tip, else the newest
 *    reflog entry not containing the tip); when that is unresolvable the mainline is dropped, which
 *    over-attributes (fails closed) instead of hiding work.
 *  - files = per own commit, `git diff-tree -c`: plain commits list every touched path; merge commits list
 *    only paths whose result differs from EVERY parent, so a clean merge of main adds nothing while a
 *    hand-edited conflict resolution still counts.
 *
 * Any git failure throws `BranchChangesError` (fail closed); callers turn it into their guard failure.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'

export const TRUSTED_MAINLINE_REFS: readonly string[] = [
  'refs/heads/main',
  'refs/remotes/origin/main',
]
const MAX_REFLOG_SCAN = 200
const GIT_MAX_BUFFER = 64 << 20

export class BranchChangesError extends Error {
  readonly code = 'BRANCH_CHANGES_UNREADABLE'
}

interface GitSpawnResult {
  status: number | null
  stdout: string | Buffer | null
  stderr: string | Buffer | null
}
type GitSpawn = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8'; maxBuffer: number; input?: string },
) => GitSpawnResult

export interface BranchOwnChangesArgs {
  repoRoot: string
  /** Branch name under `refs/heads/` (e.g. `agents/<stream>`). */
  branch: string
  /** Dispatch base (sha or ref); always trusted. */
  baseSha: string
  /** Extra trusted mainline refs (bare names resolve under `refs/heads/`). */
  targetRefs?: readonly string[]
  spawnSync?: GitSpawn
}

const headRef = (ref: string) => (ref.startsWith('refs/') ? ref : `refs/heads/${ref}`)

function gitRunner(repoRoot: string, spawn: GitSpawn) {
  const run = (args: string[], input?: string) => {
    const opts = { encoding: 'utf8' as const, maxBuffer: GIT_MAX_BUFFER }
    const r = spawn(
      'git',
      ['-C', repoRoot, ...args],
      input === undefined ? opts : { ...opts, input },
    )
    return { status: r.status, out: String(r.stdout ?? ''), err: String(r.stderr ?? '').trim() }
  }
  const must = (args: string[], input?: string) => {
    const r = run(args, input)
    if (r.status !== 0)
      throw new BranchChangesError(`git ${args.join(' ')} exited ${r.status}: ${r.err}`)
    return r.out
  }
  const isAncestor = (a: string, b: string) => {
    const r = run(['merge-base', '--is-ancestor', a, b])
    if (r.status === 0 || r.status === 1) return r.status === 0
    throw new BranchChangesError(
      `git merge-base --is-ancestor ${a} ${b} exited ${r.status}: ${r.err}`,
    )
  }
  return { run, must, isAncestor }
}

type Git = ReturnType<typeof gitRunner>

/** Pre-merge head of `ref` when it already contains `tip`, else null (see module doc). */
function preMergeHead(git: Git, tip: string, ref: string): string | null {
  const merges = git.must([
    'rev-list',
    '--parents',
    '--merges',
    '--ancestry-path',
    `${tip}..${ref}`,
  ])
  for (const line of merges.split('\n')) {
    const [, first, ...others] = line.trim().split(/\s+/)
    if (first && others.includes(tip)) return first
  }
  const reflog = git.run(['reflog', 'show', '--format=%H', `-n${MAX_REFLOG_SCAN}`, ref])
  if (reflog.status !== 0) return null
  for (const sha of reflog.out.split('\n').map(s => s.trim())) {
    if (sha && !git.isAncestor(tip, sha)) return sha
  }
  return null
}

/** Trusted commits to exclude: the base plus every present mainline (pre-merge head once landed). */
function trustedExcludes(git: Git, tip: string, base: string, targetRefs: readonly string[]) {
  const exclude = [base]
  if (git.isAncestor(tip, base)) return exclude
  for (const ref of new Set([...TRUSTED_MAINLINE_REFS, ...targetRefs.map(headRef)])) {
    const r = git.run(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`])
    if (r.status !== 0) continue // absent mainline: nothing to trust
    const sha = r.out.trim()
    const trusted = git.isAncestor(tip, sha) ? preMergeHead(git, tip, ref) : sha
    if (trusted) exclude.push(trusted)
  }
  return exclude
}

/** Sorted paths changed by the branch's own commits (see module doc). Throws `BranchChangesError`. */
export function branchOwnChanges({
  repoRoot,
  branch,
  baseSha,
  targetRefs = [],
  spawnSync = nodeSpawnSync,
}: BranchOwnChangesArgs): string[] {
  const git = gitRunner(repoRoot, spawnSync)
  const rev = (ref: string) =>
    git.must(['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`]).trim()
  const tip = rev(`refs/heads/${branch}`)
  const exclude = trustedExcludes(git, tip, rev(baseSha), targetRefs)
  const shas = git.must(['rev-list', tip, ...exclude.map(sha => `^${sha}`)]).split('\n')
  const own = shas.map(s => s.trim()).filter(Boolean)
  if (own.length === 0) return []
  const diffArgs = ['diff-tree', '--stdin', '--root', '-c', '-r', '--no-commit-id', '--no-renames']
  const out = git.must(
    [...diffArgs, '--ignore-submodules=none', '--name-only', '-z'],
    `${own.join('\n')}\n`,
  )
  return [...new Set(out.split('\0').filter(Boolean))].sort()
}
