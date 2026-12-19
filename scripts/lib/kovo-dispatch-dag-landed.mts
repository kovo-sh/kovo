/**
 * Landed-upstream probe for `--dag` `dependsOn` edges (MASTER-PLAN-ASAP a). A node can exit non-zero AFTER its branch
 * already landed on the mainline (a post-merge bookkeeping warning, a post-run lease audit note): its code is on
 * `main`, so the strict `dependsOn` prerequisite is met and dependents must run instead of cascading
 * `skipped-upstream-failed`. The node itself keeps its failed status and detail.
 *
 * Wire fact only, never the row's own claim: the branch tip must carry own commits beyond the plan base (a tip the base
 * already contains is a branch that never diverged, or a stale earlier landing) AND be an ancestor of a trusted
 * mainline ref (`refs/heads/main` / `refs/remotes/origin/main`). Any missing input or git failure is `not_landed`
 * (fail closed: the dependents are skipped exactly as before).
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'

export type BranchLanding =
  | { readonly kind: 'landed'; readonly ref: string; readonly tip: string }
  | { readonly kind: 'not_landed'; readonly reason: string }

type GitSpawn = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8' },
) => { status: number | null; stdout: string | Buffer | null }

export interface BranchLandingWhere {
  readonly repoRoot: string | undefined
  readonly branch: string | null | undefined
  readonly baseSha: string | undefined
}

/** Whether `branch`'s own commits (beyond `baseSha`) are all contained in a trusted mainline ref. */
export function branchLandedOnMainline(
  { repoRoot, branch, baseSha }: BranchLandingWhere,
  spawn: GitSpawn = nodeSpawnSync,
): BranchLanding {
  if (!repoRoot || !branch || !baseSha)
    return { kind: 'not_landed', reason: 'repo_branch_or_base_unknown' }
  const git = (args: string[]) => spawn('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  const rev = (ref: string) => {
    const r = git(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`])
    return r.status === 0 ? String(r.stdout ?? '').trim() || null : null
  }
  const isAncestor = (a: string, b: string) => git(['merge-base', '--is-ancestor', a, b]).status
  const tip = rev(`refs/heads/${branch}`)
  if (!tip) return { kind: 'not_landed', reason: 'branch_unreadable' }
  const base = isAncestor(tip, baseSha)
  if (base === 0) return { kind: 'not_landed', reason: 'no_own_commits' }
  if (base !== 1) return { kind: 'not_landed', reason: 'base_unreadable' }
  for (const ref of TRUSTED_MAINLINE_REFS) {
    const head = rev(ref)
    if (head && isAncestor(tip, head) === 0) return { kind: 'landed', ref, tip }
  }
  return { kind: 'not_landed', reason: 'not_on_mainline' }
}
