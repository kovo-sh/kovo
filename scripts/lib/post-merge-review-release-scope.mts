/**
 * Which post-merge P0s block a release cut from a `release/v*` branch (`check-post-merge-review.mts
 * --fail-on-open --commit <sha>`). A P0 is excluded only when git proves that none of the code it was filed against is
 * in the release commit's history. Everything git cannot prove blocks as `unknown_ancestry`.
 *
 * A finding names the reviewed range `base..head`, and a kernel finding also names its reviewed commit in `landed`. The
 * head alone is not enough: a branch cut from the middle of a range holds part of the reviewed code but not the head, so
 * any commit of the range in the release blocks (`partly_in_release`). A commit the release copied with
 * `git cherry-pick -x` counts as in it; a pick whose source is not in the repo leaves nothing excluded.
 *
 * A closed P0 blocks too when its code is in the release but its fix is not (`fix_not_in_release`).
 */
import { spawnSync } from 'node:child_process'
import { type CherryPicks, readCherryPicks } from './cherry-picks.mts'
import { gateGitProbe, GateGitReadError } from './gate-git.mts'
import type { FindingRecord, FoldedFinding } from './post-merge-review-ledger.mts'

const SHA_RE = /^[0-9a-f]{7,64}$/
const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

export type ReleaseScopeVerdict =
  | { readonly kind: 'excluded' }
  | {
      readonly kind: 'blocking'
      readonly reason:
        | 'in_release'
        | 'partly_in_release'
        | 'fix_not_in_release'
        | 'unknown_ancestry'
      readonly detail: string
    }

type ReviewedCode = Pick<FindingRecord, 'base' | 'head' | 'landed'>

/** The resolved release commit and what it copied with `git cherry-pick -x`. */
interface Release {
  readonly commit: string
  readonly picks: CherryPicks
}

const git = (root: string, args: readonly string[]) =>
  spawnSync('git', args, { cwd: root, encoding: 'utf8' })

/** The full sha of commit `sha` in `root`; '' when it is malformed, ambiguous or not a commit there. */
export function resolveCommit(root: string, sha: unknown): string {
  if (typeof sha !== 'string' || !SHA_RE.test(sha)) return ''
  const r = git(root, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`])
  return r.status === 0 ? r.stdout.trim() : ''
}

/** Exit 0 is yes and 1 is no; any other outcome (a missing object, a git that did not run) is no answer. */
function isAncestor(root: string, commit: string, of: string): boolean | null {
  const r = git(root, ['merge-base', '--is-ancestor', commit, of])
  return r.status === 0 ? true : r.status === 1 ? false : null
}

function countCommits(root: string, revs: readonly string[]): number | null {
  const r = git(root, ['rev-list', '--count', ...revs])
  return r.status === 0 && /^\d+$/.test(r.stdout.trim()) ? Number(r.stdout.trim()) : null
}

/** A shallow clone answers "not an ancestor" for commits past its cut, so there every P0 blocks. */
const hasFullHistory = (root: string): boolean =>
  git(root, ['rev-parse', '--is-shallow-repository']).stdout?.trim() === 'false'

function scopeOf(
  root: string,
  { commit: release, picks }: Release,
  f: ReviewedCode,
): ReleaseScopeVerdict {
  const unknown = (detail: string): ReleaseScopeVerdict => ({
    kind: 'blocking',
    reason: 'unknown_ancestry',
    detail,
  })
  if (!Array.isArray(f.landed)) return unknown('the finding has no landed list')
  // `landed` holds branch names for a range review and the reviewed commit for a kernel review.
  const named = [f.head, ...f.landed.filter(l => FULL_SHA_RE.test(String(l)))]
  for (const name of named) {
    const commit = resolveCommit(root, name)
    if (!commit) return unknown(`commit ${JSON.stringify(name ?? null)} is not in ${root}`)
    const inside = isAncestor(root, commit, release)
    if (inside === null) return unknown(`git could not relate ${commit} to the release commit`)
    if (inside) return { kind: 'blocking', reason: 'in_release', detail: commit }
    if (picks.copied.has(commit))
      return { kind: 'blocking', reason: 'in_release', detail: `${commit} (cherry-picked)` }
  }
  const [base, head] = [resolveCommit(root, f.base), resolveCommit(root, f.head)]
  if (!base) return unknown(`range base ${JSON.stringify(f.base ?? null)} is not in ${root}`)
  const all = countCommits(root, [head, `^${base}`])
  const outside = countCommits(root, [head, `^${base}`, `^${release}`])
  if (all === null || outside === null) return unknown(`git could not list ${base}..${head}`)
  if (all !== outside)
    return {
      kind: 'blocking',
      reason: 'partly_in_release',
      detail: `${all - outside} of ${all} commit(s) in ${base}..${head}`,
    }
  if (picks.copied.size > 0) {
    const range = gateGitProbe(root, ['rev-list', head, `^${base}`])
    if (!range.ok) return unknown(`git could not list ${base}..${head}`)
    const copied = range.stdout.split('\n').filter(c => picks.copied.has(c))
    if (copied.length > 0)
      return {
        kind: 'blocking',
        reason: 'partly_in_release',
        detail: `${copied.length} of ${all} commit(s) in ${base}..${head} (cherry-picked)`,
      }
  }
  return picks.unresolved.length > 0
    ? unknown(`cherry-picked commit(s) ${picks.unresolved.join(', ')} not in ${root}`)
    : { kind: 'excluded' }
}

/** A closed finding: excluded when the release holds its fix (or none of its code), else blocking. */
function closedScopeOf(
  root: string,
  release: Release,
  f: ReviewedCode & Pick<FoldedFinding, 'closedBy'>,
): ReleaseScopeVerdict {
  const fix = resolveCommit(root, f.closedBy)
  if (fix && (release.picks.sources.has(fix) || isAncestor(root, fix, release.commit) === true))
    return { kind: 'excluded' }
  const code = scopeOf(root, release, f)
  if (code.kind === 'excluded' || code.reason === 'unknown_ancestry') return code
  return {
    kind: 'blocking',
    reason: 'fix_not_in_release',
    detail: fix
      ? `closed by ${fix}`
      : `closing commit ${JSON.stringify(f.closedBy ?? null)} is not in ${root}`,
  }
}

interface ReleaseJudge {
  readonly open: (f: ReviewedCode) => ReleaseScopeVerdict
  readonly closed: (f: ReviewedCode & Pick<FoldedFinding, 'closedBy'>) => ReleaseScopeVerdict
}

/** Judges findings against the resolved commit `release` of `root`. */
export function releaseScope(root: string, release: string): ReleaseJudge {
  const blind = (detail: string): ReleaseJudge => {
    const verdict = { kind: 'blocking', reason: 'unknown_ancestry', detail } as const
    return { open: () => verdict, closed: () => verdict }
  }
  if (!hasFullHistory(root)) return blind(`${root} has no full git history`)
  try {
    const held: Release = { commit: release, picks: readCherryPicks(root, release) }
    return { open: f => scopeOf(root, held, f), closed: f => closedScopeOf(root, held, f) }
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return blind(err.message)
  }
}
