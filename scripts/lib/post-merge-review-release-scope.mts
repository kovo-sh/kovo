/**
 * Which open post-merge P0s block a release cut from a `release/v*` branch (`check-post-merge-review.mts
 * --fail-on-open --commit <sha>`). A P0 is excluded only when git proves that none of the code it was filed against is
 * in the release commit's history. Everything git cannot prove blocks as `unknown_ancestry`.
 *
 * A finding names the reviewed range `base..head`, and a kernel finding also names its reviewed commit in `landed`. The
 * head alone is not enough: a branch cut from the middle of a range holds part of the reviewed code but not the head, so
 * any commit of the range in the release blocks (`partly_in_release`).
 */
import { spawnSync } from 'node:child_process'
import type { FindingRecord } from './post-merge-review-ledger.mts'

const SHA_RE = /^[0-9a-f]{7,64}$/
const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

export type ReleaseScopeVerdict =
  | { readonly kind: 'excluded' }
  | {
      readonly kind: 'blocking'
      readonly reason: 'in_release' | 'partly_in_release' | 'unknown_ancestry'
      readonly detail: string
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
  release: string,
  f: Pick<FindingRecord, 'base' | 'head' | 'landed'>,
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
  }
  const [base, head] = [resolveCommit(root, f.base), resolveCommit(root, f.head)]
  if (!base) return unknown(`range base ${JSON.stringify(f.base ?? null)} is not in ${root}`)
  const all = countCommits(root, [head, `^${base}`])
  const outside = countCommits(root, [head, `^${base}`, `^${release}`])
  if (all === null || outside === null) return unknown(`git could not list ${base}..${head}`)
  return all === outside
    ? { kind: 'excluded' }
    : {
        kind: 'blocking',
        reason: 'partly_in_release',
        detail: `${all - outside} of ${all} commit(s) in ${base}..${head}`,
      }
}

/** Judges findings against the resolved commit `release` of `root`. */
export function releaseScope(
  root: string,
  release: string,
): (f: Pick<FindingRecord, 'base' | 'head' | 'landed'>) => ReleaseScopeVerdict {
  if (hasFullHistory(root)) return f => scopeOf(root, release, f)
  return () => ({
    kind: 'blocking',
    reason: 'unknown_ancestry',
    detail: `${root} has no full git history`,
  })
}
