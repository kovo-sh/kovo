/**
 * Which reverts of a reviewed range `base..head` take back only what the range itself brought. They restore nothing
 * older than `base`, so they say nothing about a release that holds none of the range
 * (post-merge-review-release-scope.mts).
 *
 * That the revert and the reverted commits are both in the range is not enough. A branch can leave `main` before an old
 * defect was removed there, change that code, take `main` in, and then revert its own change: the defect is back, on top
 * of the `main` that had removed it. So git must prove all of this:
 *   1. `head` grew from `base`.
 *   2. Going back from the revert, commit by commit, each one is in the range and has exactly one parent, down to the
 *      reverted commit (for `<from>..<to>`: to `<to>`, and on to `<from>` or the commit right after it). With no merge
 *      on the way, no work from outside the range came between the change and its revert, and none is taken back.
 * A reverted merge is never proven: what its revert restores depends on the parent it was made against.
 */
import { gateGitProbe, gateGitRead } from './gate-git.mts'
import type { Revert } from './post-merge-review-release-scope.mts'

/** A finding's reviewed range, its ends as full shas, and the reverts its commits name. */
export interface RevertingRange {
  readonly base: string
  readonly head: string
  readonly range: readonly string[]
  readonly reverts: readonly Revert[]
}

/** Condition 2 for one revert. */
function takesBackOwnWork(
  { by, from, to }: Revert,
  inRange: ReadonlySet<string>,
  parentsOf: ReadonlyMap<string, readonly string[]>,
): boolean {
  const line: string[] = []
  let before = by
  while (inRange.has(before)) {
    const parents = parentsOf.get(before) ?? []
    if (parents.length !== 1) break
    line.push(before)
    before = parents[0]!
  }
  const reverted = line.indexOf(to)
  if (reverted < 1) return false
  return from === null || from === before || line.indexOf(from) > reverted
}

/** The reverts of each of `ranges`, in order, without those git proves to take back only what that range brought. */
export function withoutOwnReverts(
  root: string,
  ranges: readonly RevertingRange[],
): ReadonlyArray<readonly Revert[]> {
  const listed = new Set(ranges.flatMap(r => (r.reverts.length > 0 ? r.range : [])))
  if (listed.size === 0) return ranges.map(r => r.reverts)
  const args = ['rev-list', '--no-walk', '--parents', '--stdin']
  const parentsOf = new Map(
    gateGitRead(root, args, [...listed].map(c => `${c}\n`).join(''))
      .split('\n')
      .filter(Boolean)
      .map(l => l.split(' '))
      .map(([c, ...parents]) => [c!, parents]),
  )
  const grown = new Map<string, boolean>()
  const grewFromBase = ({ base, head }: RevertingRange): boolean => {
    const key = `${base}..${head}`
    const known =
      grown.get(key) ?? gateGitProbe(root, ['merge-base', '--is-ancestor', base, head]).ok
    grown.set(key, known)
    return known
  }
  return ranges.map(r => {
    if (r.reverts.length === 0) return r.reverts
    const inRange = new Set(r.range)
    const others = r.reverts.filter(revert => !takesBackOwnWork(revert, inRange, parentsOf))
    return others.length < r.reverts.length && grewFromBase(r) ? others : r.reverts
  })
}
