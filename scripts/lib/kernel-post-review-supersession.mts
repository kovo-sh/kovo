/**
 * R3-05 post-review supersession (`Supersedes-post-review: <old-id>`): a follow-up kernel commit that registers its
 * own `Post-review: pending <new-id>` may fold a still-open prior obligation `<old-id>` into ONE tip-diff review.
 * The backlog scan (`kernel-post-review-scan.ts`, the `check-kernel-review.ts --fail-on-pending` authority) applies
 * it; the async dispatcher (`kernel-post-merge-review.mts`) then never starts a separate review of `<old-id>`.
 *
 * Fail closed on BOTH invariants (any doubt keeps `<old-id>` open and reviewable on its own):
 *   1. Coverage: the superseding review reads ONLY its own window (`landingRange` at HEAD, `base..head`: the diff its
 *      post-merge reviewer reads), so `<old-id>`'s changes are reviewed only when they are IN that diff. EVERY commit
 *      of `<old-id>`'s own review window must lie inside the superseding window (commit-set containment: e.g. both
 *      land in one merge), and EVERY kernel-manifest file the old window touched must be touched by it. Touching the
 *      same file names is never enough: an old id landed by an earlier merge sits in the superseding window's base,
 *      so its changed lines never show up as diff lines. One commit outside the window, one omitted kernel file, an
 *      unresolvable window, a missing manifest, or a superseding commit that is a strict ancestor of the pending
 *      commit (or whose ancestry git cannot answer) rejects the claim.
 *   2. Closure order: `<old-id>` closes ONLY once EVERY id the superseding commit registers is itself closed by a
 *      valid `Closes-post-review:` + `Reviewed-by:` closer (the review loop lands a closer only on approval, so a
 *      pending or rejected superseding review never closes `<old-id>`). Chains resolve to a fixpoint seeded by
 *      genuinely closed ids only, so a supersession cycle never closes anything.
 */
import { gateGitProbe } from './gate-git.mts'
import { KernelManifestError, readKernelManifestAtGitRef } from '../kernel-manifest-membership.ts'

/** Every main tip's merge-gate PASS stamp (merge-batch-landing.mts / merge-stream.sh `fast_forward_base`). */
const MERGE_GATE_NOTES = 'refs/notes/merge-gate'

/** The committed kernel manifest at `ref`, or why it is unusable (absent or malformed: callers fail closed). */
export function kernelManifestAt(rootDir: string, ref: string): ReadonlySet<string> | string {
  try {
    return (
      readKernelManifestAtGitRef(rootDir, ref) ??
      `no scripts/kernel-manifest.json at ${ref.slice(0, 12)}`
    )
  } catch (err) {
    if (err instanceof KernelManifestError) return err.message
    throw err
  }
}

export type Git = (args: readonly string[]) => { ok: boolean; out: string }

/**
 * `M^1..M` of the merge M that brought `pending` onto the first-parent line of `tip` (one branch of a batch landing), or
 * null when `pending` is on that line itself: no merge shows its changes.
 */
function landingMerge(
  git: Git,
  pending: string,
  tip: string,
): { base: string; head: string } | null {
  const line = git(['rev-list', '--first-parent', tip]).out.split('\n')
  if (line.includes(pending)) return null
  const after = new Set(git(['rev-list', '--ancestry-path', `${pending}..${tip}`]).out.split('\n'))
  const head = line.findLast(c => after.has(c))
  const base = head === undefined ? undefined : line[line.indexOf(head) + 1]
  return head === undefined || base === undefined ? null : { base, head }
}

/**
 * The main tip before the tip `head`: its first parent when stamped (how the train lands a merge), else the stamped
 * ancestor that contains every other one. A stamp alone is no proof: a tip whose push was refused keeps its own, and
 * beside the real tip neither contains the other (null).
 */
function previousMainTip(git: Git, head: string, isTip: (sha: string) => boolean): string | null {
  const first = git(['rev-parse', '--verify', '--quiet', `${head}^1`])
  if (first.ok && isTip(first.out)) return first.out
  const listed = git(['rev-list', '--topo-order', head])
  const newest = listed.out.split('\n').slice(1).find(isTip)
  if (!listed.ok || newest === undefined) return null
  const beside = git(['rev-list', head, `^${newest}`])
  return beside.ok && !beside.out.split('\n').some(c => c !== head && isTip(c)) ? newest : null
}

/**
 * The review range of the landing that brought `pending` onto main, as seen from the main tip `landing`. That landing is
 * the first main tip that contains it: every main tip carries the `refs/notes/merge-gate` PASS stamp
 * (.githooks/reference-transaction) and contains the one before it, whatever its parents look like. (A branch that had
 * merged main in and landed as it was makes main's first-parent line the branch's own, so the line of a LATER tip never
 * names a landing.)
 *   - The branch was merged: the range is that one merge (`landingMerge`), never the rest of its batch.
 *   - It landed as a fast-forward: the previous main tip to `pending`.
 * A checkout without the stamps (a pool node's bundle, a scratch repo) reads the merge from `landing` itself and fails
 * closed on a fast-forward. The range is a settled review's key: it must not change while main moves on.
 */
export function landingRange(
  git: Git,
  pending: string,
  landing: string,
): { base: string; head: string } | string {
  const [at, to] = [pending.slice(0, 12), landing.slice(0, 12)]
  const notes = git(['notes', `--ref=${MERGE_GATE_NOTES}`, 'list'])
  if (!notes.ok) return `git notes --ref=${MERGE_GATE_NOTES} list failed`
  const stamped = new Set(notes.out.split('\n').flatMap(l => l.split(' ')[1] ?? []))
  const own = git(['rev-parse', '--verify', `${pending}^{commit}`])
  if (!own.ok) return `cannot resolve pending commit ${at}`
  const after = git(['rev-list', '--topo-order', '--ancestry-path', `${own.out}..${landing}`])
  if (!after.ok) return `git rev-list --ancestry-path ${at}..${to} failed`
  const isTip = (sha: string) => stamped.has(sha)
  const tip = [...after.out.split('\n').filter(Boolean), own.out].findLast(isTip)
  const merge = landingMerge(git, own.out, tip ?? landing)
  if (merge !== null) return merge
  const base = tip === undefined ? null : previousMainTip(git, tip, isTip)
  return base === null
    ? `fast-forward landing of ${at}: no stamped main tip bounds the branch`
    : { base, head: own.out }
}

/** How one post-review obligation relates to a `Supersedes-post-review:` claim on it. */
export type PostReviewSupersession =
  | { readonly kind: 'none' }
  /** A valid claim whose superseding review is still open: the obligation stays open, never reviewed on its own. */
  | { readonly kind: 'pending'; readonly by: readonly string[]; readonly commit: string }
  /** Every superseding id closed cleanly: the obligation closed through them. */
  | { readonly kind: 'closed'; readonly by: readonly string[]; readonly commit: string }

/** One `Supersedes-post-review: <oldId>` trailer on `commit`, which registers the pending ids `newIds`. */
export interface SupersessionClaim {
  readonly oldId: string
  readonly commit: string
  readonly newIds: readonly string[]
}

/** The scan entry fields supersession reads and rewrites (`kernel-post-review-scan.ts` `PostReviewEntry`). */
export interface SupersedableEntry {
  readonly reviewId: string
  readonly commit: string
  readonly closed: boolean
  readonly closedBy: string | null
  readonly closeFailures: string[]
  readonly supersession: PostReviewSupersession
}

interface ReviewWindow {
  /** Every commit in `base..head` (the commits whose changes the window's diff shows). */
  readonly commits: ReadonlySet<string>
  readonly files: ReadonlySet<string>
  readonly kernelFiles: readonly string[]
}

/**
 * Apply every claim to the scan's `open` / `closed` entries (see the module doc). Rejected claims add a
 * `closeFailures` line to the obligation they named; nothing ever moves from `closed` back to `open`.
 */
export function resolvePostReviewSupersessions<E extends SupersedableEntry>(o: {
  readonly rootDir: string
  readonly open: readonly E[]
  readonly closed: readonly E[]
  readonly claims: readonly SupersessionClaim[]
}): { open: E[]; closed: E[] } {
  const open = [...o.open]
  const closed = [...o.closed]
  if (o.claims.length === 0 || open.length === 0) return { open, closed }
  const git: Git = args => {
    const r = gateGitProbe(o.rootDir, args)
    return { ok: r.ok, out: r.stdout.trim() }
  }
  const headKernel = kernelManifestAt(o.rootDir, 'HEAD')
  const windows = new Map<string, ReviewWindow | string>()
  const windowOf = (sha: string): ReviewWindow | string => {
    const cached = windows.get(sha)
    if (cached !== undefined) return cached
    const w = reviewWindow(o.rootDir, git, sha, headKernel)
    windows.set(sha, w)
    return w
  }
  const claimFailure = (entry: E, claim: SupersessionClaim): string | null => {
    const at = `${claim.commit.slice(0, 12)}: Supersedes-post-review: ${claim.oldId}`
    const mb = git(['merge-base', claim.commit, entry.commit])
    if (!mb.ok || mb.out === claim.commit)
      return `${at}: superseding commit predates (is an ancestor of) the pending commit, or ancestry is unknown`
    const before = windowOf(entry.commit)
    if (typeof before === 'string')
      return `${at}: review window of ${entry.reviewId} unresolved (${before})`
    const after = windowOf(claim.commit)
    if (typeof after === 'string') return `${at}: superseding review window unresolved (${after})`
    const outside = [...before.commits].filter(c => !after.commits.has(c))
    if (outside.length)
      return `${at}: superseding review window omits commit(s) ${outside.map(c => c.slice(0, 12)).join(', ')} of ${entry.reviewId} (already in its base: never shown as diff lines)`
    const omitted = before.kernelFiles.filter(f => !after.files.has(f))
    if (omitted.length)
      return `${at}: superseding review window omits kernel file(s) ${omitted.join(', ')} of ${entry.reviewId}`
    return null
  }
  const valid = new Map<E, SupersessionClaim[]>()
  for (const entry of open) {
    for (const claim of o.claims.filter(c => c.oldId === entry.reviewId)) {
      const failure = claimFailure(entry, claim)
      if (failure) entry.closeFailures.push(failure)
      else valid.set(entry, [...(valid.get(entry) ?? []), claim])
    }
  }
  // An id is closed when it has a closed obligation and none open (one id may be pending on several commits).
  const closerOf = (id: string): string | null =>
    open.some(e => e.reviewId === id)
      ? null
      : (closed.find(e => e.reviewId === id)?.closedBy ?? null)
  for (let moved = true; moved;) {
    moved = false
    for (const [entry, claims] of valid) {
      const done = claims.find(c => c.newIds.every(id => closerOf(id) !== null))
      if (!done) continue
      open.splice(open.indexOf(entry), 1)
      valid.delete(entry)
      const supersession = { kind: 'closed', by: done.newIds, commit: done.commit } as const
      closed.push({
        ...entry,
        closed: true,
        closedBy: closerOf(done.newIds[0]!),
        closeFailures: [],
        supersession,
      })
      moved = true
    }
  }
  const pending = (e: E): E => {
    const c = valid.get(e)?.[0]
    return c ? { ...e, supersession: { kind: 'pending', by: c.newIds, commit: c.commit } } : e
  }
  return { open: open.map(pending), closed }
}

/** The commits and files of `sha`'s landing review window at HEAD, and those that are kernel files at HEAD / either window end. */
function reviewWindow(
  rootDir: string,
  git: Git,
  sha: string,
  headKernel: ReadonlySet<string> | string,
): ReviewWindow | string {
  if (typeof headKernel === 'string') return headKernel
  const range = landingRange(git, sha, 'HEAD')
  if (typeof range === 'string') return range
  const diff = git(['diff', '--no-renames', '--name-only', range.base, range.head])
  if (!diff.ok) return `git diff ${range.base.slice(0, 12)}..${range.head.slice(0, 12)} failed`
  const files = new Set(diff.out.split('\n').filter(Boolean))
  const revs = git(['rev-list', `${range.base}..${range.head}`])
  if (!revs.ok) return `git rev-list ${range.base.slice(0, 12)}..${range.head.slice(0, 12)} failed`
  const commits = new Set(revs.out.split('\n').filter(Boolean))
  if (commits.size === 0)
    return `empty review window ${range.base.slice(0, 12)}..${range.head.slice(0, 12)}`
  // Over-approximate the kernel set (HEAD ∪ both window ends): a wider old-id set only makes coverage stricter.
  const sets = [headKernel, ...[range.base, range.head].map(r => kernelManifestAt(rootDir, r))]
  const kernelFiles = [...files]
    .filter(f => sets.some(s => typeof s !== 'string' && s.has(f)))
    .sort()
  return { commits, files, kernelFiles }
}
