/**
 * Which post-merge P0s block a release of one commit (`check-post-merge-review.mts --fail-on-open --commit <sha>`). The
 * rule is the same for a commit on `main` and one on a `release/v*` branch: a P0 is excluded only when git proves that
 * none of the code it was filed against is in the release commit's history. Everything git cannot prove blocks as
 * `unknown_ancestry`.
 *
 * A finding names the reviewed range `base..head`, and a kernel finding also names its reviewed commit in `landed`. The
 * head alone is not enough: a release cut from the middle of a range holds part of the reviewed code but not the head,
 * so any commit of the range in the release blocks (`partly_in_release`). A commit the release copied with
 * `git cherry-pick -x` after it left `main` counts as in it; such a pick whose source is not in the repo leaves nothing
 * excluded.
 *
 * A revert brings old code back, so a finding filed against one can hold for a release from before the reverted change.
 * When a reviewed commit reverts X (`Revert-of:` or `This reverts commit`, read by stale-revert-guard.mts), the finding
 * is excluded only if the release holds X, by ancestry or as a copy, and holds no other revert of it. Otherwise it blocks
 * (`restored_by_revert`), and an X that is no commit in the repo blocks as `unknown_ancestry`. Each X counts on its own.
 * Git cannot tell which part of a revert a finding is about, so this can block a release without the defect. Only the
 * tests of the fix can clear it then, outside this module: post-merge-review-absence-proof.mts.
 *
 * A revert that takes back only what its own range brought restores nothing older than the range, so it is ignored
 * (post-merge-review-own-reverts.mts says what git must prove for that).
 *
 * A landing brings several branches at once, so its range can name a revert that has nothing to do with the finding. Such
 * a revert is ignored for the finding when all of these hold, and counts as above when one does not:
 *   1. `blame` is `blame`: the commit that git blame names for the finding's line came with the finding's branch. `hunk`
 *      and `file` are guesses from the diffs, `none` is no branch, and `single` only says that the landing had one branch:
 *      git was not asked, and there is no other branch a revert could have come with.
 *   2. The revert came with another branch of the landing (`landed`), and is in no history of the finding's branch. A
 *      branch brought the commits its merge added to the first-parent line of the range. A branch with no merge there, or
 *      with two in the range, brought nothing git can prove.
 *   3. The revert commit touches no file that `file`, `edge` or `proof` could name. They are free text, so the file name
 *      up to its first dot is enough, as a word of its own in any case: folder and extension do not clear a file.
 *   4. The revert commit touches no file that the finding's branch changed in the landing, by a commit or by its merge.
 * A renamed file counts under both names.
 *
 * A closed P0 blocks too when its code is in the release but its fix is not (`fix_not_in_release`, or
 * `restored_by_revert` as above). The release holds the fix when it holds the closing commit, a commit with a
 * `Fixes-post-merge: <id>` line for it, or a commit with the closing commit's exact patch (a rebase leaves the ledger
 * naming the old sha). A picked merge that brought the closing commit counts only when a release commit has the merge's
 * exact patch against its first parent: a pick with `-m 2` or one changed in a conflict names the same merge without its
 * fix. A fix the release reverted counts as none (`fix_reverted`), unless the faulty code went too
 * (post-merge-review-fix-reverts.mts).
 *
 * The release history can start from a snapshot of an older one: a new root commit with exactly the tree of an old `main`
 * commit, and no parent. The old commits stay in the repo, but share no ancestor with the release. So the two are joined
 * where the trees are identical: the history of that old commit counts as history of the release, before the root, and
 * all rules here run on the joined history. A commit the old history reached only after its tree had changed away from
 * the snapshot's is later than the snapshot, even if it has the same tree again, and joins nothing. Code from a history
 * that shares no commit with the joined one blocks (`unknown_ancestry`): git cannot tell whether a snapshot holds it.
 *
 * The ledger has thousands of closed P0s, so git is asked once for all of them, and the cheap answers come first: the
 * fix by ancestry or id, then where the code is, then the fix by its patch. Only a finding all of these leave undecided
 * has its reverts judged.
 */
import { spawnSync } from 'node:child_process'
import { type CherryPicks, ownCommits, readCherryPicks } from './cherry-picks.mts'
import {
  GATE_GIT_MAX_BUFFER_BYTES,
  gateGitCommits,
  gateGitProbe,
  gateGitRead,
  GateGitReadError,
} from './gate-git.mts'
import { isLandingSubject } from './kovo-dispatch-wait-merged.mts'
import { withoutOwnReverts } from './post-merge-review-own-reverts.mts'
import { parseFixesPostMergeIds } from './post-merge-p0-fixes-line.mts'
import type { FindingRecord, FoldedFinding } from './post-merge-review-ledger.mts'
import {
  coveredBy,
  type FixReverts,
  fixReverts,
  type FixState,
  readUndoers,
} from './post-merge-review-fix-reverts.mts'
import { namedReverts } from './stale-revert-guard.mts'

const SHA_RE = /^[0-9a-f]{7,64}$/
const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

export type ReleaseScopeVerdict =
  | { readonly kind: 'excluded' }
  | {
      readonly kind: 'blocking'
      readonly reason:
        | 'in_release'
        | 'partly_in_release'
        | 'restored_by_revert'
        | 'fix_not_in_release'
        | 'fix_reverted'
        | 'unknown_ancestry'
      readonly detail: string
    }

type ReviewedCode = Pick<
  FindingRecord,
  'id' | 'base' | 'head' | 'landed' | 'file' | 'edge' | 'proof' | 'branch' | 'blame'
>
export type ClosedFinding = ReviewedCode & Pick<FoldedFinding, 'closedBy' | 'closings'>

/** One revert a commit message names. `to` (or `from`, for a range) is '' when it is no commit in the repo. */
export interface Revert {
  /** The commit whose message names it. */
  readonly by: string
  /** The reverted commit or `<from>..<to>` range as the message spells it. */
  readonly name: string
  readonly from: string | null
  readonly to: string
}

/** What git says about the release commit, read once per check. */
export interface Release {
  /** The release commit, and the older commits its history is joined with. */
  readonly tips: readonly string[]
  /** Its whole joined history, itself included: each commit with its parents. */
  readonly ancestors: ReadonlyMap<string, readonly string[]>
  /** What it copied with `git cherry-pick -x` since it left `main`. */
  readonly picks: CherryPicks
  /** The commits of its history that name a finding id in a `Fixes-post-merge:` line, by that id. */
  readonly fixes: ReadonlyMap<string, readonly string[]>
  /** The full commit sha of a sha some finding names; '' when it is no commit in the repo. */
  readonly commitOf: (sha: unknown) => string
  /** The commits of `<base>..<head>` in the joined history; null when git cannot list them. */
  readonly range: (base: string, head: string) => readonly string[] | null
  /** The commits of the release that `commit`, one of its own, does not have in its joined history. */
  readonly since: (commit: string) => readonly string[]
  /** The reverts each commit message names, for the release history and the reviewed commits. */
  readonly reverts: ReadonlyMap<string, readonly Revert[]>
  /** The reviewed commits whose history has a commit in common with the joined history of the release. */
  readonly shared: ReadonlySet<string>
}

/** A verdict that needs no revert judged, or code `absent` from the release unless one of `reverts` brought it back. */
type Place =
  | { readonly kind: 'settled'; readonly verdict: ReleaseScopeVerdict }
  | { readonly kind: 'absent'; readonly reverts: readonly Revert[] }

type HoldsReverted = (r: Revert) => boolean

const git = (root: string, args: readonly string[]) =>
  spawnSync('git', args, { cwd: root, encoding: 'utf8' })

/** The full sha of commit `sha` in `root`; '' when it is malformed, ambiguous or not a commit there. */
export function resolveCommit(root: string, sha: unknown): string {
  if (typeof sha !== 'string' || !SHA_RE.test(sha)) return ''
  const r = git(root, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`])
  return r.status === 0 ? r.stdout.trim() : ''
}

/** A shallow clone answers "not an ancestor" for commits past its cut, so there every P0 blocks. */
const hasFullHistory = (root: string): boolean =>
  git(root, ['rev-parse', '--is-shallow-repository']).stdout?.trim() === 'false'

const lines = (text: string): string[] => text.split('\n').filter(Boolean)

/** `landed` holds branch names for a range review and the reviewed commit for a kernel review. */
const landedShas = (f: ReviewedCode): string[] =>
  Array.isArray(f.landed) ? f.landed.filter(l => FULL_SHA_RE.test(String(l))) : []

/** Every revert named in the history of `tips`, by the commit that names it. */
function readReverts(root: string, tips: readonly string[]): Map<string, Revert[]> {
  const args = ['log', '--stdin', '-z', '--format=%H%n%B', '-i', '-F']
  const grep = ['--grep=Revert-of:', '--grep=This reverts commit']
  const log = gateGitRead(root, [...args, ...grep], tips.map(t => `${t}\n`).join(''))
  const named = log
    .split('\0')
    .filter(Boolean)
    .flatMap(entry => {
      const by = entry.slice(0, entry.indexOf('\n'))
      return namedReverts(entry).map(r => ({ by, ...r }))
    })
  const commits = gateGitCommits(
    root,
    named.flatMap(r => (r.from === null ? [r.to] : [r.from, r.to])),
  )
  const reverts = new Map<string, Revert[]>()
  for (const { by, from, to } of named) {
    const revert: Revert = {
      ...{ by, name: from === null ? to : `${from}..${to}` },
      ...{ from: from === null ? null : (commits.get(from) ?? ''), to: commits.get(to) ?? '' },
    }
    reverts.set(by, [...(reverts.get(by) ?? []), revert])
  }
  return reverts
}

/**
 * The commits of the release that copied each of `changes`, none of which is in its history: a `-x` pick of a commit,
 * or a commit with the exact patch of the change or of a picked merge that brought it. As for a fix, a pick that
 * names a merge proves nothing by itself.
 */
function copiesOf(root: string, { tips, picks }: Release, changes: readonly string[]) {
  const copies = new Map<string, readonly string[]>()
  if (changes.length === 0) return copies
  const args = ['rev-list', '--no-walk', '--parents', '--stdin']
  const listed = lines(gateGitRead(root, args, changes.map(c => `${c}\n`).join('')))
  const parents = new Map(listed.map(l => l.split(' ')).map(([c, ...ps]) => [c!, ps.length]))
  const patched = changes.filter(c => parents.get(c) !== 0) // a root commit has no first parent to compare with
  const merges = mergesBringing(root, picks.sources.keys(), patched)
  const held = patchesHeld(root, tips, [], [...new Set([...patched, ...merges.values()].flat())])
  for (const c of changes) {
    const named = parents.get(c) === 1 ? (picks.sources.get(c) ?? []) : []
    copies.set(c, [
      ...named,
      ...[c, ...(merges.get(c) ?? [])].flatMap(source => held.get(source) ?? []),
    ])
  }
  return copies
}

/**
 * Whether the release holds the change a revert names and no revert of it, for the reverts `asked`. What it copied is
 * read once, on first need.
 */
function heldChanges(
  root: string,
  release: Release,
  asked: readonly Revert[],
  undoers: () => ReturnType<typeof readUndoers>,
): HoldsReverted {
  const { ancestors } = release
  /** A later release commit reverts a part of `change`, or something `change` is a part of. */
  const undone = (change: Pick<Revert, 'from' | 'to'>): boolean => {
    const suspects = coveredBy(root, release, change).flatMap(c =>
      (undoers().get(c) ?? []).map(u => u.revert.by),
    )
    if (suspects.length === 0) return false
    const later = new Set(release.since(change.to))
    return suspects.some(c => later.has(c))
  }
  let copies: ReturnType<typeof copiesOf> | null = null
  const holds = ({ from, to }: Revert): boolean => {
    if (ancestors.has(to)) return !undone({ from, to })
    if (from !== null) return false // nothing proves that a whole range was copied
    const changes = asked.filter(r => r.to && r.from === null && !ancestors.has(r.to))
    copies ??= copiesOf(root, release, [...new Set(changes.map(r => r.to))])
    const by = copies.get(to) ?? []
    return by.length > 0 && !by.some(copy => undone({ from: null, to: copy }))
  }
  const known = new Map<string, boolean>()
  return r => {
    const key = `${r.from ?? ''}..${r.to}`
    const held = known.get(key) ?? holds(r)
    known.set(key, held)
    return held
  }
}

/** A root commit of the release history, and an older commit with exactly its tree. */
interface Join {
  readonly root: string
  readonly older: string
}

/**
 * The joins of the release history `ancestors` of `commit` with older ones, looked for in every ref and in
 * the histories of the commits `named`.
 */
function joinsOf(
  root: string,
  commit: string,
  ancestors: Release['ancestors'],
  named: readonly string[],
): Join[] {
  const roots = [...ancestors].flatMap(([c, parents]) => (parents.length === 0 ? [c] : []))
  const format = ['log', '--format=%H %T %P']
  const snapshots = lines(gateGitRead(root, [...format, '--no-walk', ...roots]))
  const others = [...format, '--topo-order', '--reverse', '--all', '--stdin']
  // Every branch of the repo is in this one read, so it has no size limit: cut short, it would hide a join.
  const read = spawnSync('git', others, {
    ...{ cwd: root, encoding: 'utf8', maxBuffer: Infinity },
    input: [`^${commit}`, ...named, ''].join('\n'),
  })
  if (read.status !== 0)
    throw new GateGitReadError(others, read.error?.message ?? (read.stderr.trim() || 'failed'))
  const commits = lines(read.stdout).map(l => l.trim().split(' '))
  return snapshots.flatMap(l => {
    const [snapshot, wanted] = l.trim().split(' ')
    /** Of each commit outside the release history and not grown from it: where it is relative to the snapshot. */
    const at = new Map<string, 'before' | 'same' | 'after'>()
    for (const [c, tree, ...parents] of commits) {
      const past = parents.map(p => at.get(p))
      if (past.includes(undefined)) continue
      const changed = past.includes('after') || (tree !== wanted && past.includes('same'))
      at.set(c!, changed ? 'after' : tree === wanted ? 'same' : 'before')
    }
    return [...at].flatMap(([older, is]) => (is === 'same' ? [{ root: snapshot!, older }] : []))
  })
}

/**
 * The commits in the histories of `tips` that share a commit with the history growing from `roots`. Two histories with
 * a commit in common have that commit's roots in common, so these are the descendants of `roots`.
 */
function sharedWith(root: string, roots: readonly string[], tips: readonly string[]): Set<string> {
  const args = ['rev-list', '--stdin', ...roots.map(r => `--ancestry-path=${r}`)]
  return new Set(lines(gateGitRead(root, args, [...roots, ...tips].map(t => `${t}\n`).join(''))))
}

function readRelease(
  root: string,
  commit: string,
  findings: readonly ReviewedCode[],
  closings: readonly string[],
): Release {
  const named = findings.flatMap(f => [f.base, f.head, ...landedShas(f)]).concat(closings)
  const isSha = (s: unknown): s is string => typeof s === 'string' && SHA_RE.test(s)
  const commits = gateGitCommits(root, named.filter(isSha))
  const fixing = ['log', '-z', '--format=%H%n%B', '-F', '--grep=Fixes-post-merge:']
  const ranges = new Map<string, readonly string[] | null>()
  const historyOf = (tips: readonly string[]) =>
    lines(gateGitRead(root, ['rev-list', '--parents', ...tips]))
      .map(l => l.split(' '))
      .map(([c, ...parents]) => [c!, parents] as const)
  const own = new Map(historyOf([commit]))
  const joins = joinsOf(root, commit, own, [...new Set(commits.values())])
  const older = [...new Set(joins.map(j => j.older))]
  const tips = [commit, ...older]
  const ancestors = older.length === 0 ? own : new Map([...own, ...historyOf(older)])
  const picks = readCherryPicks(root, commit)
  const reviewed = findings
    .flatMap(f => [f.head, ...landedShas(f)])
    .flatMap(sha => commits.get(sha) ?? [])
  const reverts = readReverts(root, [...new Set([...tips, ...reviewed])])
  const reverted = [...reverts.values()].flat().flatMap(r => [r.from ?? '', r.to])
  const placed = [...new Set([...tips, ...commits.values(), ...reverted.filter(Boolean)])]
  const grown = new Map(
    [...new Set(joins.map(j => j.root))].map(r => [r, sharedWith(root, [r], placed)]),
  )
  /** `commit` and the older commits its history is joined with, as `rev-list` arguments. */
  const joined = (c: string, not = '') =>
    [c, ...joins.filter(j => grown.get(j.root)!.has(c)).map(j => j.older)].map(t => `${not}${t}`)
  const roots = [...ancestors].flatMap(([c, parents]) => (parents.length === 0 ? [c] : []))
  const fixes = new Map<string, string[]>()
  for (const entry of gateGitRead(root, [...fixing, ...tips, '--'])
    .split('\0')
    .filter(Boolean))
    for (const id of parseFixesPostMergeIds(entry))
      fixes.set(id, [...(fixes.get(id) ?? []), entry.slice(0, entry.indexOf('\n'))])
  return {
    ...{ tips, ancestors, picks, reverts },
    shared: sharedWith(root, roots, [...new Set(reviewed)]),
    since: c => lines(gateGitRead(root, ['rev-list', ...tips, ...joined(c, '^')])),
    fixes,
    commitOf: sha => (isSha(sha) ? (commits.get(sha) ?? '') : ''),
    range: (base, head) => {
      const key = `${base}..${head}`
      const known = ranges.get(key)
      if (known !== undefined) return known
      const r = gateGitProbe(root, ['rev-list', ...joined(head), ...joined(base, '^')])
      const listed = r.ok ? lines(r.stdout) : null
      ranges.set(key, listed)
      return listed
    },
  }
}

const unknownAncestry = (detail: string): ReleaseScopeVerdict => ({
  kind: 'blocking',
  reason: 'unknown_ancestry',
  detail,
})

function placeOf(root: string, release: Release, f: ReviewedCode): Place {
  const { ancestors, picks, commitOf, shared } = release
  const settled = (verdict: ReleaseScopeVerdict): Place => ({ kind: 'settled', verdict })
  const unknown = (detail: string) => settled(unknownAncestry(detail))
  if (!Array.isArray(f.landed)) return unknown('the finding has no landed list')
  for (const name of [f.head, ...landedShas(f)]) {
    const commit = commitOf(name)
    if (!commit) return unknown(`commit ${JSON.stringify(name ?? null)} is not in ${root}`)
    const held = ancestors.has(commit) ? '' : picks.copied.has(commit) ? ' (cherry-picked)' : null
    if (held !== null)
      return settled({ kind: 'blocking', reason: 'in_release', detail: `${commit}${held}` })
  }
  const [base, head] = [commitOf(f.base), commitOf(f.head)]
  if (!base) return unknown(`range base ${JSON.stringify(f.base ?? null)} is not in ${root}`)
  const landed = landedShas(f).map(commitOf)
  const range = release.range(base, head)
  if (range === null) return unknown(`git could not list ${base}..${head}`)
  const partly = (held: number, how: string) =>
    settled({
      kind: 'blocking',
      reason: 'partly_in_release',
      detail: `${held} of ${range.length} commit(s) in ${base}..${head}${how}`,
    })
  const held = range.filter(c => ancestors.has(c)).length
  if (held > 0) return partly(held, '')
  const copied = range.filter(c => picks.copied.has(c)).length
  if (copied > 0) return partly(copied, ' (cherry-picked)')
  if (![head, ...landed].some(c => shared.has(c)))
    return unknown(
      `${head} is from a history the release shares no commit with, so git cannot tell whether it holds this code`,
    )
  const named = [...new Set([...range, ...landed])]
  return { kind: 'absent', reverts: named.flatMap(by => release.reverts.get(by) ?? []) }
}

/** A finding whose verdict depends on the reverts its range names. */
interface Placed {
  readonly f: ReviewedCode
  readonly place: Place
}

/** `placed` without the reverts that take back only what the reviewed range itself brought. */
function withoutOwn(root: string, release: Release, placed: readonly Placed[]): Placed[] {
  const ranges = placed.map(({ f, place }) => {
    const [base, head] = [release.commitOf(f.base), release.commitOf(f.head)]
    const reverts = place.kind === 'absent' ? place.reverts : []
    const range = reverts.length > 0 ? (release.range(base, head) ?? []) : []
    return { base, head, range, reverts }
  })
  const left = withoutOwnReverts(root, ranges)
  return placed.map(({ f, place }, i) => ({
    f,
    place: place.kind === 'absent' ? { ...place, reverts: left[i]! } : place,
  }))
}

/** One commit of a reviewed range. */
interface Landed {
  readonly parents: readonly string[]
  readonly subject: string
}

/** What the branches of one landing brought, for a finding git blame gave to `own`. */
interface Brought {
  readonly f: ReviewedCode
  /** The merges of the finding's branches. */
  readonly merges: readonly string[]
  /** Every commit of the range in the history of the finding's branches. */
  readonly own: ReadonlySet<string>
  /** The commits naming a revert that came with another branch. */
  readonly foreign: readonly string[]
}

/** What the branches of the range `range`, which ends at `head`, brought; null when git cannot prove it for `f`. */
function broughtBy(
  { f, place }: Placed,
  head: string,
  range: readonly string[],
  commits: ReadonlyMap<string, Landed>,
): Brought | null {
  if (place.kind !== 'absent') return null
  const inRange = new Set(range)
  const parentsOf = (c: string) => commits.get(c)?.parents ?? []
  const mainline = new Set<string>()
  for (let c = head; inRange.has(c) && !mainline.has(c); c = parentsOf(c)[0] ?? '') mainline.add(c)
  const mergeOf = (branch: string): string | null => {
    const named = range.filter(c => isLandingSubject(commits.get(c)?.subject ?? '', branch))
    const [merge] = named
    return named.length === 1 && mainline.has(merge!) && parentsOf(merge!).length === 2
      ? merge!
      : null
  }
  const historyOf = (tip: string): Set<string> => {
    const seen = new Set<string>()
    const next = [tip]
    for (let c = next.pop(); c !== undefined; c = next.pop()) {
      if (!inRange.has(c) || seen.has(c)) continue
      seen.add(c)
      next.push(...parentsOf(c))
    }
    return seen
  }
  const names = (f.branch ?? '').split(',').map(n => n.trim())
  const merges = names.flatMap(n => mergeOf(n) ?? [])
  if (merges.length !== names.length) return null
  const own = new Set(merges.flatMap(m => [m, ...historyOf(parentsOf(m)[1]!)]))
  const others = f.landed.filter(n => !names.includes(n)).flatMap(n => mergeOf(n) ?? [])
  const foreign = new Set(
    others.flatMap(m => {
      const before = historyOf(parentsOf(m)[0]!)
      return [...historyOf(m)].filter(c => !before.has(c))
    }),
  )
  const reverting = new Set(place.reverts.map(r => r.by))
  return { f, merges, own, foreign: [...reverting].filter(c => foreign.has(c) && !own.has(c)) }
}

/**
 * The files each of `asked` changed, both names of a renamed one. A line of `asked` is a commit, or `<commit> <parent>`
 * for what it changed on that parent; a merge alone changed the files that differ from all its parents. The files of
 * all lines of one commit are joined.
 */
function filesChanged(root: string, asked: readonly string[]): Map<string, Set<string>> {
  // git remembers the parents a line gave a commit, so the lines without any go first.
  const alone = asked.filter(a => !a.includes(' '))
  const input = [...new Set([...alone, ...asked])].map(a => `${a}\n`).join('')
  const args = ['diff-tree', '--stdin', '-r', '-c', '--root', '--no-renames', '--name-only', '-z']
  const files = new Map(asked.map(a => [a.split(' ')[0]!, new Set<string>()]))
  let current: Set<string> | undefined
  for (const entry of gateGitRead(root, args, input).split('\0').filter(Boolean)) {
    const next = files.get(entry)
    if (next) current = next
    else if (current) current.add(entry)
    else throw new GateGitReadError(args, `a file of no commit: ${entry}`)
  }
  return files
}

const ENDS_IN_WORD = /[\p{L}\p{N}][-_$]*$/u
const STARTS_IN_WORD = /^[-_$]*[\p{L}\p{N}]/u

/** Whether `text` could name the file `path`: its name up to the first dot is in there, as a word of its own. */
function couldName(text: string, path: string): boolean {
  const name = path.slice(path.lastIndexOf('/') + 1).toLowerCase()
  const dot = name.indexOf('.', 1)
  const stem = dot < 0 ? name : name.slice(0, dot)
  const parts = text.toLowerCase().split(stem)
  return parts.some(
    (before, i) =>
      i + 1 < parts.length && !ENDS_IN_WORD.test(before) && !STARTS_IN_WORD.test(parts[i + 1]!),
  )
}

/** The places of `placed` by finding id, each without the reverts that have nothing to do with the finding. */
function relatedPlaces(
  root: string,
  release: Release,
  placed: readonly Placed[],
): ReadonlyMap<string, Place> {
  const places = new Map(placed.map(({ f, place }) => [f.id, place]))
  const asked = placed.flatMap(p => {
    if (p.place.kind !== 'absent' || p.place.reverts.length === 0 || p.f.blame !== 'blame')
      return []
    const head = release.commitOf(p.f.head)
    return [{ p, head, range: release.range(release.commitOf(p.f.base), head) ?? [] }]
  })
  if (asked.length === 0) return places
  const log = ['log', '--no-walk=unsorted', '--stdin', '-z', '--format=%H %P%n%s']
  const listed = [...new Set(asked.flatMap(a => a.range))].map(c => `${c}\n`).join('')
  const commits = new Map(
    gateGitRead(root, log, listed)
      .split('\0')
      .filter(Boolean)
      .map((entry): [string, Landed] => {
        const [shas, subject = ''] = entry.split('\n')
        const [c, ...parents] = shas!.trim().split(' ')
        return [c!, { parents, subject }]
      }),
  )
  const brought = asked.flatMap(({ p, head, range }) => broughtBy(p, head, range, commits) ?? [])
  const candidates = brought.filter(b => b.foreign.length > 0)
  if (candidates.length === 0) return places
  const parentsOf = (c: string) => commits.get(c)!.parents
  const files = filesChanged(
    root,
    candidates.flatMap(({ merges, own, foreign }) => [
      ...[...own].filter(c => !merges.includes(c)),
      ...merges.map(m => `${m} ${parentsOf(m)[0]}`),
      ...foreign.flatMap(c => (parentsOf(c).length < 2 ? [c] : parentsOf(c).map(p => `${c} ${p}`))),
    ]),
  )
  for (const { f, own, foreign } of candidates) {
    const changed = new Set([...own].flatMap(c => [...files.get(c)!]))
    const texts = [f.file, f.edge, f.proof].map(t => String(t ?? ''))
    const unrelated = foreign.filter(c =>
      [...files.get(c)!].every(path => !changed.has(path) && !texts.some(t => couldName(t, path))),
    )
    const place = places.get(f.id)!
    if (place.kind === 'absent')
      places.set(f.id, { ...place, reverts: place.reverts.filter(r => !unrelated.includes(r.by)) })
  }
  return places
}

function scopeOf(
  root: string,
  { ancestors, picks }: Release,
  place: Place,
  holdsReverted: HoldsReverted,
): ReleaseScopeVerdict {
  if (place.kind === 'settled') return place.verdict
  for (const revert of place.reverts) {
    const { by } = revert
    if (!revert.to || revert.from === '')
      return unknownAncestry(`${by} reverts ${revert.name}, which is not in ${root}`)
    if (holdsReverted(revert)) continue
    const what = revert.from === null ? revert.to : `${revert.from}..${revert.to}`
    return {
      kind: 'blocking',
      reason: 'restored_by_revert',
      detail: ancestors.has(revert.to)
        ? `${by} reverts ${what}, which the release reverts too, so it may hold the code this brought back`
        : `${by} reverts ${what}; the release holds neither, so it may hold the code this brought back`,
    }
  }
  return picks.unresolved.length > 0
    ? unknownAncestry(`cherry-picked commit(s) ${picks.unresolved.join(', ')} not in ${root}`)
    : { kind: 'excluded' }
}

/** Plumbing diffs only: no user diff config reaches a patch id. Merges and empty commits have none. */
const PATCH_IDS =
  'git diff-tree --stdin -p --no-ext-diff --no-renames --full-index | git patch-id --stable'

/** The `[patch id, commit]` pairs of the commits `script` prints or reads from `input`. */
function patchIds(root: string, script: string, args: readonly string[], input: string) {
  const r = spawnSync('bash', ['-c', `set -o pipefail; ${script}`, 'patch-ids', ...args], {
    ...{ cwd: root, encoding: 'utf8', input, maxBuffer: GATE_GIT_MAX_BUFFER_BYTES },
    env: { ...process.env, GIT_LITERAL_PATHSPECS: '1' },
  })
  if (r.status !== 0)
    throw new GateGitReadError(['patch-id'], r.error?.message ?? (r.stderr.trim() || 'failed'))
  return lines(r.stdout).map(l => l.split(' ') as [string, string])
}

/** The merges among `picked` that brought one of the commits `fixes`, by that commit. */
function mergesBringing(root: string, picked: Iterable<string>, fixes: readonly string[]) {
  const merges = new Map<string, string[]>()
  if (fixes.length === 0) return merges
  for (const source of picked) {
    const own = new Set(ownCommits(root, source))
    if (own.size < 2) continue // no merge: it brought itself alone
    for (const fix of fixes) if (own.has(fix)) merges.set(fix, [...(merges.get(fix) ?? []), source])
  }
  return merges
}

/** `git diff-tree` reads `<commit> <parent>` on stdin as that commit against that one parent. */
const mainlineOf = (root: string, merge: string): string =>
  `${merge} ${gateGitRead(root, ['rev-parse', `${merge}^1`]).trim()}`

/**
 * Those of the commits `fixes` and `merges` whose exact patch some commits in the histories of `tips` also have, with
 * those commits. The patch of one of `merges` is what it changed on its first parent.
 */
function patchesHeld(
  root: string,
  tips: readonly string[],
  fixes: readonly string[],
  merges: readonly string[],
): Map<string, string[]> {
  const asked = [...fixes, ...merges.map(m => mainlineOf(root, m))]
  if (asked.length === 0) return new Map()
  const wanted = patchIds(root, PATCH_IDS, [], asked.map(f => `${f}\n`).join(''))
  if (wanted.length === 0) return new Map()
  // A commit with the same patch touches the same paths, so one path per fix finds every candidate.
  const paths = wanted.map(([, fix]) => {
    const pair = merges.includes(fix) ? [`${fix}^1`, fix] : [fix]
    const args = ['diff-tree', '--no-commit-id', '--name-only', '--no-renames', '-r', '-z', ...pair]
    return gateGitRead(root, args).split('\0')[0]!
  })
  const list = 'git rev-list --no-merges --full-history "$@"'
  const args = [...tips, '--', ...new Set(paths)]
  const holders = new Map<string, string[]>()
  for (const [id, holder] of patchIds(root, `${list} | ${PATCH_IDS}`, args, ''))
    holders.set(id, [...(holders.get(id) ?? []), holder])
  return new Map(wanted.flatMap(([id, fix]) => (holders.has(id) ? [[fix, holders.get(id)!]] : [])))
}

/** A closed finding that needs its reverts judged, or blocks. */
interface Unfixed {
  readonly f: ClosedFinding
  readonly fix: string
  readonly state: Exclude<FixState, { kind: 'held' }>
  readonly place: Place
}

/** The closed findings that are not excluded by their fix, nor by where their code is. */
function unfixedOf(
  root: string,
  release: Release,
  closed: readonly ClosedFinding[],
  { stateOf, withCopies, faultGone }: FixReverts,
): Unfixed[] {
  const { picks } = release
  const lacking = (f: ClosedFinding, state: FixState): Unfixed['state'][] =>
    state.kind === 'held' || (state.kind === 'reverted' && faultGone(f, state.by)) ? [] : [state]
  const unfixed = closed.flatMap((f): Unfixed[] => {
    const [state] = lacking(f, stateOf(f))
    if (!state) return []
    const place = placeOf(root, release, f)
    const clear =
      place.kind === 'absent' && place.reverts.length === 0 && picks.unresolved.length === 0
    return clear ? [] : [{ f, fix: release.commitOf(f.closedBy), state, place }]
  })
  const closing = (f: ClosedFinding) => f.closings.flatMap(c => release.commitOf(c) || [])
  const fixes = [...new Set(unfixed.flatMap(u => closing(u.f)))]
  const merges = mergesBringing(root, picks.sources.keys(), fixes)
  const held = patchesHeld(root, release.tips, fixes, [...new Set([...merges.values()].flat())])
  return unfixed.flatMap(u => {
    const copies = closing(u.f).flatMap(fix =>
      [fix, ...(merges.get(fix) ?? [])].flatMap(source =>
        (held.get(source) ?? []).map(copy => ({ copy, of: [...new Set([fix, source])] })),
      ),
    )
    return lacking(u.f, withCopies(u.state, copies)).map(state => ({ ...u, state }))
  })
}

/** The verdict on a closed finding whose fix the release is not known to hold. */
function unfixedScope(
  root: string,
  release: Release,
  { f, fix, state, place }: Unfixed,
  holdsReverted: HoldsReverted,
): ReleaseScopeVerdict {
  const code = scopeOf(root, release, place, holdsReverted)
  if (code.kind === 'excluded') return code
  const closing = fix
    ? `closed by ${fix}`
    : `closing commit ${JSON.stringify(f.closedBy ?? null)} is not in ${root}`
  if (code.reason === 'restored_by_revert')
    return { ...code, detail: `${code.detail}; without its fix (${closing})` }
  if (code.reason === 'unknown_ancestry') return code
  if (state.kind === 'missing')
    return { kind: 'blocking', reason: 'fix_not_in_release', detail: closing }
  return {
    kind: 'blocking',
    reason: 'fix_reverted',
    detail:
      `its fix ${state.fix} is reverted by ${state.by.join(', ')}; fix it again, or, if it no longer holds: ` +
      `--close ${f.id} --by <that revert or a later commit> --reason <why>`,
  }
}

export interface ReleaseJudgment {
  /** One verdict per finding id. */
  readonly open: ReadonlyMap<string, ReleaseScopeVerdict>
  readonly closed: ReadonlyMap<string, ReleaseScopeVerdict>
}

/** Judges the open and closed P0s of the ledger against the resolved commit `commit` of `root`. */
export function judgeRelease(
  root: string,
  commit: string,
  { open, closed }: { open: readonly ReviewedCode[]; closed: readonly ClosedFinding[] },
): ReleaseJudgment {
  const all = (fs: readonly ReviewedCode[], verdict: ReleaseScopeVerdict) =>
    new Map(fs.map(f => [f.id, verdict]))
  const blind = (detail: string): ReleaseJudgment => {
    const verdict = { kind: 'blocking', reason: 'unknown_ancestry', detail } as const
    return { open: all(open, verdict), closed: all(closed, verdict) }
  }
  if (!hasFullHistory(root)) return blind(`${root} has no full git history`)
  try {
    const closings = closed.flatMap(f => f.closings)
    const release = readRelease(root, commit, [...open, ...closed], closings)
    let read: ReturnType<typeof readUndoers> | null = null
    const undoers = () => (read ??= readUndoers(root, release))
    const fixes = fixReverts(root, release, undoers)
    const located = open.map(f => ({ f, place: placeOf(root, release, f) }))
    const undecided = unfixedOf(root, release, closed, fixes)
    const outside = withoutOwn(root, release, [...located, ...undecided])
    const places = relatedPlaces(root, release, outside)
    const placed = located.map(p => ({ ...p, place: places.get(p.f.id)! }))
    const unfixed = undecided.map(u => ({ ...u, place: places.get(u.f.id)! }))
    const asked = [...placed, ...unfixed].flatMap(({ place }) =>
      place.kind === 'absent' ? place.reverts : [],
    )
    const holds = heldChanges(root, release, asked, undoers)
    const verdicts = new Map(unfixed.map(u => [u.f.id, unfixedScope(root, release, u, holds)]))
    return {
      open: new Map(placed.map(p => [p.f.id, scopeOf(root, release, p.place, holds)])),
      closed: new Map(closed.map(f => [f.id, verdicts.get(f.id) ?? { kind: 'excluded' }])),
    }
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return blind(err.message)
  }
}
