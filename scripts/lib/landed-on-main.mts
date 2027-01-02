/**
 * The ONE "did this branch land on main?" primitive (QA bug-hunts 77b38ef76, 4763d4c57). Callers: the dispatch queue
 * (`--after-branch`, kovo-dispatch-lease-queue.mts), the DAG `waitForMergedBranch` checker
 * (kovo-dispatch-wait-merged.mts), the backlog drainer, the merge-train orphan lock, and the wave ledger
 * (wave-ledger.mts). A branch is `landed` only when its CURRENT tip (the first resolving `tipRefs` entry, else the
 * caller's `witnessedTip`) is fresh (`freshness`, below) and
 *   1. it has >= 1 commit of its own past its fork point AND its tip is reachable from a main ref:
 *      - `merge`: the tip is reachable but NOT on main's first-parent chain (it entered through a merge parent, so it
 *        was never a main commit itself) and sits strictly above its fork point, the newest main first-parent commit
 *        it contains (no such commit: `fork_point_unknown`). The branch reflog is NOT consulted here: a ref fetched
 *        or pulled back once starts its reflog at the final tip;
 *      - `fast-forward`: the tip IS on main's first-parent chain, and own commits are proven by the branch reflog (its
 *        oldest entry, the fork point, is a strict ancestor of the tip) or by the caller having witnessed this exact
 *        tip off main earlier (`witnessedTip`); a freshly cut branch (fork point == tip) is `no_own_commits`, and a
 *        first-parent tip with no reflog is `pending` (`fork_point_unknown`), never guessed landed; or
 *   2. `landing-record`: the merge train recorded a MERGED landing naming this branch AND this exact tip sha (the
 *      train only records branches it merged, i.e. with own commits).
 * Freshness (required; stream names ARE reused, QA 05f8bdf44, so every caller binds a landing to its own work):
 *   - `exact-tip`: only the caller's known tip counts; any other current tip is `pending` (`other_tip`);
 *   - `committed-since`: a landing whose tip was committed before `since` is `pending` (`stale_tip`) on EVERY arm,
 *     unless it is the caller's `witnessedTip` (seen off main at/after `since`, so its landing is newer): a reused
 *     stream name whose ref still holds (or whose train record names) an old landed tip is not this caller's landing.
 *   - `past-base`: the caller's launch base sha; a tip the base already contains is `no_own_commits`, any other tip
 *     carries own commits (proven like a `witnessedTip`).
 * Reverts (QA 558fcd95b; ONE revert model, `revertOnMain`): a landing on main is `pending` (`reverted_on_mainline`)
 * when a live commit on ANY of the caller's main refs undoes its WHOLE change: the merge train's range trailer
 * `Revert-of: <pre>..<post>` covering it (merge-train-red-revert buildRevert reverts that whole range), or a commit
 * naming it (git's `This reverts commit <sha>` line / a full-sha `Revert-of: <sha>` trailer) whose own diff carries
 * the exact inverse of every file the landing changed, or a series of such commits (`git revert <c_n> … <c_1>`) that
 * each name landing commits and together invert its whole first-parent chain (`undoneBySeries`). A partial revert (a
 * gate repair or P0 fix-forward undoing a subset of the files or commits) leaves the landing landed. A revert that a later commit undid the same way (a reapply) is
 * no longer live. A commit subject alone never counts.
 * A merge subject or a stream-name match alone never counts (a reused stream name re-cut from main carries the old
 * subject but a different tip). An absent ref is `missing` unless the caller witnessed its tip earlier.
 * Any git failure other than "absent" / "not an ancestor" throws (fail closed, never landed).
 * Residuals: a branch with no own commits that was fast-forwarded onto a newer main (reflog fork point < tip) reads as
 * a fast-forward landing (the dispatcher never syncs an empty branch that way); `committed-since` trusts the
 * committer clock to within a second, so a tip committed on a host whose clock lags `since` reads stale (fail closed);
 * a landing with no fork point is judged by the change of the main commit that brought it in (`landedAt` vs its
 * first parent); a squashed `landing-record` no main ref contains has no main-side commit a revert could name;
 * revert liveness (a reapply) is judged once on each main head's whole history (`revertIndex`), not re-windowed to
 * each landing's `base..main`, so a reapply that the landing's base already contains still revives the revert.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve as resolvePath } from 'node:path'
import { REVERT_OF_TRAILER_KEY } from './merge-train-red-revert-record.mts'
import { statCached } from './stat-cached-read.mts'

export type GitRun = (args: string[]) => { status: number | null; stdout: string; stderr: string }

/** A merge-train settlement: `branch` landed (status MERGED) at branch tip `sha`. */
export interface LandingRecord {
  readonly branch: string
  readonly sha: string
}

export type LandedVia = 'merge' | 'fast-forward' | 'landing-record'

/** How the caller binds a landing to ITS work (see the header). */
export type LandingFreshness =
  /** `tip`: the exact sha the caller waits on (e.g. a train ticket it enqueued). */
  | { readonly kind: 'exact-tip'; readonly tip: string }
  /** `since`: ISO-8601 instant the caller's work was requested; an older landed tip is a stale landing. */
  | { readonly kind: 'committed-since'; readonly since: string }
  /** `base`: the mainline sha the caller's work was cut from; the tip must carry own commits beyond it. */
  | { readonly kind: 'past-base'; readonly base: string }

export type LandedOnMain =
  | {
      readonly kind: 'landed'
      readonly via: LandedVia
      readonly tip: string
      readonly mainRef: string | null
      /**
       * The main-side commit the landing's own commits sit on, so `git diff <base>...<tip>` is what the landing changed:
       * `merge` the newest main first-parent commit the tip already contains (its fork point); `fast-forward` the
       * branch reflog fork point. Null when no git fact names it (`landing-record`, or a witnessed fast-forward whose
       * ref keeps no reflog fork point strictly below the tip): callers needing the diff fail closed.
       */
      readonly base: string | null
      /**
       * The main commit that brought the tip in: the oldest first-parent commit of a main ref containing it (`merge`:
       * the merge commit; `fast-forward`: the tip). Null when no main ref contains the tip (a squashed
       * `landing-record`): callers needing the main-side landing commit fail closed.
       */
      readonly landedAt: string | null
    }
  | {
      readonly kind: 'pending'
      readonly tip: string
      readonly reason:
        | 'not_on_main'
        | 'fork_point_unknown'
        | 'stale_tip'
        | 'other_tip'
        | 'reverted_on_mainline'
    }
  | { readonly kind: 'no_own_commits'; readonly tip: string }
  | { readonly kind: 'missing' }
  /** No trusted main ref resolves: nothing can be judged (callers fail closed). */
  | { readonly kind: 'main_absent' }

export interface LandedOnMainQuery {
  /** Full branch name the landing records key on (e.g. `agents/<stream>`). */
  readonly branch: string
  /** Full refs naming the branch tip, in preference order (`refs/heads/...`, `refs/remotes/<remote>/...`). */
  readonly tipRefs: readonly string[]
  /** Trusted main refs; landed against any one of them. */
  readonly mainRefs: readonly string[]
  readonly landingRecords: readonly LandingRecord[]
  /**
   * A tip this caller saw NOT reachable from main (own commits proven then), at/after its `committed-since` anchor;
   * `null` when none.
   */
  readonly witnessedTip: string | null
  readonly freshness: LandingFreshness
}

/** One resolved main ref. */
interface MainHead {
  readonly ref: string
  readonly sha: string
}

export class LandedOnMainGitError extends Error {
  constructor(args: readonly string[], r: ReturnType<GitRun>) {
    const err = (r.stderr.split('\n')[0] ?? '').trim()
    super(`git ${args.join(' ')} exited ${r.status}: ${err}`)
    this.name = 'LandedOnMainGitError'
  }
}

/** Stdout ceiling per git read; overflow surfaces as a git failure (fail closed). */
const LANDED_GIT_MAX_BUFFER_BYTES = 64 * 1024 * 1024
const SHA_RE = /^[0-9a-f]{40}$/

/** One GitRun per repo directory, so per-ticket callers share its revert index (`revertIndex`). */
const gitRuns = new Map<string, GitRun>()

/**
 * The GitRun for `repoDir`, the SAME function for every caller naming that directory: callers that judge one ticket
 * per `landedOnMain` call (the orphan sweep, the backlog drainer) still reuse the per-main-head revert index.
 */
export const spawnGitRun = (repoDir: string): GitRun => {
  const dir = resolvePath(repoDir)
  const hit = gitRuns.get(dir)
  if (hit) return hit
  const run: GitRun = args => {
    const r = spawnSync('git', ['-C', dir, ...args], {
      encoding: 'utf8',
      maxBuffer: LANDED_GIT_MAX_BUFFER_BYTES,
    })
    return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr || String(r.error ?? '') }
  }
  gitRuns.set(dir, run)
  return run
}

/**
 * The git reads of ONE judgment pass (one `landedOnMain` call). Every read is memoized for the pass: the same ref may
 * resolve differently in a later pass, so nothing here outlives it (the cross-pass cache is `revertIndex`, keyed by
 * an immutable main head sha).
 */
function gitPorcelain(git: GitRun) {
  const memo = <K, V>(read: (k: K) => V) => {
    const seen = new Map<K, V>()
    return (k: K): V => {
      if (seen.has(k)) return seen.get(k) as V
      const v = read(k)
      seen.set(k, v)
      return v
    }
  }
  const must = (args: string[]) => {
    const r = git(args)
    if (r.status !== 0) throw new LandedOnMainGitError(args, r)
    return r.stdout
  }
  const resolve = memo((ref: string): string | null => {
    const args = ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]
    const r = git(args)
    if (r.status === 0) return r.stdout.trim()
    if (r.status === 1) return null
    throw new LandedOnMainGitError(args, r)
  })
  const ancestry = memo((pair: string): boolean => {
    const [a = '', b = ''] = pair.split(' ')
    const args = ['merge-base', '--is-ancestor', a, b]
    const r = git(args)
    if (r.status === 0 || r.status === 1) return r.status === 0
    throw new LandedOnMainGitError(args, r)
  })
  const isAncestor = (a: string, b: string): boolean => ancestry(`${a} ${b}`)
  /**
   * Where `tip` (an ancestor of `main`) meets main's first-parent chain: `onChain` when it sits on it, else `fork` = the
   * newest first-parent commit `tip` already contains (null: the walk reached a root first).
   */
  const firstParentMeet = (tip: string, main: string) => {
    const out = must(['rev-list', '--first-parent', '--parents', `${tip}..${main}`])
    const lines = out.trim().split('\n').filter(Boolean)
    if (lines.length === 0) return { onChain: true, fork: null }
    const parent = lines[lines.length - 1]!.split(' ')[1] ?? null
    return { onChain: parent === tip, fork: parent }
  }
  /** Oldest reflog value of `ref` (its creation / fork point), or null when the ref keeps no reflog. */
  const forkPoint = (ref: string): string | null => {
    const lines = must(['reflog', 'show', '--format=%H', ref, '--']).trim().split('\n')
    const oldest = lines.filter(Boolean).at(-1)
    return oldest && SHA_RE.test(oldest) ? oldest : null
  }
  /**
   * The oldest commit on `main`'s first-parent chain containing `tip` (an ancestor of `main`): the tip itself when it
   * sits on the chain, else a binary search (containment is monotonic along the chain, newest first).
   */
  const landingCommit = (tip: string, main: string): string => {
    if (firstParentMeet(tip, main).onChain) return tip
    const chain = must(['rev-list', '--first-parent', `${tip}..${main}`])
      .trim()
      .split('\n')
    let lo = 0 // chain[lo] contains tip (chain[0] is main)
    let hi = chain.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (isAncestor(tip, chain[mid]!)) lo = mid
      else hi = mid - 1
    }
    return chain[lo]!
  }
  /** Committer time of `sha`, epoch seconds. */
  const commitTime = (sha: string): number => {
    const out = must(['log', '-1', '--format=%ct', sha, '--']).trim()
    if (!/^\d+$/.test(out))
      throw new Error(`git log -1 --format=%ct ${sha}: unparseable ${JSON.stringify(out)}`)
    return Number(out)
  }
  /**
   * Newest-first commits reachable from `head` whose body carries a revert mark (git's line or the `Revert-of:`
   * trailer): ONE read per main head. `revertClaimsOf` then keeps only well-formed claims, never the subject.
   */
  const revertLog = (head: string): MainlineCommit[] => {
    const marks = [`--grep=${GIT_REVERT_MARK}`, `--grep=${REVERT_OF_TRAILER_KEY}`]
    const out = must([
      'log',
      '--fixed-strings',
      ...marks,
      '--format=%H%x1f%P%x1f%B%x1e',
      head,
      '--',
    ])
    return out.split('\x1e').flatMap(rec => {
      const [sha = '', parents = '', body = ''] = (rec.startsWith('\n') ? rec.slice(1) : rec).split(
        '\x1f',
      )
      return sha ? [{ sha, parents: parents.split(' ').filter(Boolean), body }] : []
    })
  }
  /**
   * `base..tip`'s first-parent chain, oldest first, each commit with its first parent ('' = a root commit): the commits
   * a landing stacked one on another, so each one's change (`parent` -> `sha`) composes into the landing's.
   */
  const firstParentChain = memo((range: string): readonly Undoable[] =>
    must(['rev-list', '--first-parent', '--reverse', '--parents', range, '--'])
      .split('\n')
      .filter(Boolean)
      .map(line => {
        const [sha = '', base = ''] = line.split(' ')
        return { sha, base }
      }),
  )
  /** First parent of `sha` ('' = a root commit). */
  const firstParent = memo(
    (sha: string): string =>
      must(['rev-list', '--max-count=1', '--parents', sha, '--']).trim().split(' ')[1] ?? '',
  )
  /** The commits of `git rev-list <range>` (`from..to`, or a sha: everything reachable from it). */
  const revList = memo(
    (range: string): ReadonlySet<string> =>
      new Set(must(['rev-list', range, '--']).split('\n').filter(Boolean)),
  )
  /** Whether any of `shas` now names a commit (one read; a missing or non-commit object is skipped). */
  const anyCommit = memo(
    (shas: string): boolean =>
      must(['rev-list', '--no-walk', '--ignore-missing', ...shas.split(' '), '--']).trim() !== '',
  )
  /**
   * Per-file change `from` -> `to`, keyed by its `diff --git` header: zero-context hunks with the `index` and `@@`
   * position lines dropped, so the same edit reads the same wherever later commits moved it.
   */
  const fileChanges = (from: string, to: string): ReadonlyMap<string, string> =>
    changes(`${from} ${to}`)
  const changes = memo((pair: string): ReadonlyMap<string, string> => {
    const [from = '', to = ''] = pair.split(' ')
    const args = [
      'diff',
      '--no-ext-diff',
      '--no-textconv',
      '--no-color',
      '--no-renames',
      '--binary',
    ]
    const out = must([...args, '--full-index', '-U0', from, to, '--'])
    const files = new Map<string, string>()
    let header: string | null = null
    let body: string[] = []
    const flush = () => header !== null && files.set(header, body.join('\n'))
    for (const line of out.split('\n')) {
      if (line.startsWith('diff --git ')) {
        flush()
        header = line
        body = []
      } else if (header !== null && !line.startsWith('index ') && !line.startsWith('@@'))
        body.push(line)
    }
    flush()
    return files
  })
  return {
    run: git,
    resolve,
    isAncestor,
    firstParentMeet,
    forkPoint,
    landingCommit,
    commitTime,
    revertLog,
    firstParent,
    firstParentChain,
    revList,
    anyCommit,
    fileChanges,
  }
}
type Porcelain = ReturnType<typeof gitPorcelain>

/** Resolve an existing commit and return its SHA if it is reachable from any of the given history roots. */
export function commitInHistory(
  revision: string,
  roots: readonly string[],
  git: GitRun,
): string | null {
  const g = gitPorcelain(git)
  const sha = g.resolve(revision)
  if (sha === null) return null
  return roots.some(ref => {
    const root = g.resolve(ref)
    return root !== null && g.isAncestor(sha, root)
  })
    ? sha
    : null
}

export function landedOnMain(q: LandedOnMainQuery, git: GitRun): LandedOnMain {
  const g = gitPorcelain(git)
  const mains = q.mainRefs.flatMap(ref => {
    const sha = g.resolve(ref)
    return sha ? [{ ref, sha }] : []
  })
  if (!mains.length) return { kind: 'main_absent' }
  let tip: string | null = null
  let tipRef: string | null = null
  for (const ref of q.tipRefs) {
    tip = g.resolve(ref)
    if (tip) {
      tipRef = ref
      break
    }
  }
  tip ??= q.witnessedTip
  if (!tip) return { kind: 'missing' }
  const f = q.freshness
  const judged = (ownCommits: OwnCommits) =>
    unlessReverted(g, mains, judge(q, g, mains, tip, tipRef, ownCommits))
  switch (f.kind) {
    case 'exact-tip':
      if (tip !== f.tip) return { kind: 'pending', tip, reason: 'other_tip' }
      return judged(witnessedOwn(q, tip))
    case 'past-base':
      if (g.isAncestor(tip, f.base)) return { kind: 'no_own_commits', tip }
      return judged({ proven: true, base: g.isAncestor(f.base, tip) ? f.base : null })
    case 'committed-since': {
      const sinceMs = Date.parse(f.since)
      if (Number.isNaN(sinceMs))
        throw new Error(`landedOnMain: freshness.since ${JSON.stringify(f.since)} is not ISO-8601`)
      const v = judged(witnessedOwn(q, tip))
      if (v.kind !== 'landed' || tip === q.witnessedTip) return v
      return g.commitTime(tip) < Math.floor(sinceMs / 1000)
        ? { kind: 'pending', tip, reason: 'stale_tip' }
        : v
    }
    default: {
      const never: never = f
      throw new Error(`landedOnMain: unknown freshness ${JSON.stringify(never)}`)
    }
  }
}

/**
 * Own commits the caller already proved for the tip (a `witnessedTip` off main, or a `past-base` tip the base lacks),
 * with the main-side base it proved them against when known.
 */
type OwnCommits =
  | { readonly proven: false }
  | { readonly proven: true; readonly base: string | null }

const witnessedOwn = (q: LandedOnMainQuery, tip: string): OwnCommits =>
  q.witnessedTip === tip ? { proven: true, base: null } : { proven: false }

/** The landing verdict for the resolved `tip`, before reverts and freshness (see the header's arms). */
function judge(
  q: LandedOnMainQuery,
  g: Porcelain,
  mains: readonly MainHead[],
  tip: string,
  tipRef: string | null,
  own: OwnCommits,
): LandedOnMain {
  const landedTip = tip
  if (q.landingRecords.some(r => r.branch === q.branch && r.sha === landedTip)) {
    const main = mains.find(m => g.isAncestor(landedTip, m.sha))
    const landedAt = main ? g.landingCommit(tip, main.sha) : null
    return { kind: 'landed', via: 'landing-record', tip, mainRef: null, base: null, landedAt }
  }
  let firstParentOnly = false
  for (const main of mains) {
    if (!g.isAncestor(tip, main.sha)) continue
    const meet = g.firstParentMeet(tip, main.sha)
    if (!meet.onChain) {
      // Own commits: the off-chain tip sits strictly above `meet.fork`, an ancestor of it on main's chain. No such
      // fork (the tip's history never meets the chain) proves nothing: fail closed.
      if (meet.fork !== null) {
        const landedAt = g.landingCommit(tip, main.sha)
        return { kind: 'landed', via: 'merge', tip, mainRef: main.ref, base: meet.fork, landedAt }
      }
      firstParentOnly = true
      continue
    }
    const fork = tipRef ? g.forkPoint(tipRef) : null
    const forkBelowTip = fork !== null && fork !== tip && g.isAncestor(fork, tip)
    if (own.proven) {
      const base = forkBelowTip ? fork : own.base
      return { kind: 'landed', via: 'fast-forward', tip, mainRef: main.ref, base, landedAt: tip }
    }
    firstParentOnly = true
    if (fork === null) continue
    if (fork === tip) return { kind: 'no_own_commits', tip }
    if (forkBelowTip)
      return {
        kind: 'landed',
        via: 'fast-forward',
        tip,
        mainRef: main.ref,
        base: fork,
        landedAt: tip,
      }
  }
  return { kind: 'pending', tip, reason: firstParentOnly ? 'fork_point_unknown' : 'not_on_main' }
}

interface MainlineCommit {
  readonly sha: string
  readonly parents: readonly string[]
  readonly body: string
}

/** A change a revert may undo: `base` -> `sha` (`base` '' = a root commit, whose change no revert diff is judged by). */
interface Undoable {
  readonly sha: string
  readonly base: string
}

/**
 * One explicit revert a commit body names (wire fact, never the subject): git's `This reverts commit <sha>` line, a
 * full-sha `Revert-of: <sha>` trailer (gate repairs and P0 fix-forwards, often partial), or the merge train's
 * red-revert range `Revert-of: <pre>..<post>` (REVERT_OF_TRAILER_KEY; buildRevert reverts that whole range).
 */
type RevertClaim =
  | { readonly kind: 'commit'; readonly sha: string }
  | { readonly kind: 'range'; readonly from: string; readonly to: string }

const GIT_REVERT_MARK = 'This reverts commit '

function revertClaimsOf(body: string): RevertClaim[] {
  const claims: RevertClaim[] = []
  for (const raw of body.split('\n')) {
    const line = raw.trim()
    if (line.startsWith(GIT_REVERT_MARK)) {
      const sha = line.slice(GIT_REVERT_MARK.length, GIT_REVERT_MARK.length + 40)
      if (SHA_RE.test(sha)) claims.push({ kind: 'commit', sha })
    } else if (line.startsWith(REVERT_OF_TRAILER_KEY)) {
      const [from = '', to, ...rest] = line.slice(REVERT_OF_TRAILER_KEY.length).trim().split('..')
      if (rest.length || !SHA_RE.test(from)) continue
      if (to === undefined) claims.push({ kind: 'commit', sha: from })
      else if (SHA_RE.test(to)) claims.push({ kind: 'range', from, to })
    }
  }
  return claims
}

/**
 * One revert claim with its git facts, read once per revert commit: `covers` = the commits of a range claim's
 * `from..to`; `brought` = the commits a named commit brought in (`parent..sha`; empty for a root commit).
 */
type IndexedClaim =
  | { readonly kind: 'range'; readonly covers: ReadonlySet<string> }
  | { readonly kind: 'commit'; readonly sha: string; readonly brought: ReadonlySet<string> }

/** A mainline commit carrying >= 1 revert claim; `unresolved` = claimed shas naming no commit (they undo nothing). */
interface IndexedRevert {
  readonly commit: MainlineCommit
  readonly claims: readonly IndexedClaim[]
  readonly unresolved: readonly string[]
}

/**
 * The live reverts reachable from one main head (newest first), built ONCE per head sha and reused by every ticket
 * judged against that head in this process (the 2026-12-20 consumer hang: ~5,500 tickets each rescanned
 * `base..main` with a git spawn per revert pair). A sha's history never changes, so only a moved head, or an
 * `unresolved` claim target that now names a commit (a fetched object), rebuilds it. `byCommit` (every revert commit
 * on the head) and `changes` (each revert's own first-parent diff, read on first use) carry over to the ref's next
 * head, so a moved head reads only its new revert commits.
 */
interface RevertIndex {
  readonly head: string
  readonly live: readonly IndexedRevert[]
  readonly byCommit: ReadonlyMap<string, IndexedRevert>
  /** Space-joined sorted `unresolved` shas of every revert on the head ('' = none). */
  readonly unresolved: string
  readonly changes: Map<string, ReadonlyMap<string, string>>
}

/**
 * Per repo GitRun (`spawnGitRun` hands each repo one), the revert index of each main ref's current head: one entry
 * per main ref, replaced when the ref moves, so it never outgrows the refs a process judges against.
 */
const revertIndexes = new WeakMap<GitRun, Map<string, RevertIndex>>()

function revertIndex(g: Porcelain, main: MainHead): RevertIndex {
  let byRef = revertIndexes.get(g.run)
  if (!byRef) {
    byRef = new Map()
    revertIndexes.set(g.run, byRef)
  }
  const current = (ix: RevertIndex) => ix.unresolved === '' || !g.anyCommit(ix.unresolved)
  const prev = byRef.get(main.ref)
  if (prev?.head === main.sha && current(prev)) return prev
  for (const ix of byRef.values())
    if (ix.head === main.sha && current(ix)) {
      byRef.set(main.ref, ix)
      return ix
    }
  const ix = buildRevertIndex(g, main.sha, prev && current(prev) ? prev : null)
  byRef.set(main.ref, ix)
  return ix
}

/**
 * The revert index of `head`: one history read, git facts per revert commit (reused from `carry`, the ref's previous
 * head), and liveness: a revert that a newer live revert itself undid (a reapply) no longer undoes its target.
 */
function buildRevertIndex(g: Porcelain, head: string, carry: RevertIndex | null): RevertIndex {
  const live: IndexedRevert[] = []
  const byCommit = new Map<string, IndexedRevert>()
  const changes = new Map<string, ReadonlyMap<string, string>>()
  const unresolved = new Set<string>()
  for (const commit of g.revertLog(head)) {
    const r = carry?.byCommit.get(commit.sha) ?? indexRevert(g, commit)
    if (r === null) continue
    byCommit.set(commit.sha, r)
    for (const sha of r.unresolved) unresolved.add(sha)
    const own = carry?.changes.get(commit.sha)
    if (own) changes.set(commit.sha, own)
    const self = { sha: commit.sha, base: commit.parents[0] ?? '' }
    const selfCommits = () =>
      commit.parents.length > 1 ? g.revList(`${self.base}..${self.sha}`) : new Set([commit.sha])
    if (!live.some(l => undoes(g, changes, l, self, selfCommits))) live.push(r)
  }
  return { head, live, byCommit, unresolved: [...unresolved].sort().join(' '), changes }
}

/** The claims `commit` carries with their git facts; null when it carries none. */
function indexRevert(g: Porcelain, commit: MainlineCommit): IndexedRevert | null {
  const parsed = revertClaimsOf(commit.body)
  if (!parsed.length) return null
  const claims: IndexedClaim[] = []
  const unresolved: string[] = []
  for (const c of parsed) {
    if (c.kind === 'range') {
      const missing = [c.from, c.to].filter(sha => g.resolve(sha) === null)
      if (missing.length) unresolved.push(...missing)
      else claims.push({ kind: 'range', covers: g.revList(`${c.from}..${c.to}`) })
    } else if (g.resolve(c.sha) === null) unresolved.push(c.sha)
    else {
      const parent = g.firstParent(c.sha)
      const brought = parent === '' ? new Set<string>() : g.revList(`${parent}..${c.sha}`)
      claims.push({ kind: 'commit', sha: c.sha, brought })
    }
  }
  return { commit, claims, unresolved }
}

/**
 * Whether `r` undoes the WHOLE change `x`. A range claim covering `x.sha` does (the train reverts its whole range). A
 * commit claim must name `x.sha`, a commit `x` brought in (`xCommits`, `x.base..x.sha`), or the merge that brought
 * `x` in, AND `r`'s own diff must carry the exact inverse of every file `x` changed (`fileChanges`): a subset is a
 * partial revert. A claim naming no commit in this repo undoes nothing. Git is read only for `x`'s own facts and,
 * once per revert commit, `r`'s diff (`changes`): never once per (revert, landing) pair.
 */
function undoes(
  g: Porcelain,
  changes: Map<string, ReadonlyMap<string, string>>,
  r: IndexedRevert,
  x: Undoable,
  xCommits: () => ReadonlySet<string>,
): boolean {
  return r.claims.some(c => {
    if (c.kind === 'range') return c.covers.has(x.sha)
    const names = c.sha === x.sha || c.brought.has(x.sha) || xCommits().has(c.sha)
    return names && invertsWhole(g, changes, r.commit, x)
  })
}

/** `r`'s first-parent diff holds the exact inverse of every file `x` changed (`x` changed >= 1 file). */
function invertsWhole(
  g: Porcelain,
  changes: Map<string, ReadonlyMap<string, string>>,
  r: MainlineCommit,
  x: Undoable,
): boolean {
  const rParent = r.parents[0]
  if (x.base === '' || rParent === undefined) return false
  const inverse = g.fileChanges(x.sha, x.base)
  if (inverse.size === 0) return false
  let own = changes.get(r.sha)
  if (!own) {
    own = g.fileChanges(rParent, r.sha)
    changes.set(r.sha, own)
  }
  return [...inverse].every(([file, change]) => own.get(file) === change)
}

/** The change a landing brought: its own commits past `base`, else the main commit that brought it in. */
function landingChange(
  g: Porcelain,
  v: Extract<LandedOnMain, { kind: 'landed' }>,
): Undoable | null {
  if (v.base !== null) return { sha: v.tip, base: v.base }
  return v.landedAt === null ? null : { sha: v.landedAt, base: g.firstParent(v.landedAt) }
}

/**
 * `v` unless a live commit on ANY main ref undoes the landing's whole change (`undoes`): a revert on one trusted ref
 * vetoes, so a stale local `main` never outvotes a pushed revert. Only reverts past `x.base` count (one the landing's
 * base already contains predates it); that ancestry is read only for a revert that names the landing.
 */
function unlessReverted(g: Porcelain, mains: readonly MainHead[], v: LandedOnMain): LandedOnMain {
  if (v.kind !== 'landed') return v
  const x = landingChange(g, v)
  if (x === null) return v
  const xCommits = () => g.revList(x.base === '' ? x.sha : `${x.base}..${x.sha}`)
  const after = (r: IndexedRevert) => x.base === '' || !g.isAncestor(r.commit.sha, x.base)
  for (const main of mains) {
    const ix = revertIndex(g, main)
    const whole = ix.live.some(r => undoes(g, ix.changes, r, x, xCommits) && after(r))
    if (whole || undoneBySeries(g, ix, x, xCommits, after))
      return { kind: 'pending', tip: v.tip, reason: 'reverted_on_mainline' }
  }
  return v
}

/**
 * Whether live reverts on ONE main head, each naming commits of the landing, jointly undo its whole change (QA: a
 * multi-commit landing undone by `git revert <c_n> … <c_1>`, one revert per commit, read as landed because no single
 * revert inverts the whole landing). The landing's change is the composition of its first-parent chain `x.base..x.sha`
 * (oldest first; its oldest commit must sit directly on `x.base`, else the chain carries more than the landing, e.g. a
 * merge of a newer main, and nothing is judged). A revert naming chain commits covers the segment from its oldest named
 * commit's parent to its newest named commit when its own diff is the exact inverse of that segment's change
 * (`invertsWhole`, the single-revert test applied to the segment); the landing is undone when covered segments tile
 * the chain from `x.base` to `x.sha`. Git cost: no read unless >= 2 live reverts name the landing's commits, then one
 * chain read, and per such revert one ancestry read (`after`) and one segment diff (its own diff is the index's).
 * Residuals (read as landed): a landing judged by the main merge that brought it in (`landingChange` with no `base`;
 * its first-parent chain is that one merge), and a chain commit whose empty change no revert can name.
 */
function undoneBySeries(
  g: Porcelain,
  ix: RevertIndex,
  x: Undoable,
  xCommits: () => ReadonlySet<string>,
  after: (r: IndexedRevert) => boolean,
): boolean {
  if (x.base === '') return false
  const names = (r: IndexedRevert) =>
    r.claims.some(c => c.kind === 'commit' && xCommits().has(c.sha))
  const named = ix.live.filter(names)
  if (named.length < 2) return false
  const chain = g.firstParentChain(`${x.base}..${x.sha}`)
  if (chain[0]?.base !== x.base || chain.at(-1)?.sha !== x.sha) return false
  const at = new Map(chain.map((c, i) => [c.sha, i]))
  /** `[i, j)`: one revert undoes the change of chain[i..j). */
  const covers: Array<readonly [number, number]> = []
  for (const r of named) {
    const idx = r.claims.flatMap(c => (c.kind === 'commit' ? (at.get(c.sha) ?? []) : []))
    if (!idx.length || !after(r)) continue
    const lo = Math.min(...idx)
    const hi = Math.max(...idx)
    const segment = { sha: chain[hi]!.sha, base: chain[lo]!.base }
    if (invertsWhole(g, ix.changes, r.commit, segment)) covers.push([lo, hi + 1])
  }
  /** `i` in `reach`: the change of chain[0..i) is undone (0: nothing to undo yet). */
  const reach = new Set([0])
  for (const [from, to] of covers.sort((a, b) => a[0] - b[0])) if (reach.has(from)) reach.add(to)
  return reach.has(chain.length)
}

/** The raw merge-train queue rows; a missing file is no rows, an unreadable or misshapen one throws. */
function readTrainEntries(queueFile: string): Record<string, unknown>[] {
  let text: string
  try {
    text = readFileSync(queueFile, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return []
    throw err
  }
  const data = JSON.parse(text) as { entries?: unknown }
  if (!Array.isArray(data?.entries))
    throw new Error(`merge-train queue ${queueFile}: no entries array`)
  return data.entries
}

/** Every ticket's branch and state, whatever the state; a row without both throws (it may hide a live ticket). */
export function readTrainTickets(queueFile: string): { branch: string; state: string }[] {
  return readTrainEntries(queueFile).map((e, n) => {
    if (typeof e?.branch !== 'string' || typeof e.state !== 'string')
      throw new Error(`merge-train queue ${queueFile}: entry ${n} has no branch/state`)
    return { branch: e.branch, state: e.state }
  })
}

/**
 * MERGED landing records from the merge-train queue file (`merge-train-queue.mjs` queuePath()): every ticket settled
 * `state: landed` / `status: MERGED` keyed by (branch, ticket sha). A missing file is no records; an unreadable one
 * throws (the caller reports it, never treats it as a landing). Parsed again only when the file changed.
 */
export const readTrainLandingRecords: (queueFile: string) => readonly LandingRecord[] = statCached(
  queueFile =>
    readTrainEntries(queueFile).flatMap(e =>
      e?.state === 'landed' &&
      e.status === 'MERGED' &&
      typeof e.branch === 'string' &&
      typeof e.sha === 'string' &&
      SHA_RE.test(e.sha)
        ? [{ branch: e.branch, sha: e.sha }]
        : [],
    ),
)

/** The merge-train queue path for `env` (lazy: merge-train-queue.mjs is a heavy module graph). */
export async function trainQueueFile(env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const { queuePath } = (await import(
    new URL('./merge-train-queue-store.mts', import.meta.url).href
  )) as {
    queuePath(env: NodeJS.ProcessEnv): string
  }
  return queuePath(env)
}
