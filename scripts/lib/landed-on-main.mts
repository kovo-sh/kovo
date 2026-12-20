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
 * the exact inverse of every file the landing changed. A partial revert (a gate repair or P0 fix-forward undoing a
 * subset of the files) leaves the landing landed. A revert that a later commit undid the same way (a reapply) is
 * no longer live. A commit subject alone never counts.
 * A merge subject or a stream-name match alone never counts (a reused stream name re-cut from main carries the old
 * subject but a different tip). An absent ref is `missing` unless the caller witnessed its tip earlier.
 * Any git failure other than "absent" / "not an ancestor" throws (fail closed, never landed).
 * Residuals: a branch with no own commits that was fast-forwarded onto a newer main (reflog fork point < tip) reads as
 * a fast-forward landing (the dispatcher never syncs an empty branch that way); `committed-since` trusts the
 * committer clock to within a second, so a tip committed on a host whose clock lags `since` reads stale (fail closed);
 * a landing with no fork point is judged by the change of the main commit that brought it in (`landedAt` vs its
 * first parent); a squashed `landing-record` no main ref contains has no main-side commit a revert could name.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { REVERT_OF_TRAILER_KEY } from './merge-train-red-revert-record.mts'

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

export const spawnGitRun =
  (repoDir: string): GitRun =>
  args => {
    const r = spawnSync('git', ['-C', repoDir, ...args], {
      encoding: 'utf8',
      maxBuffer: LANDED_GIT_MAX_BUFFER_BYTES,
    })
    return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr || String(r.error ?? '') }
  }

function gitPorcelain(git: GitRun) {
  const must = (args: string[]) => {
    const r = git(args)
    if (r.status !== 0) throw new LandedOnMainGitError(args, r)
    return r.stdout
  }
  const resolve = (ref: string): string | null => {
    const args = ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]
    const r = git(args)
    if (r.status === 0) return r.stdout.trim()
    if (r.status === 1) return null
    throw new LandedOnMainGitError(args, r)
  }
  const isAncestor = (a: string, b: string): boolean => {
    const args = ['merge-base', '--is-ancestor', a, b]
    const r = git(args)
    if (r.status === 0 || r.status === 1) return r.status === 0
    throw new LandedOnMainGitError(args, r)
  }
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
  /** Newest-first commits of `git log <range>` with parents and full body. */
  const log = (range: string): MainlineCommit[] => {
    const out = must(['log', '--format=%H%x1f%P%x1f%B%x1e', range, '--'])
    return out.split('\x1e').flatMap(rec => {
      const [sha = '', parents = '', body = ''] = (rec.startsWith('\n') ? rec.slice(1) : rec).split(
        '\x1f',
      )
      return sha ? [{ sha, parents: parents.split(' ').filter(Boolean), body }] : []
    })
  }
  /** First parent of `sha` ('' = a root commit). */
  const firstParent = (sha: string): string =>
    must(['rev-list', '--max-count=1', '--parents', sha, '--']).trim().split(' ')[1] ?? ''
  /** `x` in `from..to` (`from` '' = everything reachable from `to`). */
  const inRange = (x: string, from: string, to: string) =>
    isAncestor(x, to) && (from === '' || !isAncestor(x, from))
  const sections = new Map<string, ReadonlyMap<string, string>>()
  /**
   * Per-file change `from` -> `to`, keyed by its `diff --git` header: zero-context hunks with the `index` and `@@`
   * position lines dropped, so the same edit reads the same wherever later commits moved it.
   */
  const fileChanges = (from: string, to: string): ReadonlyMap<string, string> => {
    const key = `${from}..${to}`
    const hit = sections.get(key)
    if (hit) return hit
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
    sections.set(key, files)
    return files
  }
  return {
    resolve,
    isAncestor,
    firstParentMeet,
    forkPoint,
    landingCommit,
    commitTime,
    log,
    firstParent,
    inRange,
    fileChanges,
  }
}
type Porcelain = ReturnType<typeof gitPorcelain>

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

/** A mainline commit carrying >= 1 revert claim. */
interface RevertCommit {
  readonly commit: MainlineCommit
  readonly claims: readonly RevertClaim[]
}

/**
 * Whether `r` undoes the WHOLE change `x`. A range claim covering `x.sha` does (the train reverts its whole range). A
 * commit claim must name `x.sha`, a commit `x` brought in (`x.base..x.sha`), or the merge that brought `x` in, AND
 * `r`'s own diff must carry the exact inverse of every file `x` changed (`fileChanges`): a subset is a partial revert.
 * A claim naming no commit in this repo undoes nothing.
 */
function undoes(g: Porcelain, r: RevertCommit, x: Undoable): boolean {
  return r.claims.some(c => {
    if (c.kind === 'range')
      return (
        g.resolve(c.from) !== null && g.resolve(c.to) !== null && g.inRange(x.sha, c.from, c.to)
      )
    if (g.resolve(c.sha) === null) return false
    const parent = g.firstParent(c.sha)
    const names =
      c.sha === x.sha ||
      g.inRange(c.sha, x.base, x.sha) ||
      (parent !== '' && g.inRange(x.sha, parent, c.sha))
    return names && invertsWhole(g, r.commit, x)
  })
}

/** `r`'s first-parent diff holds the exact inverse of every file `x` changed (`x` changed >= 1 file). */
function invertsWhole(g: Porcelain, r: MainlineCommit, x: Undoable): boolean {
  const rParent = r.parents[0]
  if (x.base === '' || rParent === undefined) return false
  const inverse = g.fileChanges(x.sha, x.base)
  if (inverse.size === 0) return false
  const own = g.fileChanges(rParent, r.sha)
  return [...inverse].every(([file, change]) => own.get(file) === change)
}

/**
 * The revert commits still in force on one main history (newest first): a revert that a later live revert itself
 * undid (a reapply) no longer undoes its target.
 */
function liveReverts(g: Porcelain, newestFirst: readonly MainlineCommit[]): RevertCommit[] {
  const live: RevertCommit[] = []
  for (const commit of newestFirst) {
    const claims = revertClaimsOf(commit.body)
    if (!claims.length) continue
    const self = { sha: commit.sha, base: commit.parents[0] ?? '' }
    if (!live.some(r => undoes(g, r, self))) live.push({ commit, claims })
  }
  return live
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
 * vetoes, so a stale local `main` never outvotes a pushed revert.
 */
function unlessReverted(g: Porcelain, mains: readonly MainHead[], v: LandedOnMain): LandedOnMain {
  if (v.kind !== 'landed') return v
  const x = landingChange(g, v)
  if (x === null) return v
  for (const main of mains) {
    const history = g.log(x.base === '' ? main.sha : `${x.base}..${main.sha}`)
    if (liveReverts(g, history).some(r => undoes(g, r, x)))
      return { kind: 'pending', tip: v.tip, reason: 'reverted_on_mainline' }
  }
  return v
}

/**
 * MERGED landing records from the merge-train queue file (`merge-train-queue.mjs` queuePath()): every ticket settled
 * `state: landed` / `status: MERGED` keyed by (branch, ticket sha). A missing file is no records; an unreadable one
 * throws (the caller reports it, never treats it as a landing).
 */
export function readTrainLandingRecords(queueFile: string): LandingRecord[] {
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
  return data.entries.flatMap((e: Record<string, unknown>) =>
    e?.state === 'landed' &&
    e.status === 'MERGED' &&
    typeof e.branch === 'string' &&
    typeof e.sha === 'string' &&
    SHA_RE.test(e.sha)
      ? [{ branch: e.branch, sha: e.sha }]
      : [],
  )
}

/** The merge-train queue path for `env` (lazy: merge-train-queue.mjs is a heavy module graph). */
export async function trainQueueFile(env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const { queuePath } = (await import(
    new URL('./merge-train-queue.mjs', import.meta.url).href
  )) as {
    queuePath(env: NodeJS.ProcessEnv): string
  }
  return queuePath(env)
}
