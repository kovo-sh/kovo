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
 * A merge subject or a stream-name match alone never counts (a reused stream name re-cut from main carries the old
 * subject but a different tip). An absent ref is `missing` unless the caller witnessed its tip earlier.
 * Any git failure other than "absent" / "not an ancestor" throws (fail closed, never landed).
 * Residuals: a branch with no own commits that was fast-forwarded onto a newer main (reflog fork point < tip) reads as
 * a fast-forward landing (the dispatcher never syncs an empty branch that way); `committed-since` trusts the
 * committer clock to within a second, so a tip committed on a host whose clock lags `since` reads stale (fail closed).
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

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
      readonly reason: 'not_on_main' | 'fork_point_unknown' | 'stale_tip' | 'other_tip'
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
  return { resolve, isAncestor, firstParentMeet, forkPoint, landingCommit, commitTime }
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
  switch (f.kind) {
    case 'exact-tip':
      if (tip !== f.tip) return { kind: 'pending', tip, reason: 'other_tip' }
      return judge(q, g, mains, tip, tipRef)
    case 'committed-since': {
      const sinceMs = Date.parse(f.since)
      if (Number.isNaN(sinceMs))
        throw new Error(`landedOnMain: freshness.since ${JSON.stringify(f.since)} is not ISO-8601`)
      const v = judge(q, g, mains, tip, tipRef)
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

/** The landing verdict for the resolved `tip`, before freshness (see the header's arms). */
function judge(
  q: LandedOnMainQuery,
  g: ReturnType<typeof gitPorcelain>,
  mains: readonly { ref: string; sha: string }[],
  tip: string,
  tipRef: string | null,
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
    if (q.witnessedTip === tip) {
      const base = forkBelowTip ? fork : null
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
