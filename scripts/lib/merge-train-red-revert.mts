/**
 * Merge train: auto-revert the ONE landing that turned main red (TRAIN-RELIABILITY a).
 *
 * A red `main-red.lock` used to idle the whole train until someone fixed forward. When the lock names its failing
 * tests (`source=merge_batch_main_red` from merge-batch-main-red.mts, or a CI lock with `failed_tests=`:
 * `source=ci_check` from merge-stream.sh / `source=ci_auto_heal` from ci-auto-heal.mjs, i.e. `CI_LOCK_SOURCES`),
 * `attemptRedRevert()`:
 *   1. maps main's first-parent history between the last green main (ci-auto-heal's `lastGreen`) and the lock's red
 *      `sha=` onto the train's landing records (landed queue tickets: head `sha` + pushed landing tip `landedSha`):
 *      a merge landing is the one commit whose 2nd parent is a ticket head, a fast-forward landing (merge-batch
 *      `buildTip` fast-forwards onto a branch that already contains the base) is the first-parent segment ending at
 *      the ticket head after <base>'s reflogged pre-landing value; a first-parent commit no ticket accounts for (a
 *      direct push) is its own bisect step. It then bisects those steps, probing each one's post state with the
 *      main-red classifier's base re-run (pool-placed like merge-batch's: `makeRemoteRerunOnBase`, never a local run
 *      when `local` is disabled), the same BASE_CONFIRM_RUNS / RED_CONFIRM_MIN_FAILS confirmation: a state is red only when EVERY failing test is confirmed red there and green only when every
 *      one passes 0/N; anything else is ambiguous;
 *   2. builds `agents/revert-<culprit8>` on the current main head (`git merge-tree --merge-base=<post> head <pre>`,
 *      the tree-level revert of exactly the landing's pre..post range; no checkout) and lands it through the gate:
 *      `merge-batch.mjs <revert> --base <base> --remote-gate auto --clear-red-lock-if <lockId> [--push] --json`,
 *      where <lockId> is the stable id (main-red-lock-ownership.mts `redLockToken`) of the lock this attempt
 *      validated: a same-writer re-stamp of that red (fresh `locked_at=`, new tests list) keeps the id and is cleared,
 *      while a lock another writer (operator `--set-red-lock`, a different CI source) stamped during the bisect has a
 *      new id and is never waived or cleared by this revert (BLOCKED_RED_MAIN -> `land_failed`, the lock and the
 *      culprit's ticket stay untouched);
 *   3. re-opens the culprit's landed queue ticket as `failed` / REVERTED_RED (reason = failing tests + revert sha) so
 *      its owner or the orphan-repair sweep re-applies the change with a fix and re-lands it.
 *
 * Fails closed (the lock stays, the train keeps idling, one `RED_REVERT_FAIL_CLOSED reason=…` line + record) when:
 * the lock source is not one of those above or names no test files, no green bound precedes the red sha, a
 * landing record is inconsistent (a landing merges in another landed ticket's head, a head two tickets claim), the
 * bisect isolates a ticketless direct commit (`direct_commit_culprit`: probed like any landing, never reverted),
 * the red sha is not red / the bound is not green now, the current head is no longer red (`head_healed`: CI healed
 * main after the lock, logged as `RED_REVERT_SKIPPED`), any probe is ambiguous / inconclusive (the break cannot be
 * isolated to ONE landing), the culprit touches the kernel lane (`src/server/kernel/**` or a kernel-manifest file: a
 * revert is a kernel diff that needs independent review), the revert conflicts, the revert branch already exists, or the gate does not land it (a transient gate verdict, merge lock busy / base moved, is re-run within the
 * merge-lock wait budget first: `land_deadline` when it never settles; merge-train-terminal-state.mts). A gate child that
 * left no verdict row is settled by reading the base (merge-train-red-revert-landing.mts): a revert that reached it is
 * REVERTED, an unreadable base is `landing_unknown`. Never force-pushes, never reverts more than one culprit per
 * red set.
 *
 * Two independent reds can each fail the other's revert gate. A gate that ends MAIN_RED only on reds this attempt was not
 * meant to cure (merge-batch stamps them on the same lock) is no verdict on the revert: `revertCulprits` finds the one
 * culprit of those too, stacks its revert on the first, and gates the branch as a whole. Nothing lands until one gate
 * passes on all of it; any other failure is the attempt's one FAIL_CLOSED. The ledger remembers every red set one
 * lock id searched on a main head, so a set is not searched there twice under that id, whichever one it names by then.
 *
 * None of these ends the lock's story: whatever an attempt decided, and on every later wake, a lock that is still there is
 * proven on the current head when it owes that (merge-train-red-revert-landing.mts `proveOwedRedLock`: once per head) and
 * cleared once all it names passes there.
 *
 * Each lock (lock id + source + red sha + failing tests, never its held ones) is attempted once: the outcome is persisted in
 * `<gate state>/red-revert.json` and reported by `merge-queue-daemon.mjs --status` (`RED_REVERT_*` line). An attempt
 * the daemon's stop signal killed (QA f25ef5ceb: operator stop / consumer shutdown SIGTERMs probes and the gate) has
 * no verdict: it is ledgered `INTERRUPTED` (the shared classifier's transient `no_verdict`) and re-attempted. So is an
 * infra fault (`inconclusive`: a probe lost its node / no run verdict; `land_deadline`; `fault`: any throw that is no
 * FailClosed verdict, e.g. a merge-batch spawn_error): ledgered `INFRA_RETRY` and
 * re-attempted after a bounded exponential backoff (merge-train-red-revert-record.mts), never a permanent FAIL_CLOSED.
 */
import { createHash } from 'node:crypto'
import { loadState } from './ci-heal-state.mts'
import { readFileTextOrNull } from './file-lock.mts'
import { CI_LOCK_SOURCES, readRedLock } from './main-red-lock-ownership.mts'
import { clearProvenRedLock } from './main-red-lock-proof.mts'
import {
  BASE_CONFIRM_RUNS,
  MAIN_RED_LOCK_SOURCE,
  RED_CONFIRM_MIN_FAILS,
  confirmOnSecondHost,
  type RerunOnBase,
  rerunChecksOnBase,
  rerunTestsOnBase,
} from './merge-batch-main-red.mts'
import { makeRemoteRerunOnBase, type RunRemoteJob } from './merge-batch-remote-rerun.mts'
import { resolveBatchPush, type TrainRemoteGate } from './merge-batch-ticket-landing.mts'
import { conclusive } from './merge-infra-verdict.mts'
import { mergeLockWaitSec } from './merge-batch-build-cache.mts'
import { changedPathsArgv, changedPathsOf } from './git-branch-cas.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import {
  type ClearProvenLock,
  type LandingRow,
  landRevertBranch,
  proveOwedRedLock,
  rowFault,
  runWaivingMergeBatch,
} from './merge-train-red-revert-landing.mts'
import { splitFastForwardPending } from './merge-train-red-revert-ff-split.mts'
import {
  RED_REVERT_RECORD_SCHEMA,
  type RecordBase,
  type RedRevertFailReason,
  type RedRevertRecord,
  type RevertedTicket,
  failedRecord,
  readRedRevertRecord,
  redSetOf,
  searchDue,
  settledOn,
  revertOfTrailer,
  writeRedRevertRecord,
} from './merge-train-red-revert-record.mts'
import {
  TRANSIENT_RECHECK_POLL_MS,
  type TransientWait,
  abortableSleep,
} from './merge-train-terminal-state.mts'

type Env = Record<string, string | undefined>
interface QueueTicket {
  branch: string
  sha: string
  state: string
  /** Pushed landing tip (merge-train-settlement.mts markLanded / applyBatchResults); null on legacy / unrecorded landings. */
  landedSha?: string | null
  [k: string]: unknown
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { parseRedLock } = (await import(sibling('./merge-train-queue.mjs'))) as {
  parseRedLock(text: string): {
    source?: string
    sha?: string
    failedTests: string[]
    failedJobs: string[]
  }
}
const { withQueue } = (await import(sibling('./merge-train-queue-store.mts'))) as {
  withQueue<T>(file: string, mutate: (q: { entries: QueueTicket[] }) => T): T
}
const kernelReview = (await import(sibling('./kovo-dispatch-kernel-review.mjs'))) as {
  KERNEL_MANIFEST_REL: string
  parseKernelManifest(text: string): Set<string>
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
}

/** Queue status of a landed ticket whose landing was reverted off a red main (orphan-repairable). */
export const REVERTED_RED_STATUS = 'REVERTED_RED'
/** Lock writers that name the red sha + failing tests a revert can be bisected from. */
const REVERTIBLE_SOURCES: readonly string[] = [MAIN_RED_LOCK_SOURCE, ...CI_LOCK_SOURCES]
const TEST_FILE_RE = /^tests\/[\w./-]+\.test\.[cm]?[jt]sx?$/
const SHA_RE = /^[0-9a-f]{40}$/
/** The test files a lock's red set names: only what is red on its `sha=`, a held test may pass there. */
const redTestsOf = (failed: readonly string[]): string[] =>
  [...new Set(failed.filter(t => TEST_FILE_RE.test(t) && !t.split('/').includes('..')))].sort()

export interface RedRevertDeps {
  readonly repo: string
  readonly base: string
  /** The revert gate publishes to origin (merge-batch --push resolution): a no-verdict landing reads origin too. */
  readonly push: boolean
  readonly lockFile: string
  /** Gate state dir: `red-revert.json` lives here. */
  readonly stateDir: string
  readonly queueFile: string
  /** Last known green `<base>` sha (ci-auto-heal `lastGreen`), or null. */
  readonly greenBound: () => string | null
  readonly rerunOnBase: RerunOnBase
  /**
   * Land `branch` pinned to its built head `sha` through the normal gate, waiving / clearing (on PASS) only the red lock
   * whose id (`redLockToken`) is `lockToken`; the branch's verdict row (`note`: merge-batch's reason, e.g. a foreign lock). Async: the gate
   * runs off the daemon's event loop (signals, watch wakes and timers stay live for the whole gate).
   */
  readonly runMergeBatch: (branch: string, sha: string, lockToken: string) => Promise<LandingRow>
  /** Prove the lock on a head and clear it (`proveOwedRedLock`; a reported landing's own proof is merge-batch's). */
  readonly clearProvenLock: ClearProvenLock
  /** Budget for re-running a transient gate verdict (merge-train-terminal-state.mts): the merge-lock wait budget. */
  readonly landingWait: TransientWait
  /** The shared consumer flock (null: busy, retried on the next wake). */
  readonly acquireLock: () => { release(): void } | null
  readonly log: (line: string) => void
  readonly now: () => string
}

const short = (sha: string) => sha.slice(0, 8)

/**
 * A git call through the train runner (merge-infra-git.mts) whose exit is one of `codes` (the verdict codes git
 * documents for that command), never an answer otherwise: a run with no exit of its own (spawn failure / kill /
 * timeout) is `inconclusive`; any other exit git gave by itself (128 / 129) is `git_exit` (both retried after a backoff).
 */
function git(repo: string, args: readonly string[], codes: readonly number[]) {
  const run = trainGit(repo, args, process.env)
  const r = gitVerdict(run, `git ${args[0] ?? ''}`, codes)
  if (r.kind !== 'verdict')
    throw new FailClosed(
      run.kind === 'exited' ? 'git_exit' : 'inconclusive',
      `${r.fault}: ${r.detail}`,
    )
  return { code: r.code, out: r.stdout.trim(), err: r.stderr.trim() }
}

const mustGit = (repo: string, args: readonly string[]): string => git(repo, args, [0]).out

/** `rev:path` names an object (`ls-tree` exited 0 with an entry for it: git's own answer, never a 128 exit). */
function tracked(repo: string, rev: string, path: string): boolean {
  const listed = git(repo, ['ls-tree', '-z', rev, '--', path], [0]).out
  return listed.split('\0').some(e => e.slice(e.indexOf('\t') + 1) === path)
}

/** `ref`'s commit; null only when git says there is none (rev-parse --verify --quiet exit 1). */
const resolveSha = (repo: string, ref: string) =>
  git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], [0, 1]).out || null

type Probe =
  | { readonly kind: 'red' }
  | { readonly kind: 'green' }
  | { readonly kind: 'ambiguous'; readonly detail: string }
  | { readonly kind: 'inconclusive'; readonly detail: string }

/** BASE_CONFIRM_RUNS re-runs of `files` at `sha`: red (every file >= RED_CONFIRM_MIN_FAILS) / green (every 0). */
async function probe(d: RedRevertDeps, sha: string, files: readonly string[]): Promise<Probe> {
  const fails = new Map(files.map(f => [f, 0]))
  const cases = new Map(files.map(f => [f, new Set<string>()]))
  const first = new Set<string>()
  for (let i = 0; i < BASE_CONFIRM_RUNS; i += 1) {
    const r = await d.rerunOnBase({
      repo: d.repo,
      baseSha: sha,
      files,
      scope: { kind: 'any' },
      ranOn: h => first.add(h),
    })
    if (r.kind === 'inconclusive')
      return { kind: 'inconclusive', detail: `${short(sha)} ${r.fault}: ${r.detail}` }
    for (const f of files) {
      if (!Object.hasOwn(r.value, f)) continue
      fails.set(f, (fails.get(f) ?? 0) + 1)
      for (const c of r.value[f] as readonly string[]) cases.get(f)?.add(c)
    }
  }
  const tally = files.map(f => fails.get(f) ?? 0)
  // The MAIN_RED lock's confirm rule: N/N must also reproduce on a second host (host-specific = not red).
  const nn = tally.every(n => n >= RED_CONFIRM_MIN_FAILS)
  const second = nn
    ? await confirmOnSecondHost({
        repo: d.repo,
        baseSha: sha,
        rerunOnBase: d.rerunOnBase,
        first: [...first].sort(),
        firstCases: new Map(files.map(f => [f, [...(cases.get(f) ?? [])].sort()])),
        say: d.log,
      })
    : new Map()
  const hostSpecific = [...second.values()].some(v => v.kind === 'host_specific_flaky')
  const kind = nn && !hostSpecific ? 'red' : tally.every(n => n === 0) ? 'green' : null
  d.log(
    `RED_REVERT_PROBE sha=${short(sha)} ${files.map((f, i) => `${f}=${tally[i]}/${BASE_CONFIRM_RUNS}`).join(' ')}`,
  )
  if (kind) return { kind }
  return {
    kind: 'ambiguous',
    detail: `${short(sha)}: ${files.map((f, i) => `${f} ${tally[i]}/${BASE_CONFIRM_RUNS}`).join(', ')}`,
  }
}

class FailClosed extends Error {
  readonly reason: RedRevertFailReason
  readonly detail: string
  readonly culprit: string | null
  constructor(reason: RedRevertFailReason, detail: string, culprit: string | null = null) {
    super(`${reason}: ${detail}`)
    this.reason = reason
    this.detail = detail
    this.culprit = culprit
  }
}

function checkProbe(p: Probe, want: 'red' | 'green', reason: RedRevertFailReason, sha: string) {
  if (p.kind === want) return
  if (p.kind === 'inconclusive') throw new FailClosed('inconclusive', p.detail)
  if (p.kind === 'ambiguous') throw new FailClosed('ambiguous', p.detail)
  throw new FailClosed(reason, `${short(sha)} is ${p.kind}`)
}

/** One ticket's landing on main: `pre` -> `post` (a first-parent commit), reverted as exactly that range. */
interface Landing {
  readonly kind: 'merge' | 'fast_forward'
  readonly pre: string
  readonly post: string
  readonly ticket: QueueTicket
}
/** One bisect step on main's first-parent chain: a ticket landing, or ONE ticketless direct commit (`pre` = its
 *  mainline parent), probed like any landing but never reverted (direct_commit_culprit). */
type Step = Landing | { readonly kind: 'direct'; readonly pre: string; readonly post: string }

const isAncestor = (d: RedRevertDeps, a: string, b: string) =>
  git(d.repo, ['merge-base', '--is-ancestor', a, b], [0, 1]).code === 0

/** Landed tickets with a landing record, by head sha (a head two tickets share maps to neither: fail closed). */
function landedByHead(d: RedRevertDeps): Map<string, QueueTicket | null> {
  const landed = withQueue(d.queueFile, q =>
    q.entries.filter(e => e.state === 'landed' && SHA_RE.test(String(e.landedSha ?? ''))),
  )
  const byHead = new Map<string, QueueTicket | null>()
  for (const e of landed) byHead.set(e.sha, byHead.has(e.sha) ? null : { ...e })
  return byHead
}

/**
 * Partition red's first-parent commits after `green` into bisect steps (never by commit shape alone: a
 * fast-forward landing lands N first-parent commits, a batch tip lands one merge per ticket). Each landing must sit
 * inside its ticket's recorded landing tip (`post` ancestor of `landedSha` ancestor of red). A landing is its
 * first-parent segment: side history it merges in lands with it (QA 55351bc6b: a sibling-rebased head
 * `commit-tree -p <main> -p <its old head>` fast-forwards with its own old commits), unless that side history holds
 * another landed ticket's head (that ticket's landing: fail closed). First-parent commits no record accounts for (a
 * direct push, e.g. CI auto-heal) are one `direct` step each, also before a fast-forward landing: it spans only the
 * commits after <base>'s reflogged pre-landing value (inseparable: fail closed, never blamed on the ticket).
 */
function mapLandings(d: RedRevertDeps, green: string, red: string): Step[] {
  const range = mustGit(d.repo, ['rev-list', '--first-parent', '--reverse', `${green}..${red}`])
    .split('\n')
    .filter(Boolean)
  // Green must sit on red's first-parent chain: the oldest commit's mainline parent IS the green bound.
  const first = range[0] ? resolveSha(d.repo, `${range[0]}^1`) : null
  if (range.at(-1) !== red || first !== green)
    throw new FailClosed(
      'no_green_bound',
      `green ${short(green)} is not on red ${short(red)}'s first-parent chain`,
    )
  const byHead = landedByHead(d)
  const unmapped = (detail: string) => new FailClosed('unmapped_landing', detail)
  const ticketAt = (sha: string) => {
    const t = byHead.get(sha)
    if (t === null) throw unmapped(`head ${short(sha)} is claimed by two landed tickets`)
    return t
  }
  const out: Step[] = []
  let pre = green
  let pending: string[] = [] // ticketless first-parent commits since `pre` (direct, or a fast-forward's own)
  const flushDirect = () => {
    for (const c of pending) {
      out.push({ kind: 'direct', pre, post: c })
      pre = c
    }
    pending = []
  }
  for (const c of range) {
    const parents = mustGit(d.repo, ['rev-list', '--parents', '-n', '1', c]).split(' ').slice(1)
    const ff = ticketAt(c)
    const merged = !ff && parents.length === 2 ? ticketAt(parents[1] as string) : undefined
    const ticket = ff ?? merged
    if (!ticket) {
      pending.push(c)
      continue
    }
    if (merged) flushDirect() // a merge landing is its own one commit: what precedes it landed without a ticket
    else if (pending.length) {
      // A fast-forward lands only the commits after <base>'s pre-landing value (merge-train-red-revert-ff-split.mts).
      const logs = mustGit(d.repo, [
        'rev-parse',
        '--path-format=absolute',
        '--git-path',
        `logs/refs/heads/${d.base}`,
      ])
      const prior = out.map(s => ({ post: s.post, tip: 'ticket' in s ? s.ticket.landedSha : null }))
      const split = splitFastForwardPending({
        reflog: readFileTextOrNull(logs),
        base: d.base,
        tip: ticket.landedSha as string,
        green,
        pre,
        pending,
        prior,
      })
      if (split.kind === 'unmapped')
        throw unmapped(`fast-forward landing ${ticket.branch}@${short(c)}: ${split.detail}`)
      pending = [...split.direct]
      flushDirect()
      pending = [...split.own]
    }
    const segment = new Set([...(ff ? pending : []), c, ticket.sha]) // the ticket's own head is no foreign one
    const side = mustGit(d.repo, ['rev-list', `${pre}..${c}`]).split('\n')
    const foreign = side.find(x => x && !segment.has(x) && byHead.has(x))
    if (foreign)
      throw unmapped(
        `${ff ? 'fast-forward' : 'merge'} landing ${ticket.branch}@${short(c)} merges in ${short(foreign)}, ` +
          `the head of ${byHead.get(foreign)?.branch ?? 'two landed tickets'}`,
      )
    const tip = ticket.landedSha as string
    if (!isAncestor(d, c, tip) || !isAncestor(d, tip, red))
      throw unmapped(`${ticket.branch}@${short(c)} is outside its landing record ${short(tip)}`)
    out.push({ kind: ff ? 'fast_forward' : 'merge', pre, post: c, ticket })
    pre = c
    pending = []
  }
  flushDirect()
  return out
}

/** The ONE step in (green, red] whose post state flips the failing tests green -> red. */
async function bisectCulprit(
  d: RedRevertDeps,
  green: string,
  red: string,
  files: readonly string[],
): Promise<Step> {
  const landings = mapLandings(d, green, red)
  checkProbe(await probe(d, red, files), 'red', 'red_sha_not_red', red)
  checkProbe(await probe(d, green, files), 'green', 'green_bound_not_green', green)
  let lo = -1 // index of the newest known-green landing (-1: the bound itself)
  let hi = landings.length - 1 // ... of the oldest known-red landing (the last one's post IS red)
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1
    const post = (landings[mid] as Step).post
    const p = await probe(d, post, files)
    if (p.kind === 'red') hi = mid
    else if (p.kind === 'green') lo = mid
    else checkProbe(p, 'red', 'ambiguous', post) // throws ambiguous / inconclusive
  }
  return landings[hi] as Step
}

/** Kernel-lane paths in `changed` under the manifest as of the culprit AND as of today's head (union). */
function kernelFiles(d: RedRevertDeps, revs: readonly string[], changed: string[]): string[] {
  const rel = kernelReview.KERNEL_MANIFEST_REL
  const manifest = new Set<string>()
  for (const rev of revs) {
    if (!tracked(d.repo, rev, rel)) continue
    for (const f of kernelReview.parseKernelManifest(mustGit(d.repo, ['show', `${rev}:${rel}`])))
      manifest.add(f)
  }
  return kernelReview.kernelLaneFilesTouched(changed, manifest)
}

/** Commit the tree-level revert of `pre..post` onto `head` as `agents/revert-<post8>` (never forced). */
function buildRevert(d: RedRevertDeps, landing: Landing, head: string, why: string) {
  const { pre, post: culprit } = landing
  const mergeArgs = ['merge-tree', '--write-tree', `--merge-base=${culprit}`, head, pre]
  // merge-tree --write-tree: 0 clean, 1 conflicts; any other end is inconclusive (thrown by `git`).
  const merged = git(d.repo, mergeArgs, [0, 1])
  if (merged.code === 1) {
    throw new FailClosed(
      'revert_conflict',
      `conflict: ${merged.out.split('\n').slice(1).join(' ').slice(0, 300)}`,
      culprit,
    )
  }
  const branch = `agents/revert-${short(culprit)}`
  if (resolveSha(d.repo, `refs/heads/${branch}`))
    throw new FailClosed('revert_branch_exists', `${branch} already exists`, culprit)
  const subject = mustGit(d.repo, ['log', '-1', '--format=%s', culprit])
  const msg =
    `Revert "${subject}"\n\nThis reverts ${landing.kind} landing ${landing.ticket.branch}, reversing\n` +
    `changes made to ${pre} by ${pre}..${culprit}.\n\nRed-revert: ${why}\n` +
    // The explicit revert the stale-revert guard (stale-revert-guard.mts) exempts in merge-batch's preflight.
    `${revertOfTrailer(pre, culprit)}\n`
  const tree = merged.out.split('\n')[0] as string
  const sha = mustGit(d.repo, ['commit-tree', tree, '-p', head, '-m', msg])
  mustGit(d.repo, ['update-ref', `refs/heads/${branch}`, sha, ''])
  return { branch, sha }
}

type ReopenIo = Pick<RedRevertDeps, 'queueFile' | 'now' | 'log'>

/**
 * Re-open the reverted landing's ticket as failed / REVERTED_RED. A queue that cannot be written leaves it `owed`: the
 * revert is on main either way, and a ticket left `landed` is one nobody repairs.
 */
function reopenTicket(
  d: ReopenIo,
  owed: Extract<RevertedTicket, { readonly kind: 'owed' }>,
  mainSha: string,
): RevertedTicket {
  const { branch, sha, reason } = owed
  const status = REVERTED_RED_STATUS
  try {
    const kind = withQueue(d.queueFile, q => {
      const e = q.entries.find(x => x.branch === branch && x.sha === sha && x.state === 'landed')
      if (!e) return 'moved_on' as const
      const verdict = { status, failedMainSha: mainSha, logPath: null }
      const failure = { branch, sha, ...verdict, summary: reason }
      Object.assign(e, { state: 'failed', reason, ...verdict })
      Object.assign(e, { failure, claimedBy: null, updatedAt: d.now() })
      return 'reopened' as const
    })
    d.log(`RED_REVERT_TICKET_REOPENED branch=${branch} sha=${short(sha)} outcome=${kind}`)
    return { kind, branch }
  } catch (err) {
    d.log(
      `RED_REVERT_TICKET_REOPEN_OWED branch=${branch} sha=${short(sha)} error=${(err as Error).message} (retried on every wake)`,
    )
    return owed
  }
}

/**
 * Re-open the ticket the last revert still owes (every consumer wake, and before a new attempt replaces the record that
 * remembers it). False: the queue is still not writable, so it stays owed.
 */
export function settleOwedReopen(d: ReopenIo & Pick<RedRevertDeps, 'stateDir'>): boolean {
  const rec = readRedRevertRecord(d.stateDir)
  if (rec?.outcome !== 'REVERTED') return true
  const owes = (t: RevertedTicket) => t.kind === 'owed'
  if (![rec, ...rec.joined].some(r => owes(r.ticket))) return true
  const settle = (t: RevertedTicket) => (t.kind === 'owed' ? reopenTicket(d, t, rec.landedSha) : t)
  const joined = rec.joined.map(j => ({ ...j, ticket: settle(j.ticket) }))
  const next = { ...rec, ticket: settle(rec.ticket), joined }
  writeRedRevertRecord(d.stateDir, next)
  return ![next, ...joined].some(r => owes(r.ticket))
}

/**
 * The lock's red sha is history: a lock can outlive a CI heal. Re-probe the failing tests on the head the revert would
 * be built on (the bisect already confirmed `red` itself in this attempt). Green -> RED_REVERT_SKIPPED + head_healed
 * (no revert onto a green main; the lock owes its proof there). Ambiguous / inconclusive -> fail closed.
 */
async function requireHeadStillRed(
  d: RedRevertDeps,
  head: string,
  red: string,
  files: readonly string[],
  culprit: string,
): Promise<void> {
  if (head === red) return
  const p = await probe(d, head, files)
  if (p.kind === 'green') {
    d.log(`RED_REVERT_SKIPPED reason=head_healed head=${head}`)
    throw new FailClosed(
      'head_healed',
      `${d.base} head ${short(head)} passes ${files.join(',')} (red at ${short(red)}): no revert`,
      culprit,
    )
  }
  checkProbe(p, 'red', 'ambiguous', head) // ambiguous / inconclusive: fail closed
}

/** `<base>`'s head for the ledger ('' when git cannot say: then only the lock's own content bounds the search). */
function baseHeadOf(d: RedRevertDeps): string {
  try {
    return resolveSha(d.repo, `refs/heads/${d.base}`) ?? ''
  } catch (err) {
    d.log(`RED_REVERT_HEAD_UNREAD ${(err as Error).message}`)
    return ''
  }
}

type Reverted = Extract<RedRevertRecord, { readonly outcome: 'REVERTED' }>

interface BuiltRevert {
  readonly culprit: string
  readonly tests: readonly string[]
  readonly branch: string
  readonly sha: string
  readonly ticket: QueueTicket
  readonly why: string
}

/** Find the one culprit of `want.tests` and build its revert on `under` (null: the first one, on the current head). */
async function buildCulpritRevert(
  d: RedRevertDeps,
  source: string,
  green: string,
  want: { readonly red: string; readonly tests: readonly string[] },
  under: BuiltRevert | null,
): Promise<BuiltRevert> {
  const { red, tests } = want
  const landing = await bisectCulprit(d, green, red, tests)
  const culprit = landing.post
  if (landing.kind === 'direct') {
    const subject = mustGit(d.repo, ['log', '-1', '--format=%s', culprit])
    throw new FailClosed(
      'direct_commit_culprit',
      `first-parent commit ${short(culprit)} "${subject}" maps to no landed ticket; fix forward or revert it by hand`,
      culprit,
    )
  }
  d.log(
    `RED_REVERT_CULPRIT sha=${short(culprit)} kind=${landing.kind} pre=${short(landing.pre)} ` +
      `ticket=${landing.ticket.branch}`,
  )
  const head = mustGit(d.repo, ['rev-parse', '--verify', `refs/heads/${d.base}^{commit}`])
  await requireHeadStillRed(d, head, red, tests, culprit)
  const changed = changedPathsOf(mustGit(d.repo, changedPathsArgv(landing.pre, culprit)))
  const kernel = kernelFiles(d, [culprit, head], changed)
  if (kernel.length)
    throw new FailClosed('kernel_culprit', `kernel-lane files: ${kernel.join(',')}`, culprit)
  const why = `main-red.lock ${source}@${short(red)}; failing tests ${tests.join(',')}`
  const { branch, sha } = buildRevert(d, landing, under?.sha ?? head, why)
  d.log(`RED_REVERT_LANDING branch=${branch} sha=${short(sha)} culprit=${short(culprit)}`)
  return { culprit, tests, branch, sha, ticket: landing.ticket, why }
}

/** Gate and land `rev` (a stacked one carries the reverts under it). */
async function landBuilt(d: RedRevertDeps, lockToken: string, rev: BuiltRevert) {
  // An unlanded revert branch an infra retry will rebuild is dropped (only at our sha), never a revert_branch_exists.
  const dropRevert = () =>
    mustGit(d.repo, ['update-ref', '-d', `refs/heads/${rev.branch}`, rev.sha])
  let landed: Awaited<ReturnType<typeof landRevertBranch>>
  try {
    landed = await landRevertBranch({ ...d, lockToken, branch: rev.branch, sha: rev.sha })
  } catch (err) {
    if (err instanceof FailClosed) throw err
    // The gate child never gave a verdict (merge-batch spawn_error): a fault, retried after the backoff.
    dropRevert()
    throw new FailClosed('fault', (err as Error).message, rev.culprit)
  }
  if (landed.kind === 'failed') {
    if (landed.reason === 'land_deadline') dropRevert()
    throw new FailClosed(landed.reason, landed.detail, rev.culprit)
  }
  return landed
}

/**
 * The reds a revert gate that ended MAIN_RED ran into, as merge-batch just stamped them on our lock: tests only, none that
 * `reverts` was meant to cure. Null: anything else, which is a verdict on the revert.
 */
function redsOfOthers(
  d: RedRevertDeps,
  lockToken: string,
  reverts: readonly BuiltRevert[],
): { readonly red: string; readonly tests: readonly string[] } | null {
  const onDisk = readRedLock(d.lockFile)
  if (onDisk?.token !== lockToken) return null
  const { sha = '', failedTests, failedJobs } = parseRedLock(onDisk.text)
  const tests = redTestsOf(failedTests)
  const cured = reverts.flatMap(r => r.tests)
  return failedJobs.length || !tests.length || tests.some(t => cured.includes(t))
    ? null
    : { red: sha, tests }
}

/**
 * Revert the lock's culprit. When its gate fails only on reds other landings broke (MAIN_RED), neither revert can pass a
 * gate alone: the culprit of those is searched the same way and its revert stacked on this one, and that branch is gated
 * again as a whole. Nothing lands before one gate passes on all of it. Each round takes tests no earlier round took and
 * another culprit, and never a red set already settled on this head (`base.settled`), so it ends.
 */
async function revertCulprits(
  d: RedRevertDeps,
  base: RecordBase,
  lockToken: string,
  searched: string[],
): Promise<Reverted> {
  if (!REVERTIBLE_SOURCES.includes(base.source))
    throw new FailClosed(
      'unsupported_source',
      `source=${base.source || '(none)'} (revertible: ${REVERTIBLE_SOURCES.join('|')})`,
    )
  if (!base.tests.length)
    throw new FailClosed('no_failing_tests', 'lock names no failing test files')
  const red = SHA_RE.test(base.redSha) ? resolveSha(d.repo, base.redSha) : null
  if (!red) throw new FailClosed('unknown_red_sha', `sha=${base.redSha || '(none)'}`)
  const green = d.greenBound()
  if (!green || !resolveSha(d.repo, green))
    throw new FailClosed('no_green_bound', `last green=${green ?? '(none)'}`)
  const reverts: BuiltRevert[] = []
  let want: ReturnType<typeof redsOfOthers> = { red, tests: base.tests }
  for (;;) {
    const rev = await buildCulpritRevert(d, base.source, green, want, reverts.at(-1) ?? null)
    reverts.push(rev)
    const landed = await landBuilt(d, lockToken, rev)
    if (landed.kind === 'landed') return revertedRecord(d, base, reverts, landed.landedSha)
    want = redsOfOthers(d, lockToken, reverts)
    if (!want || base.settled.includes(redSetOf(want.tests)) || d.landingWait.signal.aborted)
      throw new FailClosed('land_failed', landed.detail, rev.culprit)
    searched.push(redSetOf(want.tests))
    d.log(`RED_REVERT_JOINS branch=${rev.branch} other_reds=${want.tests.join(',')}`)
  }
}

/** The landed branch's record: its last revert, the ones under it as `joined`, every culprit's ticket re-opened. */
function revertedRecord(
  d: RedRevertDeps,
  base: RecordBase,
  reverts: readonly BuiltRevert[],
  landedSha: string,
): Reverted {
  const settle = ({ culprit, sha: revertSha, why, ticket: { branch, sha } }: BuiltRevert) => {
    const reason =
      `${REVERTED_RED_STATUS}: landing ${short(culprit)} reverted by ${revertSha} on ${d.base} (${why}); ` +
      `re-land with new commits that re-apply it (git revert ${revertSha}) plus the fix`
    const ticket = reopenTicket(d, { kind: 'owed', branch, sha, reason }, landedSha)
    return { culprit, revertSha, ticket }
  }
  const last = reverts.at(-1) as BuiltRevert
  const joined = reverts.slice(0, -1).map(settle)
  return {
    ...base,
    outcome: 'REVERTED',
    ...settle(last),
    revertBranch: last.branch,
    landedSha,
    joined,
  }
}

/**
 * The red-revert lane of one red-lock wake: the lock's one revert attempt when it still has it (its record; null: none),
 * then the proof the lock owes if it is still there, whatever the attempt ended as (a throw included).
 */
export async function attemptRedRevert(d: RedRevertDeps): Promise<RedRevertRecord | null> {
  try {
    return await revertOnce(d)
  } finally {
    await proveOwedRedLock(d, 'judged')
  }
}

/**
 * One red-revert attempt for the current `main-red.lock` (null: no lock, already attempted, or the consumer flock
 * is busy). Holds the consumer flock for the whole bisect + landing so no train cycle races it.
 */
async function revertOnce(d: RedRevertDeps): Promise<RedRevertRecord | null> {
  const onDisk = readRedLock(d.lockFile)
  if (!onDisk) return null
  const lock = parseRedLock(onDisk.text)
  const source = lock.source ?? ''
  const redSha = lock.sha ?? ''
  const tests = redTestsOf(lock.failedTests)
  const lockKey = createHash('sha256')
    .update(`${onDisk.token}\n${source}\n${redSha}\n${tests.join(',')}`)
    .digest('hex')
    .slice(0, 16)
  if (!settleOwedReopen(d)) return null // its queue is not writable: neither would this attempt's be
  const prev = readRedRevertRecord(d.stateDir)
  const head = baseHeadOf(d)
  const lockId = onDisk.token
  if (!searchDue(prev, { lockKey, lockId, head, tests }, d.now())) return null
  const flock = d.acquireLock()
  if (!flock) {
    d.log('RED_REVERT_DEFERRED consumer flock busy; retried on the next wake')
    return null
  }
  const searched = [redSetOf(tests)] // grows with what the attempt's own gates turn up
  const base: RecordBase = {
    schema: RED_REVERT_RECORD_SCHEMA,
    lockKey,
    lockId,
    source,
    redSha,
    tests,
    at: d.now(),
    ...{ head, searched, settled: settledOn(prev, { lockId, head }) },
  }
  d.log(
    `RED_REVERT_START lock=${source || '-'}@${short(redSha) || '-'} tests=${tests.join(',') || '-'}`,
  )
  let rec: RedRevertRecord
  try {
    rec = await revertCulprits(d, base, lockId, searched)
    d.log(
      `RED_REVERT_REVERTED culprit=${[...rec.joined, rec].map(r => short(r.culprit)).join('+')} revert=${rec.revertBranch} landed=${short(rec.landedSha)}`,
    )
  } catch (err) {
    // Only a FailClosed is a verdict; any other throw is a fault (no verdict on the lock).
    const fc = err instanceof FailClosed ? err : new FailClosed('fault', (err as Error).message)
    // The stop signal killed a probe / the gate: whatever surfaced is no verdict on this lock (QA f25ef5ceb); an
    // infra fault (node lost, landing deadline, spawn fault) is retried after a backoff (merge-train-red-revert-record.mts).
    rec = failedRecord(base, fc, d.landingWait.signal.aborted, prev, d.now())
    const then =
      rec.outcome === 'INTERRUPTED'
        ? '(stop signal: retried on the next wake)'
        : rec.outcome === 'INFRA_RETRY'
          ? `attempt=${rec.attempt} (infra fault: retried at ${rec.retryAt})`
          : '(no revert; the lock stays until all it names passes on the current head)'
    d.log(`RED_REVERT_${rec.outcome} reason=${fc.reason} detail=${fc.detail} ${then}`)
  } finally {
    flock.release()
  }
  writeRedRevertRecord(d.stateDir, rec)
  return rec
}

/**
 * The bisect probes' base re-run, placed exactly like merge-batch.mjs's: pool node first (solo fan-out picker, next
 * node on exit 75), then the local worktree re-run, which never spawns when the registry disables `local`.
 * `--remote-gate local` picks no node. Re-run evidence is not recorded: gate-worker-health only flushes runs that include a gate.
 */
async function placedBaseRerun(
  opts: { readonly remoteGate: TrainRemoteGate },
  io: { readonly log: (line: string) => void },
): Promise<RerunOnBase> {
  // pool-scheduler.mjs ships no typings; merge-batch-default-gate probes the pool: both load only for production deps.
  const { runRemoteJob } = (await import(sibling('../pool-scheduler.mjs'))) as {
    runRemoteJob: RunRemoteJob
  }
  const { defaultSoloFanoutHosts } = await import('./merge-batch-default-gate.mts')
  return makeRemoteRerunOnBase({
    pickHosts: opts.remoteGate === 'local' ? async () => null : defaultSoloFanoutHosts,
    runRemoteJob,
    local: rerunTestsOnBase,
    // `tracked` throws FailClosed on a git fault (git_exit / inconclusive): never "absent on base".
    probe: (repo, sha, files) => conclusive(files.filter(f => tracked(repo, sha, f))),
    say: io.log,
    observe: () => {},
  })
}

/**
 * Production `clearProvenLock` of both red lanes. A stopping daemon keeps the lock, which still owes the proof (minutes
 * of test re-runs) at the next consumer's red-lock wake.
 */
export function provenLockClear(
  opts: { readonly repo: string; readonly remoteGate: TrainRemoteGate },
  io: {
    readonly lockFile: string
    readonly log: (line: string) => void
    readonly abortSignal: AbortSignal
  },
): ClearProvenLock {
  const now = () => new Date().toISOString()
  return async (owns, sha) => {
    const { lockFile, log: say } = io
    if (io.abortSignal.aborted) {
      say(`RED_LOCK_KEPT sha=${sha.slice(0, 12)} reason=stopped before its proof`)
      return false
    }
    const rerunOnBase = await placedBaseRerun(opts, io)
    const { repo } = opts
    const proof = { repo, lockFile, rerunOnBase, rerunChecksOnBase, say, now }
    return clearProvenRedLock(proof, sha, owns)
  }
}

/**
 * Production deps: ci-auto-heal `lastGreen`, the placed base re-run (`placedBaseRerun`), and the lock-waiving gate child
 * (merge-train-red-revert-landing.mts `runWaivingMergeBatch`): `io.abortSignal` (the daemon's second-signal abort)
 * SIGTERMs the gate's whole group, exactly like a consume cycle.
 */
export async function defaultRedRevertDeps(
  opts: {
    readonly repo: string
    readonly base: string
    readonly remoteGate: TrainRemoteGate
    readonly push: boolean
  },
  io: {
    readonly lockFile: string
    readonly stateDir: string
    readonly queueFile: string
    readonly env: Env
    readonly acquireLock: () => { release(): void } | null
    readonly log: (line: string) => void
    readonly abortSignal: AbortSignal
  },
): Promise<RedRevertDeps> {
  const { resolvePaths } = await import('./ci-heal-args.mts')
  const greenBound = () => {
    const last = loadState(resolvePaths(io.env)).lastGreen as { sha?: unknown } | null
    return typeof last?.sha === 'string' && SHA_RE.test(last.sha) ? last.sha : null
  }
  const runMergeBatch = async (
    branch: string,
    sha: string,
    lockToken: string,
  ): Promise<LandingRow> => {
    // The revert branch is built here, never ticketed: no queue claim to re-read before its publish.
    const io2 = { ...opts, trainQueueFile: null, env: io.env, abortSignal: io.abortSignal }
    const g = await runWaivingMergeBatch(io2, branch, sha, lockToken)
    if (g.kind === 'reported')
      return {
        ...{ verdict: 'reported', status: g.row.status, sha: g.row.sha, note: g.row.note ?? '' },
        fault: rowFault(g.row, io.stateDir),
      }
    return { verdict: 'unreported', status: g.status, sha: '', note: '', fault: null }
  }
  return {
    repo: opts.repo,
    base: opts.base,
    push: resolveBatchPush(opts.push, io.env), // as the merge-batch child resolves it
    lockFile: io.lockFile,
    stateDir: io.stateDir,
    queueFile: io.queueFile,
    acquireLock: io.acquireLock,
    log: io.log,
    greenBound,
    rerunOnBase: await placedBaseRerun(opts, io),
    runMergeBatch,
    clearProvenLock: provenLockClear(opts, io),
    landingWait: {
      budgetMs: mergeLockWaitSec(io.env) * 1000,
      pollMs: TRANSIENT_RECHECK_POLL_MS,
      nowMs: Date.now,
      sleep: ms => abortableSleep(ms, io.abortSignal),
      signal: io.abortSignal,
    },
    now: () => new Date().toISOString(),
  }
}
