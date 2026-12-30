/**
 * kovo-dispatch queue mode (THROUGHPUT-WAVE3 C): `--after-branch <branch>` / `--wait-leases` / per-job
 * `"afterBranches"` let a downstream dispatch be issued ONCE and park on disk/git state (zero LLM tokens) until
 *   1. every after-branch landed on a trusted mainline ref (`refs/heads/main` / `refs/remotes/origin/main`, refreshed by
 *      one `git fetch origin main --quiet` shared by every waiting dispatcher: shared-main-fetch.mts) per the ONE landed-on-main primitive (landed-on-main.mts: own
 *      commits past the fork point AND reachable from main, or a merge-train MERGED record for this branch + tip). An
 *      unstarted branch (ref absent, or freshly cut with no own commits) keeps waiting (fail closed); stream names are
 *      reused (QA 05f8bdf44), so a landing counts only if its tip was committed at/after the dispatcher registered the
 *      wait (`registeredAt`) or is a tip this waiter itself saw off main (an older landed tip is a past use of the
 *      name: the dispatch keeps waiting for the new one); a stream still
 *      in flight is never landed: one pending/active in a live `--dag` run (never the waiting node itself: a
 *      re-dispatch of S waiting `afterBranches: [S]` is not its own predecessor), or one whose dispatch claim
 *      (`<state>/repair-claims/<stream>.lock`, taken by EVERY implement dispatch before wt-new.sh cuts the branch,
 *      single-job included) a live process holds. A `stale_tip` park on a quiet stream (no in-flight node, no live
 *      claim, no live re-dispatch of the stream parked in this queue: queue-parked-redispatch.mts) is reaped (`QUEUE_LOCK_REAPED reason=stale_tip`) when the stream's recorded claim holder is dead, or
 *      after STALE_TIP_REAP_AFTER_SEC with no holder record; a live recorded holder is respected
 *      (queue-stale-tip-reap.mts);
 *   2. under `--wait-leases`, no OTHER live (alive-PID) `--dag` run holds an active node whose lease overlaps the
 *      requested files where exactly one side is `exclusive` (two exclusive sides: the go-claim of 3 orders them;
 *      OPTIMISTIC-GIT-CONCURRENCY: a plain overlap only logs SOFT_LEASE_OVERLAP_HINT and never parks). Dead-PID run
 *      descriptors are pruned on sight;
 *   3. the wait then takes / checks an atomic go-claim (kovo-dispatch-queue-claim.mts): dispatch-wide waits publish
 *      a stream claim held until exit; an `exclusive` DAG node publishes a per-node claim released the instant the node
 *      terminates (`nodeExclusiveWaiter`); a non-exclusive leased node only checks for a colliding exclusive claim.
 * A MISSING after-branch (no local / `origin` ref for any candidate name, not landed) with zero live presence (no
 * in-flight `--dag` node, no stream claim, no parked re-dispatch, no live back-pressure park, no live merge-train
 * ticket) and still absent from
 * `git ls-remote origin` after MISSING_AFTER_BRANCH_GRACE_MS (sibling startup races) fails fast
 * (`DEADLOCK_MISSING_AFTER_BRANCH`: a renamed or never-dispatched producer) instead of parking for the whole budget.
 * One `QUEUE_WAIT` line when it starts blocking, one `QUEUE_READY waited_s=<n>` on release; `maxWaitSec` elapsing fails
 * closed (`QUEUE_WAIT_TIMEOUT`, exit QUEUE_WAIT_TIMEOUT_EXIT_CODE).
 * A park sleeps until a landing, a main ref move or a finished DAG node (path-wake.mts), with the jittered poll behind it;
 * an after-branch is judged again only when a ref it reads moved (landing-judge-memo.mts): an idle poll spawns nothing.
 *
 * The run descriptors are read through kovo-dispatch-dag-inbox.mts, loaded lazily: that module top-level-awaits
 * kovo-dispatch-dag.mjs, which imports this one (a static edge would deadlock module evaluation).
 */
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'
import { foldInfraVerdict } from './merge-infra-verdict.mts'
import { legacyPidOnlyAlive, type OwnerAlive, ownerAlive, sameOwner } from './boot-safe-lock.mts'
import { type LiveRun, type LiveRunNode, scanLiveDagRuns } from './dag-run-dir-reap.mts'
import {
  type GitRun,
  type LandedOnMain,
  type LandingRecord,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
  trainQueueFile,
} from './landed-on-main.mts'
import {
  heldQueueClaimRelease,
  type QueueReservation,
  queueClaimBlocker,
  tryQueueClaim,
} from './kovo-dispatch-queue-claim.mts'
import {
  type StaleTipHolder,
  staleTipReapLine,
  staleTipReapVerdict,
} from './queue-stale-tip-reap.mts'
import {
  heldParkedRelease,
  parkedRedispatchPid,
  registerParkedRedispatch,
} from './queue-parked-redispatch.mts'
import { join } from 'node:path'
import { DRAINER_WAKE_STAMP } from './drainer-wake.mts'
import { resolveKovoStateDir, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import {
  createLandingMemo,
  gitCommonDir,
  type LandingMemo,
  NO_LANDING_MEMO,
} from './landing-judge-memo.mts'
import { mainLandingPathsIn } from './main-landing-bus.mts'
import { JITTER_FLOOR, jittered, openPathWake, type PathWake } from './path-wake.mts'
import { fetchMainAlone, refreshMain } from './shared-main-fetch.mts'

const { leaseGlobsOverlap } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as { leaseGlobsOverlap(a: string, b: string): boolean }

/** Default poll period (the re-check behind the wake): one readdir + a few stats, $0. */
export const QUEUE_POLL_MS = 15_000
/** Operator wall-clock budget before the queue fails closed (2h default, `--queue-max-wait-sec`). */
export const QUEUE_WAIT_BUDGET_SEC = 7200
/**
 * Sibling-startup grace before a MISSING after-branch with zero live presence fails fast (DEADLOCK_MISSING_AFTER_BRANCH):
 * long enough for a sibling dispatcher to take its stream claim / cut its branch, never hours of parking.
 */
const MISSING_AFTER_BRANCH_GRACE_MS = 60_000
/** EX_TEMPFAIL: the preconditions never cleared within the wait ceiling. */
export const QUEUE_WAIT_TIMEOUT_EXIT_CODE = 75
const BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/
const BUSY = new Set(['pending', 'active'])
const PRE = '[kovo-dispatch]'
const DISPATCH_CLAIM_KEY = 'dispatch'

type UsageErrorCtor = new (message: string) => Error
type Env = Readonly<Record<string, string | undefined>>
export type { GitRun } from './landed-on-main.mts'
type IsPidAlive = OwnerAlive
const errText = (err: unknown) => String((err as Error)?.message ?? err)

/** `--after-branch` values / DAG `afterBranches`: comma-split, trimmed, unique, git-ref-safe names. */
export function parseAfterBranches(
  raw: unknown,
  where: string,
  UsageError: UsageErrorCtor,
): string[] {
  const items = Array.isArray(raw) ? raw : [raw]
  if (!items.length || items.some(v => typeof v !== 'string'))
    throw new UsageError(`${where}: afterBranches must be a non-empty list of branch names`)
  const names = (items as string[]).flatMap(v => v.split(',')).map(v => v.trim())
  const bad = names.find(n => !BRANCH_RE.test(n) || n.includes('..') || n.endsWith('/'))
  if (bad !== undefined || !names.length)
    throw new UsageError(`${where}: invalid branch name ${JSON.stringify(bad ?? '')}`)
  return [...new Set(names)]
}

/** `agents/<stream>` and a bare `<stream>` name the same dispatch branch (also velocity-watchdog straggler edges). */
export const branchCandidates = (name: string): readonly string[] =>
  name.startsWith(STREAM_BRANCH_PREFIX) ? [name] : [name, `${STREAM_BRANCH_PREFIX}${name}`]

/** One `--after-branch` verdict: the landed-on-main primitive's answer for the ref that names this branch. */
export type BranchQueueLanding = LandedOnMain & { readonly branch: string }

/** Per-wait memory: candidate branch -> a tip this waiter saw NOT on main (own commits proven at that moment). */
export type WitnessedTips = Map<string, string>

/**
 * Whether `branchName` (exact ref or `agents/<name>`) landed on a trusted mainline ref (no fetch; see header). One
 * primitive (landed-on-main.mts): a landed candidate wins; otherwise the first candidate with a ref, else `missing`.
 */
export function isBranchLandedOnMain(
  branchName: string,
  ctx: {
    git: GitRun
    landingRecords: readonly LandingRecord[]
    witnessed: WitnessedTips
    /** ISO-8601 instant the wait was registered: the freshness anchor (see header). */
    registeredAt: string
    memo: LandingMemo
  },
): BranchQueueLanding {
  let first: BranchQueueLanding | null = null
  for (const branch of branchCandidates(branchName)) {
    const tipRefs = [`refs/heads/${branch}`, `refs/remotes/origin/${branch}`]
    const landingRecords = ctx.landingRecords.filter(r => r.branch === branch)
    const witnessedTip = ctx.witnessed.get(branch) ?? null
    const inputs = JSON.stringify([landingRecords, witnessedTip, ctx.registeredAt])
    const v = ctx.memo.judge(branch, [...tipRefs, ...TRUSTED_MAINLINE_REFS], inputs, () =>
      landedOnMain(
        {
          branch,
          tipRefs,
          mainRefs: TRUSTED_MAINLINE_REFS,
          landingRecords,
          witnessedTip,
          freshness: { kind: 'committed-since', since: ctx.registeredAt },
        },
        ctx.git,
      ),
    )
    if (v.kind === 'pending' && v.reason === 'not_on_main') ctx.witnessed.set(branch, v.tip)
    if (v.kind === 'landed') return { ...v, branch }
    if (v.kind === 'main_absent') return { ...v, branch } // nothing to judge against: fail closed
    if (v.kind !== 'missing') first ??= { ...v, branch }
  }
  return first ?? { kind: 'missing', branch: branchName }
}

const landingWhy = (l: BranchQueueLanding) => (l.kind === 'pending' ? l.reason : l.kind)

/**
 * Live presence of an after-branch whose ref is absent (local + `origin` tracking ref) beyond the in-flight / claim
 * probes the poll already ran: a parked re-dispatch of the stream, or a merge-train ticket for any candidate name that
 * is neither failed nor landed, or a live merge-train back-pressure park of the stream (pre-claim). An unreadable
 * train queue or pressure ledger proves nothing: it counts as present (keep waiting).
 */
async function missingBranchPresence(
  branchName: string,
  stream: string,
  o: {
    stateDir: string
    env: Env
    selfPid: number
    isPidAlive: IsPidAlive
    onUndecodable: (f: string, w: string) => void
  },
): Promise<string | null> {
  const queued = parkedRedispatchPid(o.stateDir, stream, o)
  if (queued !== null) return `queued-redispatch:pid=${queued}`
  // A dispatch parked by merge-train back-pressure has no claim, branch or ticket yet (it parks before claiming).
  const { liveParkOwner } = await import('./merge-train-pressure.mts')
  try {
    const parked = liveParkOwner(stream, { ...o.env }, o.isPidAlive)
    if (parked !== null) return `pressure-park:pid=${parked}`
  } catch (err) {
    return `pressure-ledger-unreadable:${JSON.stringify(errText(err))}`
  }
  const { queuePath, readQueue } = (await import(
    new URL('./merge-train-queue-store.mts', import.meta.url).href
  )) as {
    queuePath(env: Env): string
    readQueue(file: string): { entries: readonly { branch?: string; state?: string }[] }
  }
  const names = new Set(branchCandidates(branchName))
  try {
    const { entries } = readQueue(queuePath({ ...o.env }))
    const live = entries.find(
      e => names.has(e.branch ?? '') && e.state !== 'failed' && e.state !== 'landed',
    )
    return live ? `merge-train:${live.state ?? 'queued'}` : null
  } catch (err) {
    return `merge-train-unreadable:${JSON.stringify(errText(err))}`
  }
}

/** Whether `origin` advertises any candidate ref of `branchName`: `null` when undecidable (keep waiting). */
function remoteHasBranch(branchName: string, git: GitRun): boolean | null {
  const refs = branchCandidates(branchName).map(b => `refs/heads/${b}`)
  const r = git(['ls-remote', '--heads', 'origin', ...refs])
  if (r.status !== 0) return null
  return r.stdout.trim() !== ''
}

async function defaultLandingRecords(): Promise<readonly LandingRecord[]> {
  return readTrainLandingRecords(await trainQueueFile(process.env))
}

/**
 * Owner pid of the stream's live dispatch claim, or null when no process holds it. The same read-only `/proc/locks`
 * probe as the repair-claim waiter (`repairOwnerDone` -> `flockHeld`): never takes or releases the claim (a real
 * repair claiming with wait=0 is never refused by a waiter's probe), never records a holder, never creates a claim
 * file. An unreadable lock table is reported as held by an unknown owner (fail closed: keep waiting).
 * Loaded lazily for the same module-evaluation reason as the run descriptors (see header).
 */
async function streamClaimOwner(stream: string, env: Env): Promise<string | null> {
  const { flockHeld, repairClaimOwner, repairClaimPath } =
    await import('./kovo-dispatch-repair-claim.mts')
  const path = repairClaimPath(stream, { ...env })
  return foldInfraVerdict(flockHeld(path), {
    conclusive: (busy: boolean): string | null => (busy ? repairClaimOwner(path) : null),
    inconclusive: (_fault, detail): string | null => `unknown(${detail})`,
  })
}

/**
 * The stream claim's last recorded holder, judged alive / dead (the stale_tip reap input) by its boot-safe owner
 * identity (a live PID reused by another process / another boot is dead); a legacy pid-only record keeps the legacy
 * PID probe (fail closed: a reused PID reads alive).
 */
export async function staleTipHolder(
  stream: string,
  env: Env,
  isPidAlive: IsPidAlive,
): Promise<StaleTipHolder> {
  const { repairClaimLastHolder } = await import('./kovo-dispatch-repair-claim.mts')
  const rec = repairClaimLastHolder(stream, { ...env })
  if (rec.kind === 'unrecorded') return { kind: 'unrecorded' }
  const { pid } = rec
  const live =
    rec.kind === 'pid-only'
      ? legacyPidOnlyAlive(pid)
      : isPidAlive(pid, rec.owner) && sameOwner(pid, rec.owner)
  return live ? { kind: 'alive', pid } : { kind: 'dead', pid }
}

/** The waiter: its pid and, for a per-node wait, its own DAG node (null for a dispatch-wide wait). */
interface QueueWaiter {
  readonly pid: number
  readonly nodeId: string | null
}

/**
 * The ONE self-exclusion both live-run scans share: the waiter's own `--dag` run orders itself. The lease scan skips
 * the whole own run (its leaseWait edges order it); the after-branch busy scan skips only the waiter's own node, so an
 * in-DAG `afterBranches` sibling of that run still counts as in flight.
 */
const isOwnRun = (run: LiveRun, selfPid: number) => run.pid === selfPid
const isOwnNode = (run: LiveRun, node: LiveRunNode, self: QueueWaiter) =>
  isOwnRun(run, self.pid) && node.id === self.nodeId

/** The first live run with a pending/active node of `stream` other than the waiter's own node. */
const inFlightRun = (runs: readonly LiveRun[], stream: string, self: QueueWaiter) =>
  runs.find(r =>
    r.nodes.some(n => n.stream === stream && BUSY.has(n.status) && !isOwnNode(r, n, self)),
  )

/** Live work producing `stream` right now, judged from host facts only (never a ledger record). */
export type StreamLiveWork =
  | { readonly kind: 'in-flight'; readonly runId: string }
  | { readonly kind: 'claim-held'; readonly pid: string }
  | { readonly kind: 'queued-redispatch'; readonly pid: number }
  | { readonly kind: 'none' }

/**
 * The after-branch wait's own liveness probes for one stream, in one call: a pending/active node in a live `--dag`
 * run (never the waiter's own node), a live holder of the stream dispatch claim, or a live re-dispatch of the stream
 * parked in this queue (pre-claim). The `--after-branch` producer verdict judges these before any ledger record.
 */
export async function streamLiveWork(
  stream: string,
  o: {
    readonly stateDir: string
    readonly env: Env
    readonly nodeId: string | null
    readonly onUndecodable: (file: string, why: string) => void
  },
): Promise<StreamLiveWork> {
  const self: QueueWaiter = { pid: process.pid, nodeId: o.nodeId }
  const busy = inFlightRun(scanLiveDagRuns(o.stateDir, ownerAlive).runs, stream, self)
  if (busy) return { kind: 'in-flight', runId: busy.runId }
  const owner = await streamClaimOwner(stream, o.env)
  if (owner !== null) return { kind: 'claim-held', pid: owner }
  const deps = { selfPid: process.pid, isPidAlive: ownerAlive, onUndecodable: o.onUndecodable }
  const queued = parkedRedispatchPid(o.stateDir, stream, deps)
  return queued === null ? { kind: 'none' } : { kind: 'queued-redispatch', pid: queued }
}

export interface ActiveLeaseConflict {
  runId: string
  pid: number
  stream: string
  overlappingFiles: string[]
}

/** Who the overlap check runs for: its files, whether it is exclusive, and its own pid (own run is skipped). */
export interface LeaseRequest {
  readonly files: readonly string[]
  readonly exclusive: boolean
  readonly selfPid: number
}

/**
 * Active nodes of OTHER live runs whose lease overlaps the request: `blocking` when one side is exclusive, else a
 * soft `hint` (OPTIMISTIC-GIT-CONCURRENCY). Pending nodes never block: once they start they see the exclusive claim.
 * Two exclusive sides are ordered by their go-claims alone (tryQueueClaim, under one mutex): `active` also covers a
 * node still parked before its claim, which holds nothing, so judging it here made two parked nodes block each other.
 */
function leaseConflicts(runs: readonly LiveRun[], req: LeaseRequest) {
  const blocking: ActiveLeaseConflict[] = []
  const hints: ActiveLeaseConflict[] = []
  for (const run of runs) {
    if (isOwnRun(run, req.selfPid)) continue // intra-DAG order is the run's own leaseWait edges
    for (const n of run.nodes) {
      if (n.status !== 'active' || !n.lease) continue
      if (req.exclusive && n.exclusive) continue // the claim step decides
      const lease = n.lease
      const overlappingFiles = req.files.filter(f => lease.some(g => leaseGlobsOverlap(f, g)))
      if (!overlappingFiles.length) continue
      const c = { runId: run.runId, pid: run.pid, stream: n.stream ?? n.id, overlappingFiles }
      ;(req.exclusive || n.exclusive ? blocking : hints).push(c)
    }
  }
  return { blocking, hints }
}

/** Active nodes of other live (alive-PID) `--dag` runs whose lease overlaps the request with one exclusive side. */
export async function findConflictingActiveLeases(
  req: LeaseRequest,
  stateDir: string,
  isPidAlive: IsPidAlive = ownerAlive,
): Promise<ActiveLeaseConflict[]> {
  return leaseConflicts(scanLiveDagRuns(stateDir, isPidAlive).runs, req).blocking
}

/** The go-claim step once every other precondition cleared. */
export type QueueClaimStep =
  | { readonly kind: 'none' } // per-node afterBranches waits
  | { readonly kind: 'publish'; readonly reservation: QueueReservation }
  | { readonly kind: 'check'; readonly reservation: QueueReservation } // read-only: never published

export interface QueueWaitOptions {
  afterBranches: readonly string[]
  waitLeases: boolean
  requestedFiles: readonly string[]
  /** The requester's own exclusivity (a plain overlap never blocks a non-exclusive request). */
  exclusive: boolean
  stateDir: string
  repoDir: string
  pollMs: number
  maxWaitSec: number
  log: (line: string) => void
  /** ISO-8601 instant the dispatcher registered this wait: an after-branch tip committed earlier is a past landing. */
  registeredAt: string
  /** Grace a missing, presence-free after-branch gets before DEADLOCK_MISSING_AFTER_BRANCH (MISSING_AFTER_BRANCH_GRACE_MS). */
  missingGraceMs: number
  /** Resolves the dispatch-claim state dir (`KOVO_STATE_DIR`), as the dispatcher that claims the stream sees it. */
  env: Env
  /** The waiting DAG node (per-node waits): never in-flight work for itself; logged as ` id=<node>`. */
  nodeId?: string
  claim: QueueClaimStep
  isPidAlive?: IsPidAlive
  git?: GitRun
  /** Merge-train MERGED records; default: the train queue file (merge-train-queue-store.mts queuePath()). */
  landingRecords?: () => Promise<readonly LandingRecord[]>
  pid?: number
  now?: () => number
  signal?: AbortSignal
}

export type QueueWaitResult =
  | { ok: true; waitedSec: number; release: () => void }
  | {
      ok: false
      reason: 'timeout' | 'aborted' | 'deadlock-missing-after-branch'
      waitedSec: number
      pending: string
    }

/** The files whose change can end a park: our train's landings, the main refs, and a DAG node finishing somewhere. */
function wakeFiles(o: QueueWaitOptions): string[] {
  const env = { ...o.env }
  const common = gitCommonDir(o.repoDir)
  return [
    mainLandingPathsIn(resolveMergeTrainQueueDir(env)).logPath,
    join(resolveKovoStateDir(env), DRAINER_WAKE_STAMP),
    ...(common === null ? [] : TRUSTED_MAINLINE_REFS.map(ref => join(common, ref))),
  ]
}

/** Block until every after-branch landed and (under waitLeases) no live run holds an overlapping lease. */
export async function waitForQueuePreconditions(o: QueueWaitOptions): Promise<QueueWaitResult> {
  // Open before the first check, so a landing during a check still wakes.
  const wake = openPathWake(wakeFiles(o), (dir, why) =>
    o.log(`${PRE} QUEUE_WATCH_FAILED dir=${dir} error=${JSON.stringify(why)} (polling only)`),
  )
  try {
    return await parkUntilClear(o, wake)
  } finally {
    wake.close()
  }
}

async function parkUntilClear(o: QueueWaitOptions, wake: PathWake): Promise<QueueWaitResult> {
  const git = o.git ?? spawnGitRun(o.repoDir)
  // An injected git answers for a repo of its own: nothing it says is shared with, or read from, the real one.
  const real = o.git === undefined
  const memo = real ? createLandingMemo(o.repoDir) : NO_LANDING_MEMO
  const isPidAlive = o.isPidAlive ?? ownerAlive
  const now = o.now ?? Date.now
  const label = o.nodeId === undefined ? '' : ` id=${o.nodeId}`
  const start = now()
  const seen = new Set<string>() // one-shot notices (prune / unreadable / fetch failure): never per poll
  const notice = (key: string, line: string) => {
    if (!seen.has(key)) (seen.add(key), o.log(line))
  }
  const waited = () => Math.round((now() - start) / 1000)
  const loadRecords = o.landingRecords ?? defaultLandingRecords
  const witnessed: WitnessedTips = new Map()
  // stale_tip reap state: branch -> first instant of its current quiet stretch (no in-flight / claim-held sighting)
  const quietSince = new Map<string, number>()
  const reaped = new Set<string>()
  // missing-branch deadlock state: branch -> first instant it was seen absent with zero live presence
  const missingSince = new Map<string, number>()
  const selfPid = o.pid ?? process.pid
  const self: QueueWaiter = { pid: selfPid, nodeId: o.nodeId ?? null }
  const onUndecodable = (file: string, why: string) =>
    notice(
      `p:${file}`,
      `${PRE} QUEUE_PARKED_ENTRY_UNDECODABLE${label} file=${file} reason=${JSON.stringify(why)}`,
    )
  let blocked = false
  for (;;) {
    const scan = scanLiveDagRuns(o.stateDir, isPidAlive)
    for (const p of scan.pruned) o.log(`${PRE} DAG_RUN_PRUNED run_id=${p.runId} reason=${p.reason}`)
    // An unreadable descriptor may hide an in-flight node or a held lease: busy (fail closed), never skipped.
    for (const u of scan.unreadable)
      notice(
        `u:${u.runId}`,
        `${PRE} QUEUE_SCAN_UNREADABLE_BUSY${label} run_id=${u.runId} reason=${JSON.stringify(u.why)}`,
      )
    const pending: string[] = scan.unreadable.map(u => `unreadable-run:${u.runId}`)
    const deadlocked: string[] = []
    let landingRecords: readonly LandingRecord[] = []
    if (o.afterBranches.length) {
      // As old as the shortest re-check: a lone waiter fetches on every poll, many share one.
      const maxAgeMs = o.pollMs * JITTER_FLOOR
      const fetch = real
        ? await refreshMain({ git, repoDir: o.repoDir, env: o.env, maxAgeMs })
        : fetchMainAlone(git)
      if (fetch.kind === 'failed')
        notice('fetch', `${PRE} QUEUE_FETCH_FAILED${label} ${JSON.stringify(fetch.detail)}`)
      // An unreadable record source is reported; it can only withhold a landing, never grant one.
      landingRecords = await loadRecords().catch((err: unknown) => {
        notice(
          'records',
          `${PRE} QUEUE_LANDING_RECORDS_UNREADABLE${label} ${JSON.stringify(errText(err))}`,
        )
        return []
      })
    }
    for (const b of o.afterBranches) {
      const stream = streamKeyOf(b)
      const busy = inFlightRun(scan.runs, stream, self)
      const owner = busy ? null : await streamClaimOwner(stream, o.env)
      // Judged on EVERY poll, in flight or not: the verdict records a tip seen off main (`witnessed`), the only proof
      // that a tip committed before `registeredAt` is this wait's landing (the claim stays held through the merge).
      // Fail closed: an unstarted (missing / no own commits) or unproven branch keeps the dispatch parked.
      const landing = isBranchLandedOnMain(b, {
        git,
        landingRecords,
        witnessed,
        registeredAt: o.registeredAt,
        memo,
      })
      if (busy || owner !== null) quietSince.delete(b)
      else if (!quietSince.has(b)) quietSince.set(b, now())
      // Any sighting (in flight, claim-held, or a ref present) ends the missing stretch: a later miss restarts the grace.
      if (busy || owner !== null || landing.kind !== 'missing') missingSince.delete(b)
      if (busy) pending.push(`branch:${b}(in-flight:${busy.runId})`)
      else if (owner !== null) pending.push(`branch:${b}(claim-held:pid=${owner})`)
      else if (landing.kind === 'pending' && landing.reason === 'stale_tip') {
        if (reaped.has(b)) continue
        // A re-dispatch of this stream parked in the queue (no claim yet) is live work: never reap past it.
        const queued = parkedRedispatchPid(o.stateDir, stream, {
          selfPid,
          isPidAlive,
          onUndecodable,
        })
        if (queued !== null) {
          quietSince.delete(b)
          pending.push(`branch:${b}(stale_tip:queued-redispatch:pid=${queued})`)
          continue
        }
        const holder = await staleTipHolder(stream, o.env, isPidAlive)
        const quietSec = Math.round((now() - (quietSince.get(b) ?? now())) / 1000)
        const verdict = staleTipReapVerdict(holder, quietSec)
        if (verdict.kind === 'hold') pending.push(`branch:${b}(stale_tip)`)
        else {
          reaped.add(b)
          const { basis } = verdict
          o.log(staleTipReapLine({ label, branch: b, tip: landing.tip, holder, basis, quietSec }))
        }
      } else if (landing.kind === 'missing') {
        // No local / origin-tracking ref: fail fast once the grace passed with zero live presence (renamed or never
        // dispatched producer); any presence, or an undecidable `origin` probe, keeps the normal wait.
        const deps = { stateDir: o.stateDir, env: o.env, selfPid, isPidAlive, onUndecodable }
        const presence = await missingBranchPresence(b, stream, deps)
        if (presence !== null) {
          missingSince.delete(b)
          pending.push(`branch:${b}(missing:${presence})`)
          continue
        }
        const since = missingSince.get(b) ?? now()
        missingSince.set(b, since)
        pending.push(`branch:${b}(missing)`)
        if (now() - since >= o.missingGraceMs && remoteHasBranch(b, git) === false)
          deadlocked.push(b)
      } else if (landing.kind !== 'landed') pending.push(`branch:${b}(${landingWhy(landing)})`)
    }
    if (deadlocked.length) {
      const graceSec = Math.round(o.missingGraceMs / 1000)
      for (const b of deadlocked)
        o.log(
          `${PRE} DEADLOCK_MISSING_AFTER_BRANCH${label} branch=${b} ` +
            `candidates=${branchCandidates(b).join(',')} grace_s=${graceSec} waited_s=${waited()} ` +
            '(not landed on main; no local/origin ref, no live dag node, no stream claim, ' +
            'no parked re-dispatch, no pressure park, no merge-train ticket: renamed or never dispatched?)',
        )
      const why = deadlocked.map(b => `branch:${b}(deadlock-missing)`).join(' ')
      return {
        ok: false,
        reason: 'deadlock-missing-after-branch',
        waitedSec: waited(),
        pending: why,
      }
    }
    if (o.waitLeases) {
      const req = { files: o.requestedFiles, exclusive: o.exclusive, selfPid }
      const { blocking, hints } = leaseConflicts(scan.runs, req)
      for (const c of blocking)
        pending.push(`lease:${c.runId}/${c.stream}(${c.overlappingFiles.join(',')})`)
      for (const c of hints) {
        const files = c.overlappingFiles.join(',')
        const line = `${PRE} SOFT_LEASE_OVERLAP_HINT${label} run_id=${c.runId} stream=${c.stream} files=${files}`
        notice(`h:${c.runId}/${c.stream}`, line)
      }
    }
    let release = () => {}
    if (!pending.length && o.claim.kind !== 'none') {
      const deps = { pid: selfPid, isPidAlive, overlap: leaseGlobsOverlap }
      const why = claimBlocker(o.stateDir, o.claim, deps)
      if (typeof why === 'string') pending.push(why)
      else release = why.release
    }
    if (!pending.length) {
      o.log(`${PRE} QUEUE_READY${label} waited_s=${waited()}`)
      return { ok: true, waitedSec: waited(), release }
    }
    const why = pending.join(' ')
    if (!blocked) {
      blocked = true
      o.log(`${PRE} QUEUE_WAIT${label} reason=${JSON.stringify(why)} max_wait_s=${o.maxWaitSec}`)
    }
    if (o.signal?.aborted)
      return { ok: false, reason: 'aborted', waitedSec: waited(), pending: why }
    const remainingMs = start + o.maxWaitSec * 1000 - now()
    if (remainingMs <= 0) {
      o.log(`${PRE} QUEUE_WAIT_TIMEOUT${label} waited_s=${waited()} pending=${JSON.stringify(why)}`)
      return { ok: false, reason: 'timeout', waitedSec: waited(), pending: why }
    }
    await wake.wait(Math.min(jittered(o.pollMs), remainingMs), o.signal)
  }
}

/** One go-claim step: the blocking reason, or the release of a published (or no-op for a checked) claim. */
function claimBlocker(
  stateDir: string,
  step: Exclude<QueueClaimStep, { kind: 'none' }>,
  deps: Parameters<typeof tryQueueClaim>[2],
): string | { release: () => void } {
  if (step.kind === 'check')
    return queueClaimBlocker(stateDir, step.reservation, deps) ?? { release: () => {} }
  const claim = tryQueueClaim(stateDir, step.reservation, deps)
  return claim.kind === 'blocked' ? claim.why : { release: claim.release }
}

/** Dispatcher options the queue reads (parseDispatchArgs fills them). */
interface QueueOpts {
  jobs?: { stream?: string }[]
  afterBranches?: string[]
  waitLeases?: boolean
  queuePollMs?: number
  queueMaxWaitSec?: number
  dag?: { lease?: string[] }[] | null
}
interface QueueCtx {
  repoDir: string
  stateDir: string
  say: (line: string) => void
}

/** Every lease glob a `--dag` declares (what `--wait-leases` must not collide with). */
const requestedLeaseFiles = (opts: QueueOpts) => [
  ...new Set((opts.dag ?? []).flatMap(n => n.lease ?? [])),
]

/** `--wait-leases` needs leases to compare: reject it up front when the dispatch declares none. */
export function queueFlagProblem(opts: QueueOpts): string | null {
  if (opts.waitLeases && !requestedLeaseFiles(opts).length)
    return '--wait-leases needs a --dag whose jobs declare "lease" globs'
  return null
}

const waitWith = (opts: QueueOpts, ctx: QueueCtx) => ({
  stateDir: ctx.stateDir,
  repoDir: ctx.repoDir,
  pollMs: opts.queuePollMs ?? QUEUE_POLL_MS,
  maxWaitSec: opts.queueMaxWaitSec ?? QUEUE_WAIT_BUDGET_SEC,
  missingGraceMs: MISSING_AFTER_BRANCH_GRACE_MS,
  log: ctx.say,
  env: process.env,
})

/**
 * Dispatch-wide gate (`--after-branch` / `--wait-leases`): 0 = go, else the fail-closed exit code. `signal` aborts the
 * park (the `--after-branch` producer fail-fast watch: kovo-dispatch-resume.mts `failFastDispatchQueue`).
 */
export async function awaitDispatchQueue(
  opts: QueueOpts,
  ctx: QueueCtx,
  signal: AbortSignal | null,
): Promise<number> {
  const afterBranches = opts.afterBranches ?? []
  const waitLeases = opts.waitLeases === true
  if (afterBranches.length === 0 && !waitLeases) return 0
  const requestedFiles = requestedLeaseFiles(opts)
  const streams = (opts.jobs ?? []).flatMap(j => (j.stream ? [j.stream] : []))
  let parked = { release: () => {} }
  try {
    // Until exit (like the go-claim): a waiter's stale_tip reap sees this queued re-dispatch of `streams`.
    const entry = { pid: process.pid, streams, waitsOn: afterBranches, parkedAt: Date.now() }
    parked = registerParkedRedispatch(ctx.stateDir, entry)
    process.once('exit', parked.release)
    const r = await waitForQueuePreconditions({
      ...waitWith(opts, ctx),
      registeredAt: new Date().toISOString(),
      signal: signal ?? undefined, // JS callers may omit it: an absent signal never aborts
      afterBranches,
      waitLeases,
      requestedFiles,
      exclusive: false, // exclusive DAG nodes claim per node (nodeExclusiveWaiter), never for the whole process
      claim: {
        kind: 'publish',
        reservation: {
          streams,
          files: requestedFiles,
          exclusive: false,
          key: DISPATCH_CLAIM_KEY,
        },
      },
    })
    if (!r.ok) {
      parked.release()
      return QUEUE_WAIT_TIMEOUT_EXIT_CODE
    }
    process.once('exit', r.release) // the go-claim lives exactly as long as this dispatcher
    return 0
  } catch (err) {
    parked.release()
    ctx.say(`${PRE} QUEUE_WAIT_FAILED ${errText(err)}`)
    return QUEUE_WAIT_TIMEOUT_EXIT_CODE
  }
}

/**
 * The dispatch-wide gate of a dispatcher that passed it and then started itself again (kovo-dispatch-code-restart.mts):
 * its claim files still stand under this pid, so it only takes over their release at exit. Judging the branches again
 * would read their landings as older than the wait (`stale_tip`).
 */
export function resumeDispatchQueue(stateDir: string): void {
  process.once('exit', heldQueueClaimRelease(stateDir, process.pid, DISPATCH_CLAIM_KEY))
  process.once('exit', heldParkedRelease(stateDir, process.pid))
}

/** Per-node waiter for DAG `afterBranches` (runDagDispatch `host.queueWait`), anchored at dispatcher registration. */
export function nodeQueueWaiter(opts: QueueOpts, ctx: QueueCtx) {
  const registeredAt = new Date().toISOString()
  return (afterBranches: readonly string[], at: { id: string; signal: AbortSignal }) =>
    waitForQueuePreconditions({
      ...waitWith(opts, ctx),
      registeredAt,
      afterBranches,
      waitLeases: false,
      requestedFiles: [],
      exclusive: false,
      claim: { kind: 'none' },
      nodeId: at.id,
      signal: at.signal,
    })
}

/** The DAG node shape the exclusive waiter reads. */
export interface ExclusiveWaitNode {
  readonly id: string
  readonly lease?: readonly string[]
  readonly exclusive?: boolean
  readonly job?: { readonly stream: string }
}

/**
 * Per-node exclusive gate (runDagDispatch `host.exclusiveWait`), run just before a leased job node starts. An
 * `exclusive` node parks until no other run's active non-exclusive node overlaps its lease and no colliding claim is
 * live, then publishes its per-node claim (`release` = the node's terminal transition). A non-exclusive leased node
 * only checks, silently unless blocked, that no live exclusive claim overlaps it.
 */
export function nodeExclusiveWaiter(opts: QueueOpts, ctx: QueueCtx) {
  const base = waitWith(opts, ctx)
  const registeredAt = new Date().toISOString()
  return async (node: ExclusiveWaitNode, signal: AbortSignal): Promise<QueueWaitResult> => {
    const lease = node.lease ?? []
    const exclusive = node.exclusive === true
    const streams = node.job ? [node.job.stream] : []
    const reservation = { streams, files: lease, exclusive, key: node.id }
    if (!exclusive) {
      const deps = { pid: process.pid, isPidAlive: ownerAlive, overlap: leaseGlobsOverlap }
      if (queueClaimBlocker(ctx.stateDir, reservation, deps) === null)
        return { ok: true, waitedSec: 0, release: () => {} }
    }
    return waitForQueuePreconditions({
      ...base,
      registeredAt,
      afterBranches: [],
      waitLeases: exclusive,
      requestedFiles: lease,
      exclusive,
      claim: exclusive ? { kind: 'publish', reservation } : { kind: 'check', reservation },
      nodeId: node.id,
      signal,
    })
  }
}

/**
 * Run `run` for a DAG node under its exclusive gate: unleased / cmd nodes run as-is; an exclusive node on a host
 * without the waiter fails closed (`exclusive-wait-unwired`); a failed wait settles the node
 * (`abortExit` when aborted, QUEUE_WAIT_TIMEOUT_EXIT_CODE on timeout); the claim is released when `run` settles.
 */
export async function withNodeExclusiveGate<R>(
  node: ExclusiveWaitNode,
  gate: {
    wait: ReturnType<typeof nodeExclusiveWaiter> | undefined
    signal: AbortSignal
    abortExit: number
  },
  run: () => Promise<R>,
): Promise<R | { exit: number; detail: string }> {
  if (!node.job || !node.lease?.length) return run()
  if (!gate.wait) {
    // fail closed for an exclusive node; a waiter-less host (unit-test runDag hosts) runs only soft-hint nodes
    return node.exclusive ? { exit: 1, detail: 'exclusive-wait-unwired' } : run()
  }
  const q = await gate.wait(node, gate.signal)
  if (!q.ok) {
    const exit = q.reason === 'aborted' ? gate.abortExit : QUEUE_WAIT_TIMEOUT_EXIT_CODE
    return { exit, detail: `exclusive-wait-${q.reason}` }
  }
  try {
    return await run()
  } finally {
    q.release()
  }
}
