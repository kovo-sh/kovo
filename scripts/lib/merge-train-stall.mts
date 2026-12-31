/**
 * Merge-train stall detection (`merge-queue-daemon.mjs --status`) and the operator `--fast-lane` mode.
 *
 * `evaluateTrainStall` is pure: given the queue entries, the repo merge lock (`<git-common-dir>/kovo-dispatch-merge.lock`
 * `owner.json`) and the holder's argv, it reports why the train is not landing:
 *   no_landing       — ready tickets exist, the last landing is older than NO_LANDING_THRESHOLD_MS, and the oldest
 *                      ready ticket has also waited that long (a ticket that just arrived on an idle queue is no stall);
 *   long_lock        — a consumer gating a batch larger than LONG_LOCK_BATCH_THRESHOLD has held the merge lock past
 *                      LONG_LOCK_THRESHOLD_MS;
 *   critical_waiting — a critical ticket has been queued past CRITICAL_WAIT_THRESHOLD_MS;
 *   dead_claims      — in-flight tickets whose claimant pid is gone.
 * Thresholds are decision thresholds, not caps. Only dead claims older than DEAD_CLAIM_SILENT_THRESHOLD_MS count
 * toward `silentFailureCount`.
 *
 * `runFastLane` holds the shared consumer flock (so every consumer returns LOCK_BUSY), lands the named branches one
 * by one with the exact merge-batch invocation the operator runbook uses, stops at the first `main-red.lock`, and
 * always releases the flock. It never signals other processes. Every probe is injectable for <5s tests.
 * A busy flock (a batch is gating) is waited out (LINE-SKIP: a): the fast lane publishes its wait marker
 * (merge-train-fast-lane-wait.mts; rolling-train consumers yield at their next cycle boundary and `--status` shows
 * it) and takes the flock as soon as the running batch releases it. The wait is bounded by the existing gate
 * budget (`MERGE_GATE_HANG_BUDGETS.remoteGateWallMs`: one gate's wall-clock ceiling), never a new number; past it
 * the pass is FAST_LANE_FAIL lock_busy.
 * Each branch's head is fixed before the wait (its open ticket's SHA, the enqueue check; else its tip) and landed
 * `--pin`ned to it. Under the flock, right before landing, the queue's operator admission (`BranchAdmission`,
 * with the hold check every landing takes, `landingHold`) is re-read: a held, dropped or re-headed branch, or a tip
 * that moved, never lands.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { hostname } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ownerAlive, parseBootIdentity, type BootIdentity } from './boot-safe-lock.mts'
import { parseMergeBatchResultV1 } from './harness-contracts.mts'
import { hostSystem, macWords, readMacCommands } from './host-counters.mts'
import { batchLandingArgs, type TrainRemoteGate } from './merge-batch-ticket-landing.mts'
import { gitOut, gitVerdict, trainGit } from './merge-infra-git.mts'
import { markLanded } from './merge-train-settlement.mts'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { hostHoldFacts, landingHold } from './merge-train-hold-sweep.mts'
import { heldLine, ticketAdmission, type BranchAdmission } from './merge-train-operator.mts'
import { clearFastLaneWait, writeFastLaneWait } from './merge-train-fast-lane-wait.mts'
import { acquireConsumerFlockAsFastLane } from './merge-train-consumer-flock.mts'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'

// The merge lock's one name lives in kovo-dispatch-merge-lock.mjs (untyped .mjs: typed dynamic import).
const { MERGE_LOCK_NAME } = (await import(
  new URL('./kovo-dispatch-merge-lock.mjs', import.meta.url).href
)) as { MERGE_LOCK_NAME: string }

export const NO_LANDING_THRESHOLD_MS = 10 * 60_000
export const LONG_LOCK_THRESHOLD_MS = 8 * 60_000
export const LONG_LOCK_BATCH_THRESHOLD = 16
export const CRITICAL_WAIT_THRESHOLD_MS = 5 * 60_000
export const DEAD_CLAIM_SILENT_THRESHOLD_MS = 3 * 60_000
export const FAST_LANE_POLL_MS = 2_000
const MERGE_BATCH_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-batch.mjs')
const LANDED_OK = ['MERGED', 'NOOP', 'ALREADY_ON_BASE']

export type StallReason = 'no_landing' | 'long_lock' | 'critical_waiting' | 'dead_claims'
export type HolderKind = 'consumer' | 'merge-batch' | 'other'

export interface StallEntry {
  readonly branch: string
  readonly state: string
  readonly priority?: string
  readonly enqueuedAt?: string
  readonly updatedAt?: string
  readonly claimedBy?: number | null
  readonly claimedAt?: string | null
  /** The claimant's boot identity (merge-train-queue.mjs `claimOwner`); absent on a pre-boot-id claim. */
  readonly claimOwner?: unknown
}
/** Parsed merge-lock `owner.json` (null pid / atMs when torn; `atMs` then falls back to the dir mtime). */
export interface MergeLockOwner {
  readonly pid: number | null
  readonly host: string | null
  readonly atMs: number | null
  /** The holder's boot identity (owner.json `host` / `bootId` / `pidStart`); null on a torn or pre-boot-id owner. */
  readonly identity: BootIdentity | null
}
export interface StallInput {
  readonly nowMs: number
  readonly entries: readonly StallEntry[]
  readonly mergeLock: MergeLockOwner | null
  /** Holder argv from `/proc/<pid>/cmdline`; null when unreadable or on another host. */
  readonly holderArgv: readonly string[] | null
  /** Boot-safe owner probe (boot-safe-lock.mts `ownerAlive`): a recycled PID never keeps a claim alive. */
  readonly pidAlive: (pid: number, owner: BootIdentity | null) => boolean
  /** Queued branches under a live operator hold (merge-train-operator.mts `heldBranches`): not ready, never stalled. */
  readonly held: ReadonlySet<string>
}
export interface LockHolder {
  pid: number | null
  kind: HolderKind
  branches: string[]
  heldMs: number | null
}
export interface DeadClaim {
  branch: string
  claimedBy: number | null
  ageMs: number | null
}
export interface TrainStall {
  stalled: boolean
  reasons: StallReason[]
  lockHolder: LockHolder | null
  lastLandingAgoMs: number | null
  oldestCriticalWaitMs: number | null
  inFlightBatchSize: number
  deadClaims: DeadClaim[]
  /** Dead claims older than DEAD_CLAIM_SILENT_THRESHOLD_MS (added to `silentFailureCount`). */
  silentCount: number
}

const ms = (iso: string | null | undefined): number | null => {
  const t = Date.parse(iso ?? '')
  return Number.isFinite(t) ? t : null
}

/** Classify the merge-lock holder by the script its argv runs. Unreadable argv -> `other`. */
export function classifyHolder(argv: readonly string[] | null): HolderKind {
  if (!argv || argv.length === 0) return 'other'
  const names = argv.map(a => basename(a))
  const at = names.indexOf('merge-train-queue.mjs')
  if ((at >= 0 && argv[at + 1] === 'consume') || names.includes('merge-queue-daemon.mjs'))
    return 'consumer'
  if (names.includes('merge-batch.mjs')) return 'merge-batch'
  return 'other'
}

export function evaluateTrainStall(input: StallInput): TrainStall {
  const { nowMs, entries } = input
  const age = (t: number | null) => (t === null ? null : Math.max(0, nowMs - t))
  const landings = entries.filter(e => e.state === 'landed').map(e => ms(e.updatedAt))
  const lastLanding = landings.reduce<number | null>(
    (m, t) => (t !== null && (m === null || t > m) ? t : m),
    null,
  )
  const lastLandingAgoMs = age(lastLanding)
  const queued = entries.filter(e => e.state === 'queued' && !input.held.has(e.branch))
  const oldestWait = (list: readonly StallEntry[]) =>
    list.reduce<number | null>((m, e) => {
      const w = age(ms(e.enqueuedAt))
      return w !== null && (m === null || w > m) ? w : m
    }, null)
  const oldestCriticalWaitMs = oldestWait(queued.filter(e => e.priority === 'critical'))
  const inFlight = entries.filter(e => e.state === 'in_flight')
  const isLive = (e: StallEntry) =>
    typeof e.claimedBy === 'number' && input.pidAlive(e.claimedBy, parseBootIdentity(e.claimOwner))
  const deadClaims = inFlight
    .filter(e => !isLive(e))
    .map(e => ({
      branch: e.branch,
      claimedBy: e.claimedBy ?? null,
      ageMs: age(ms(e.claimedAt ?? e.updatedAt)),
    }))
  const inFlightBatchSize = inFlight.length - deadClaims.length
  const lockHolder = holderOf(input, inFlight)
  const reasons: StallReason[] = []
  const readyWait = oldestWait(queued)
  if (
    queued.length > 0 &&
    (lastLandingAgoMs === null || lastLandingAgoMs > NO_LANDING_THRESHOLD_MS) &&
    readyWait !== null &&
    readyWait > NO_LANDING_THRESHOLD_MS
  )
    reasons.push('no_landing')
  if (
    lockHolder?.kind === 'consumer' &&
    (lockHolder.heldMs ?? 0) > LONG_LOCK_THRESHOLD_MS &&
    inFlightBatchSize > LONG_LOCK_BATCH_THRESHOLD
  )
    reasons.push('long_lock')
  if (oldestCriticalWaitMs !== null && oldestCriticalWaitMs > CRITICAL_WAIT_THRESHOLD_MS)
    reasons.push('critical_waiting')
  if (deadClaims.length > 0) reasons.push('dead_claims')
  // An unparsable claim time is an unknown age: it counts as silent (fail closed), never as fresh.
  const silentCount = deadClaims.filter(
    d => d.ageMs === null || d.ageMs > DEAD_CLAIM_SILENT_THRESHOLD_MS,
  ).length
  return {
    stalled: reasons.length > 0,
    reasons,
    lockHolder,
    lastLandingAgoMs,
    oldestCriticalWaitMs,
    inFlightBatchSize,
    deadClaims,
    silentCount,
  }
}

function holderOf(input: StallInput, inFlight: readonly StallEntry[]): LockHolder | null {
  const lock = input.mergeLock
  if (!lock) return null
  return {
    pid: lock.pid,
    kind: classifyHolder(input.holderArgv),
    branches: inFlight
      .filter(e => lock.pid !== null && e.claimedBy === lock.pid)
      .map(e => e.branch),
    heldMs: lock.atMs === null ? null : Math.max(0, input.nowMs - lock.atMs),
  }
}

/** One `TRAIN_STALL reasons=… holder=…` line, or null when the train is moving. */
export function trainStallLine(s: TrainStall): string | null {
  if (!s.stalled) return null
  const h = s.lockHolder
  const holder = h
    ? `${h.pid ?? 'unknown'}:${h.kind}:${Math.round((h.heldMs ?? 0) / 1000)}s`
    : 'none'
  return `  TRAIN_STALL reasons=${s.reasons.join(',')} holder=${holder}`
}

// --------------------------------------------------------------------------------------------
// Default probes (git common dir, owner.json, process arguments)
// --------------------------------------------------------------------------------------------

/** `owner.json` of the merge lock dir; null when the lock is free. A torn owner ages by the dir mtime. */
export function readMergeLockOwner(lockDir: string): MergeLockOwner | null {
  const st = statSync(lockDir, { throwIfNoEntry: false })
  if (!st?.isDirectory()) return null
  let raw: { pid?: unknown; host?: unknown; at?: unknown } = {}
  try {
    raw = JSON.parse(readFileSync(join(lockDir, 'owner.json'), 'utf8'))
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (!(err instanceof SyntaxError) && code !== 'ENOENT') throw err
  }
  const pid = Number.isSafeInteger(raw.pid) && (raw.pid as number) > 0 ? (raw.pid as number) : null
  return {
    pid,
    host: typeof raw.host === 'string' ? raw.host : null,
    atMs: ms(typeof raw.at === 'string' ? raw.at : null) ?? st.mtimeMs,
    identity: parseBootIdentity(raw),
  }
}

/**
 * `/proc/<pid>/cmdline` argv; null when the process is gone or unreadable (never throws). On macOS the words of its joined
 * arguments: a path with a space is cut, and its last word still names the script a caller looks for, so no holder or
 * consumer is missed. There a process table that cannot be read throws: it does not say that the process is gone.
 */
export function readProcCmdline(pid: number): string[] | null {
  if (hostSystem() === 'darwin') {
    const p = readMacCommands().get(pid)
    return p?.own && p.args ? macWords(p.args) : null
  }
  try {
    const argv = readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean)
    return argv.length ? argv : null
  } catch {
    return null // gone / other user / no procfs: the holder is classified `other`
  }
}

export function mergeLockDir(repo: string): string {
  return join(
    resolve(repo, gitOut(repo, ['rev-parse', '--git-common-dir'], process.env).trim()),
    MERGE_LOCK_NAME,
  )
}

/** Collect the live stall report for `--status`. */
export function collectTrainStall(
  repo: string,
  entries: readonly StallEntry[],
  held: ReadonlySet<string>,
  nowMs = Date.now(),
): TrainStall {
  const mergeLock = readMergeLockOwner(mergeLockDir(repo))
  const local = mergeLock?.pid != null && (mergeLock.host === null || mergeLock.host === hostname())
  const holderArgv = local ? readProcCmdline(mergeLock.pid as number) : null
  return evaluateTrainStall({ nowMs, entries, mergeLock, holderArgv, pidAlive: ownerAlive, held })
}

// --------------------------------------------------------------------------------------------
// --fast-lane
// --------------------------------------------------------------------------------------------

export interface FastLaneLock {
  release(): void
}
export interface MergeBatchOutcome {
  status: string
  sha: string
}
export interface FastLaneResult {
  branch: string
  status: string
  sha: string
  secs: number
}
export interface FastLaneRecord {
  kind: 'fast_lane'
  status: 'FAST_LANE_DONE' | 'FAST_LANE_STOPPED' | 'FAST_LANE_FAIL'
  ok: boolean
  startedAt: string
  branches: string[]
  results: FastLaneResult[]
  heldMs: number
  error?: string
}
/**
 * Fast-lane ticket settlement: `none` no open ticket; `landed` the queue CAS settled it; `other_head` the ticket
 * names another head (left queued); `settle_skipped` the CAS refused (dropped / superseded / re-headed meanwhile).
 */
export type TicketSettle =
  | { readonly kind: 'none' }
  | { readonly kind: 'landed' | 'other_head' | 'settle_skipped'; readonly ticket: string }
/** The wait `--fast-lane` publishes while the consumer flock is busy (merge-train-fast-lane-wait.mts). */
export interface FastLaneWaitAnnounce {
  readonly since: string
  readonly branches: readonly string[]
  readonly holderPid: number | null
}
export interface FastLaneDeps {
  readonly acquireLock: () => FastLaneLock | null
  readonly lockOwnerPid: () => number | null
  /** Busy-flock wait bound: the existing gate wall-clock budget (`MERGE_GATE_HANG_BUDGETS.remoteGateWallMs`). */
  readonly lockWaitMs: number
  /** Publish / refresh the wait marker (consumers yield to it; `--status` shows it). */
  readonly announceWait: (w: FastLaneWaitAnnounce) => void
  /** Withdraw this process's wait marker (flock taken or the wait gave up). */
  readonly endWait: () => void
  readonly redLocked: () => boolean
  /** Branch head sha when the branch is already on `origin/<base>`, else null. */
  readonly onBase: (branch: string) => string | null
  /** Current `refs/heads/<branch>` sha (the head merge-batch is about to land), or null if unknown. */
  readonly branchHead: (branch: string) => string | null
  /** `merge-batch <branch> --pin <branch>=<pin>`: lands exactly the checked head, never a later tip. */
  readonly runMergeBatch: (branch: string, pin: string) => MergeBatchOutcome
  /** The queue's operator admission for `branch` (merge-train-operator.mts `BranchAdmission`; holds, drops). */
  readonly admission: (branch: string) => BranchAdmission
  /** Settle `branch`'s open queue ticket as landed iff its sha equals `head` (the queue CAS decides). */
  readonly settleTicket: (branch: string, head: string, landedSha: string) => TicketSettle
  readonly now: () => number
  readonly sleep: (ms: number) => Promise<void>
  readonly log: (line: string) => void
  readonly persist: (record: FastLaneRecord) => void
}

/** Parse `--fast-lane b1,b2`: non-empty, no option-looking names (never forwarded as merge-batch flags). */
export function parseFastLaneBranches(raw: string): string[] {
  const list = raw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  if (list.length === 0) throw new Error('--fast-lane requires at least one branch')
  const bad = list.find(b => b.startsWith('-'))
  if (bad) throw new Error(`--fast-lane: invalid branch '${bad}'`)
  return list
}

/**
 * Take the consumer flock, waiting out the running batch: the first busy probe (and every holder change) logs
 * FAST_LANE_WAIT and publishes the wait marker, so consumers yield the next cycle to this fast lane.
 */
async function waitForFlock(
  branches: readonly string[],
  since: string,
  deps: FastLaneDeps,
): Promise<FastLaneLock | null> {
  const start = deps.now()
  let announced = false
  let holder: number | null = null
  try {
    for (;;) {
      const lock = deps.acquireLock()
      if (lock) return lock
      if (deps.now() - start >= deps.lockWaitMs) return null
      const pid = deps.lockOwnerPid()
      if (!announced || pid !== holder) {
        announced = true
        holder = pid
        deps.log(`FAST_LANE_WAIT holder=${pid ?? 'unknown'} budget_ms=${deps.lockWaitMs}`)
        deps.announceWait({ since, branches, holderPid: pid })
      }
      await deps.sleep(FAST_LANE_POLL_MS)
    }
  } finally {
    if (announced) deps.endWait()
  }
}

/** Settle the branch's merge-train ticket after a fast-lane landing; a ticket for another head is left queued. */
function settleFastLaneTicket(
  deps: FastLaneDeps,
  branch: string,
  head: string,
  landedSha: string,
): void {
  const r = deps.settleTicket(branch, head, landedSha)
  switch (r.kind) {
    case 'none':
      return
    case 'landed':
      return deps.log(
        `FAST_LANE_TICKET_LANDED branch=${branch} ticket=${r.ticket} landed=${landedSha}`,
      )
    case 'other_head':
      return deps.log(`FAST_LANE_TICKET_SKIPPED branch=${branch} ticket=${r.ticket} landed=${head}`)
    case 'settle_skipped':
      return deps.log(
        `FAST_LANE_TICKET_SETTLE_SKIPPED branch=${branch} ticket=${r.ticket} landed=${landedSha}`,
      )
    default:
      return assertNever(r)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled fast-lane variant ${JSON.stringify(x)}`)
}

/** The head a fast-lane branch is checked at: its open ticket's SHA (the enqueue check), else its current tip. */
function checkedHead(deps: FastLaneDeps, branch: string): string | null {
  const a = deps.admission(branch)
  return a.kind === 'open' ? a.sha : deps.branchHead(branch)
}

/**
 * Re-checked under the flock, right before landing: null when `branch` may land at `pin`, else the skip status
 * (operator hold, drop, a re-headed ticket, or a tip that moved after the check; its ticket stays for the train).
 */
function fastLaneSkip(deps: FastLaneDeps, branch: string, pin: string): string | null {
  const a = deps.admission(branch)
  switch (a.kind) {
    case 'held':
      deps.log(`FAST_LANE ${heldLine(a.hold)} (not landed)`)
      return 'HELD'
    case 'dropped':
      return `DROPPED_${a.status}`
    case 'open':
      if (a.sha !== pin) return 'STALE_HEAD'
      break
    case 'no_ticket':
      break
    default:
      return assertNever(a)
  }
  return deps.branchHead(branch) === pin ? null : 'STALE_HEAD'
}

/** Land `branches` in order under the consumer flock. Returns the exit code (0 all landed, 1 otherwise). */
export async function runFastLane(
  branches: readonly string[],
  deps: FastLaneDeps,
): Promise<number> {
  const startedAt = new Date(deps.now()).toISOString()
  const record: FastLaneRecord = {
    kind: 'fast_lane',
    status: 'FAST_LANE_FAIL',
    ok: false,
    startedAt,
    branches: [...branches],
    results: [],
    heldMs: 0,
  }
  const pins = new Map(branches.map(b => [b, checkedHead(deps, b)])) // fixed before the flock wait
  const lock = await waitForFlock(branches, startedAt, deps)
  if (!lock) {
    deps.log(`FAST_LANE_FAIL lock_busy waited_ms=${deps.now() - Date.parse(startedAt)}`)
    deps.persist({ ...record, error: 'lock_busy' })
    return 1
  }
  const heldFrom = deps.now()
  try {
    record.status = 'FAST_LANE_DONE'
    for (const branch of branches) {
      if (deps.redLocked()) {
        deps.log(`FAST_LANE branch=${branch} status=BLOCKED_RED_LOCK sha=- secs=0`)
        record.results.push({ branch, status: 'BLOCKED_RED_LOCK', sha: '', secs: 0 })
        record.status = 'FAST_LANE_STOPPED'
        break
      }
      const t0 = deps.now()
      const pin = pins.get(branch) ?? null
      const skip = pin === null ? 'NO_HEAD' : fastLaneSkip(deps, branch, pin)
      if (skip !== null || pin === null) {
        deps.log(`FAST_LANE branch=${branch} status=${skip ?? 'NO_HEAD'} sha=${pin ?? '-'} secs=0`)
        record.results.push({ branch, status: skip ?? 'NO_HEAD', sha: pin ?? '', secs: 0 })
        continue
      }
      const landed = deps.onBase(branch)
      const head = landed ?? pin
      const r =
        landed !== null
          ? { status: 'ALREADY_ON_BASE', sha: landed }
          : deps.runMergeBatch(branch, pin)
      const secs = Math.round((deps.now() - t0) / 1000)
      deps.log(`FAST_LANE branch=${branch} status=${r.status} sha=${r.sha || '-'} secs=${secs}`)
      record.results.push({ branch, status: r.status, sha: r.sha, secs })
      if ((r.status === 'MERGED' || r.status === 'ALREADY_ON_BASE') && head)
        settleFastLaneTicket(deps, branch, head, r.sha || head)
    }
    record.ok =
      record.status === 'FAST_LANE_DONE' && record.results.every(r => LANDED_OK.includes(r.status))
    return record.ok ? 0 : 1
  } catch (err) {
    record.status = 'FAST_LANE_FAIL'
    record.error = (err as Error).message
    throw err
  } finally {
    lock.release()
    record.heldMs = deps.now() - heldFrom
    deps.persist(record)
  }
}

export interface FastLaneCliOpts {
  readonly repo: string
  readonly base: string
  readonly remoteGate: TrainRemoteGate
  readonly push: boolean | null
}

/** One git run -> its exit when it is one of `codes` (git's documented verdicts for it), else its infra fault. */
const gitRun = (repo: string, args: readonly string[], codes: readonly number[]) =>
  gitVerdict(trainGit(repo, args, process.env), `git ${args[0] ?? ''}`, codes)

/** Production deps: real flock, `origin/<base>` ancestry, and a `merge-batch.mjs <b> … --json` child per branch. */
export function defaultFastLaneDeps(
  opts: FastLaneCliOpts,
  io: {
    readonly lockPath: string
    readonly redLock: string
    /** Gate state dir: the fast-lane wait marker lives here (merge-train-fast-lane-wait.mts). */
    readonly stateDir: string
    readonly log: (line: string) => void
    readonly persist: (record: FastLaneRecord) => void
  },
): FastLaneDeps {
  const originRef = `refs/remotes/origin/${opts.base}`
  const branchHead = (branch: string): string | null => {
    const ref = `refs/heads/${branch}^{commit}`
    // 0 the head, 1 no such branch; a fault is unknown too (null: merge-batch reads the branch itself).
    const r = gitRun(opts.repo, ['rev-parse', '--verify', '--quiet', ref], [0, 1])
    return r.kind === 'verdict' && r.code === 0 ? r.stdout.trim() : null
  }
  const fetch = gitRun(opts.repo, ['fetch', '--quiet', 'origin', opts.base], [0])
  if (fetch.kind !== 'verdict')
    io.log(
      `notice — git fetch origin ${opts.base} failed (${fetch.detail}); using the local ${originRef}`,
    )
  return {
    acquireLock: () => acquireConsumerFlockAsFastLane(io.lockPath), // never yields to its own wait marker
    lockWaitMs: resolveMergeGateHangBudget('remoteGateWallMs', process.env),
    announceWait: w => writeFastLaneWait(io.stateDir, w),
    endWait: () => clearFastLaneWait(io.stateDir),
    lockOwnerPid: () => {
      // One read, ENOENT = no owner: a `release()` between an exists check and the read never throws.
      let owner = ''
      try {
        owner = readFileSync(`${io.lockPath}.owner`, 'utf8')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      }
      return Number(/^pid=(\d+)$/m.exec(owner)?.[1]) || null
    },
    redLocked: () => existsSync(io.redLock),
    branchHead,
    onBase: branch => {
      const head = branchHead(branch)
      if (head === null) return null // unknown branch: merge-batch reports it
      // 0 on base; 1 or a fault (no verdict) is not ALREADY_ON_BASE: merge-batch decides the branch.
      const anc = gitRun(opts.repo, ['merge-base', '--is-ancestor', head, originRef], [0, 1])
      return anc.kind === 'verdict' && anc.code === 0 ? head : null
    },
    settleTicket: (branch, head, landedSha) => {
      const file = queuePath(process.env)
      const ticket = readQueue(file).entries.find(
        e => e.branch === branch && (e.state === 'queued' || e.state === 'in_flight'),
      )
      if (!ticket) return { kind: 'none' }
      if (ticket.sha !== head) return { kind: 'other_head', ticket: ticket.sha }
      // markLanded re-checks the ticket under the queue lock (a concurrent drop / re-enqueue wins the CAS).
      const settled = markLanded(branch, head, { file, landedSha })
      return { kind: settled ? 'landed' : 'settle_skipped', ticket: ticket.sha }
    },
    admission: branch => {
      const q = readQueue(queuePath(process.env))
      const hold = landingHold(q, branch, hostHoldFacts(opts.repo, process.env, Date.now()))
      return hold ? { kind: 'held', hold } : ticketAdmission(q, branch)
    },
    runMergeBatch: (branch, pin) => {
      const args = [
        MERGE_BATCH_SCRIPT,
        branch,
        '--pin',
        `${branch}=${pin}`,
        '--base',
        opts.base,
        ...batchLandingArgs(opts),
        // Holds / drops issued while this gate runs are re-checked before the publish (not only in fastLaneSkip).
        '--admission-queue',
        queuePath(process.env),
        '--json',
      ]
      const r = spawnSync(process.execPath, args, {
        cwd: opts.repo,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'inherit'],
        maxBuffer: 64 * 1024 * 1024,
      })
      if (r.error) throw new Error(`spawn merge-batch: ${r.error.message}`)
      const parsed = parseMergeBatchResultV1(r.stdout)
      if (!parsed.ok)
        throw new Error(`invalid merge-batch summary (rc=${r.status}): ${parsed.reason}`)
      const row = parsed.value.results.find(x => x.branch === branch)
      return row ? { status: row.status, sha: row.sha } : { status: 'UNRESOLVED', sha: '' }
    },
    now: Date.now,
    sleep: wait => new Promise(done => setTimeout(done, wait)),
    log: io.log,
    persist: io.persist,
  }
}
