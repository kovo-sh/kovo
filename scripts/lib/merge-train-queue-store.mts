/**
 * The merge-train queue file: its paths, the exclusive `flock` every read-modify-write runs under (`withQueue`), the
 * ticket shapes, ticket admission (`enqueueBranch`) and the operator hold / drop writes. The lowest layer of the queue:
 * merge-train-settlement.mts, merge-train-git-facts.mts, merge-train-dag-train.mts, merge-train-queue-cli.mts and
 * merge-train-queue.mjs build on it.
 */
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { bootIdentity } from './boot-safe-lock.mts'
import { signalDrainerWake } from './drainer-wake.mts'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import type { MainRedFact } from './merge-batch-main-red.mts'
import { ticketLanding } from './merge-batch-ticket-landing.mts'
import * as size from './merge-train-batch-size.mts'
import { migrateLegacyOpenP0Admissions } from './merge-train-critical-scope.mts'
import * as drumLane from './merge-train-drum.mts'
import {
  type RefusedHead,
  type RequeueRow,
  carryFirstEnqueue,
  keepEarliestAsk,
  noteRefusedHead,
} from './merge-train-first-enqueue.mts'
import {
  FLAKE_RETRY_REARM,
  MAIN_MOVED_REARM,
  type RearmRequest,
  flakeRetryRearms,
} from './merge-train-head-refusal.mts'
import {
  type LandingNote,
  noteOutlivedOwner,
  refuseWhileLanding,
  takeBackNote,
} from './merge-train-landing-note.mts'
import * as gateHint from './merge-train-lane-hint.mts'
import {
  type LeaseGlobs,
  migrateLegacyDerivedLeases,
  ticketLeaseSource,
  upsertTicketLease,
} from './merge-train-lease-source.mts'
import {
  type MovedHeadBinding,
  movedHeadEnqueueRefusal,
} from './merge-train-moved-head-binding.mts'
import * as op from './merge-train-operator.mts'
import {
  type OperatorDrop,
  operatorDropRefusal,
  recordOperatorDrop,
} from './merge-train-operator-drop.mts'
import * as lane from './merge-train-priority.mts'
import { type RepairBinding, repairEnqueueRefusal } from './merge-train-repair-binding.mts'
import * as reslice from './merge-train-reslice.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import * as superseded from './merge-train-superseded-claim.mts'
import { afterGateFailure, preEnqueueStanding } from './pre-enqueue-deferral.mts'
import * as ringFence from './proof-gt-ringfence.mts'
import { PRIVATE_CONTENT_UNCHECKED, runPublicPushEntry } from './public-push-entry.mts'

type Env = Record<string, string | undefined>

/** One merge-train ticket (fields the export radar reads; the queue carries more). */
export interface MergeTrainTicket {
  readonly branch: string
  readonly sha: string
  readonly state: 'queued' | 'in_flight' | 'landed' | 'failed' | 'superseded'
  readonly priority?: string | null
  readonly attempts?: number
  readonly status?: string | null
  readonly enqueuedAt?: string | null
  readonly updatedAt?: string | null
  /** The claimant pid and claim time of an `in_flight` ticket (null once settled). */
  readonly claimedBy?: number | null
  readonly claimedAt?: string | null
  /** The latest settlement's note, and the latest rejecting verdict kept across later settlements. */
  readonly reason?: string | null
  readonly failure?: { readonly status: string; readonly summary?: string | null } | null
  readonly requeues?: readonly RequeueRow[]
  /** The post-merge P0 ids the head's commits close (merge-train-claimed-p0s.mts); absent on older tickets. */
  readonly claimedP0s?: readonly string[]
}

/** The latest rejecting verdict a ticket keeps (merge-train-settlement.mts `failureRecord`). */
export interface TicketFailure {
  readonly branch?: string
  readonly sha?: string | null
  readonly failedMainSha?: string | null
  readonly status: string
  readonly logPath?: string | null
  readonly summary?: string | null
  readonly failedTests?: readonly string[]
}

/** One stored ticket as the queue file holds it (mutable under `withQueue`; older tickets lack the optional fields). */
export interface TrainEntry {
  branch: string
  sha: string
  state: MergeTrainTicket['state']
  stream?: string
  attempts?: number
  /** Head-class infra faults of this head (merge-infra-verdict settleRow, bounded by RETRY_BUDGET). */
  infraFaults?: number
  status: string | null
  reason: string
  logPath: string | null
  mainRed?: MainRedFact | null
  failure: TicketFailure | null
  enqueuedAt: string
  updatedAt: string
  claimedBy?: number | null
  claimedAt?: string | null
  claimOwner?: unknown
  claimStop?: unknown
  /** A process is landing this ticket now (merge-train-landing-note.mts). */
  landingBy?: LandingNote
  landedSha?: string | null
  /** The main the ticket failed on; not stored before its first settle or re-arm. */
  failedMainSha: string | null
  flakeRearmSha: string | null
  firstEnqueuedAt?: string
  /** When the check behind `firstEnqueuedAt` was asked for (merge-train-first-enqueue.mts); null = it ran none. */
  checkAskedAt?: string | null
  requeues?: readonly RequeueRow[]
  refusedHead?: RefusedHead | null
  supersededClaim?: superseded.SupersededClaim | null
  preflightVerified?: boolean
  skipPreflightReview?: boolean
  nonKernel?: boolean
  claimedP0s?: readonly string[]
  docsOnly?: boolean
  gateLane?: gateHint.GateLaneHint | null
  opusReviewSha?: string | null
  lease?: LeaseGlobs | null
  landing?: unknown
  slice?: reslice.TicketSlice | null
  drum?: unknown
  preEnqueue?: unknown
  priority?: string | null
  laneAdmission?: unknown
}

/** The queue document (`merge-train-queue.json`). */
export interface TrainQueue {
  schema: string
  updatedAt: string | null
  entries: TrainEntry[]
  /** Operator holds (merge-train-operator.mts). */
  holds?: op.OperatorHold[]
  /** The latest operator drop of each dropped branch (merge-train-operator-drop.mts). */
  drops?: OperatorDrop[]
  /** The `enqueue` commands at work now (merge-train-superseded-claim.mts); absent = none. */
  enqueues?: superseded.EnqueueAtWork[]
  batchCeiling?: unknown
  batchBand?: unknown
  lastClaim?: unknown
}

/** A held queue flock: `lease` names it to the one child acting under it; `release()` is idempotent. */
export interface QueueLock {
  readonly lease: { lockPath: string; pid: number; nonce: string }
  release(): void
}

export const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'
const LOCK_WAIT_SEC = 15
/** `code` of the error `withQueue` throws when the queue flock stays busy past LOCK_WAIT_SEC (transient, never final). */
export const QUEUE_LOCK_BUSY = 'EMERGEQUEUELOCKBUSY'
export const SHA_RE = /^[0-9a-f]{40}$/

export function log(msg: string): void {
  process.stderr.write(`merge-train-queue: ${msg}\n`)
}

/** The queue dir: lib/kovo-state-dir.mts `resolveMergeTrainQueueDir` (the state root, else the gate dir). */
export function queueStateDir(env: Env = process.env): string {
  return resolveMergeTrainQueueDir(env)
}

export function queuePath(env: Env = process.env): string {
  return join(queueStateDir(env), 'merge-train-queue.json')
}

/**
 * Acquire an exclusive `flock` on `lockPath`. The lock is taken by `flock(1)` on a file descriptor
 * this process owns (flock locks belong to the open file description, so it stays held after the
 * helper exits) and is released when the fd is closed or this process dies. Node opens files with
 * O_CLOEXEC, so spawned children never inherit (and never pin) the lock.
 * Returns `{ lease, release }` or `null` when the lock is busy. `lease` (`{ lockPath, pid, nonce }`, the nonce also in
 * the `.owner` record) is what the holder hands to the ONE child acting under the lock (kovo-dispatch-merge-lock.mjs
 * `QUEUE_LOCK_TOKEN_ENV`); ancestry alone never lets a child (merge-stream.sh) inherit it.
 */
export function acquireQueueLock(lockPath: string, waitSeconds = 0): QueueLock | null {
  mkdirSync(dirname(lockPath), { recursive: true })
  const fd = openSync(lockPath, 'a')
  const args =
    waitSeconds > 0 ? ['-w', String(waitSeconds), '-E', '75', '3'] : ['-n', '-E', '75', '3']
  const r = spawnSync('flock', args, { stdio: ['ignore', 'ignore', 'pipe', fd], encoding: 'utf8' })
  if (r.error) {
    closeSync(fd)
    throw new Error(`flock(1) is required for the merge queue lock: ${r.error.message}`)
  }
  if (r.status === 75 || r.status === 1) {
    closeSync(fd)
    return null
  }
  if (r.status !== 0) {
    closeSync(fd)
    throw new Error(`flock on ${lockPath} failed (rc=${r.status}): ${(r.stderr || '').trim()}`)
  }
  const lease = { lockPath: realpathSync(lockPath), pid: process.pid, nonce: randomUUID() }
  try {
    writeFileSync(
      `${lockPath}.owner`,
      `pid=${process.pid}\nsince=${new Date().toISOString()}\nnonce=${lease.nonce}\n` +
        `owner=${JSON.stringify(bootIdentity(process.pid))}\n`,
    )
  } catch (err) {
    log(`notice — could not write lock owner file: ${(err as Error).message}`)
  }
  let released = false
  return {
    lease,
    release() {
      if (released) return
      released = true
      try {
        unlinkSync(`${lockPath}.owner`)
      } catch (err) {
        const e = err as NodeJS.ErrnoException
        if (e.code !== 'ENOENT') log(`notice — could not remove lock owner file: ${e.message}`)
      }
      closeSync(fd)
    },
  }
}

function emptyQueue(): TrainQueue {
  return { schema: QUEUE_SCHEMA, updatedAt: null, entries: [] }
}

/** Operator hold (merge-train-operator.mts `applyHold`) under the queue flock; returns the new hold. Throws
 *  `TICKET_BEING_LANDED` over a ticket whose landing it could no longer stop; so does a drop. */
export function setHold(
  branch: string,
  untilLanded: string | null,
  reason: string,
  file: string = queuePath(),
): op.OperatorHold | null {
  return withQueue(file, q => {
    if (untilLanded !== null) refuseWhileLanding(ticketOf(q, branch), 'hold')
    return op.applyHold(q, branch, untilLanded, reason, new Date().toISOString())
  })
}

/** Operator drop (merge-train-operator.mts `applyDrop`) under the queue flock; returns the dropped ticket count. It is
 *  recorded even at 0: no job that started before it queues the branch (merge-train-operator-drop.mts). */
export function dropBranch(branch: string, reason: string, file: string = queuePath()): number {
  return withQueue(file, q => {
    refuseWhileLanding(ticketOf(q, branch), 'drop')
    const at = new Date().toISOString()
    recordOperatorDrop(q, { branch, reason, at })
    return op.applyDrop(q, branch, reason, at)
  })
}

const ticketOf = (q: TrainQueue, branch: string) => q.entries.find(e => e.branch === branch)

/**
 * A landing ended without a settle: its ticket stands as before. One that is `failed` again meets the re-slice rule it
 * was spared while it was being landed (a newer slice enqueued meanwhile retires it). Returns the lines to log.
 */
export function endLandingNote(q: TrainQueue, e: TrainEntry): string[] {
  takeBackNote(e)
  return e.state === 'failed' ? reslice.retireSettledSlices(q, e, new Date().toISOString()) : []
}

/**
 * Read the queue (no lock). Missing -> empty; a corrupt file is a hard error (never silently reset). A landing note whose
 * owner died is ended in what it returns (persisted on next write), so no reader ever waits for a dead landing.
 */
export function readQueue(file: string = queuePath()): TrainQueue {
  if (!existsSync(file)) return emptyQueue()
  const data = JSON.parse(readFileSync(file, 'utf8'))
  if (!data || data.schema !== QUEUE_SCHEMA || !Array.isArray(data.entries)) {
    throw new Error(`merge-train queue ${file} has an unexpected schema; refusing to overwrite it`)
  }
  migrateLegacyDerivedLeases(data.entries) // pre-0a648f0fa derived `lease` -> `derivedLease` (persisted on next write)
  migrateLegacyOpenP0Admissions(data.entries) // retired critical `open_p0` admission -> `high` (STRICT-CRITICAL)
  // Retired facts: the batch size that shrank after a failure, and the split of claims by container tests.
  for (const key of ['batchSize', 'kernelBatchSize']) delete data[key]
  for (const e of data.entries) delete e.needsDocker
  for (const e of data.entries.filter(noteOutlivedOwner)) endLandingNote(data, e)
  return data
}

/** Run `mutate(queue)` under the queue flock and atomically publish any change. Returns mutate's value. */
export function withQueue<T>(file: string, mutate: (q: TrainQueue, landed: string[]) => T): T {
  const lock = acquireQueueLock(`${file}.lock`, LOCK_WAIT_SEC)
  if (!lock)
    throw Object.assign(
      new Error(`merge-train queue lock ${file}.lock busy for ${LOCK_WAIT_SEC}s`),
      {
        code: QUEUE_LOCK_BUSY,
      },
    )
  const landed: string[] = []
  let out: T
  try {
    const q = readQueue(file)
    const before = JSON.stringify(q)
    out = mutate(q, landed)
    if (JSON.stringify(q) === before) return out // no-op: never touch the file (watchers would spin)
    q.updatedAt = new Date().toISOString()
    const tmp = `${file}.tmp.${process.pid}`
    writeFileSync(tmp, `${JSON.stringify(q, null, 2)}\n`)
    renameSync(tmp, file)
  } finally {
    lock.release()
  }
  for (const branch of landed) signalDrainerWake({ reason: `train-landed:${branch}` })
  return out
}

/**
 * Run `work`, this process's enqueue of `head` from its first check to `enqueueBranch`, while no claim takes the branch's
 * queued ticket at another head (merge-train-superseded-claim.mts `oneGateHold`). A queue lock that stays busy never fails
 * the enqueue: it then runs without the hold, and a record that could not be removed ends with this process.
 */
export async function whileEnqueueAtWork<T>(
  head: { readonly branch: string; readonly sha: string },
  work: () => Promise<T>,
  file: string = queuePath(),
): Promise<T> {
  const { branch, sha } = head
  if (!branch || !SHA_RE.test(sha)) return work() // names no head: the enqueue refuses it
  const at = `branch=${branch} sha=${sha.slice(0, 12)} pid=${process.pid}`
  const since = new Date().toISOString()
  const owner = bootIdentity(process.pid)
  try {
    withQueue(file, q =>
      superseded.beginEnqueue(q, { branch, sha, pid: process.pid, owner, since }),
    )
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== QUEUE_LOCK_BUSY) throw err
    log(
      `ENQUEUE_AT_WORK_UNRECORDED ${at} (${(err as Error).message}; an older head may be claimed)`,
    )
  }
  try {
    return await work()
  } finally {
    try {
      withQueue(file, q => superseded.endEnqueue(q, branch, process.pid))
    } catch (err) {
      log(`ENQUEUE_AT_WORK_NOT_ENDED ${at} (${(err as Error).message}; it ends with this process)`)
    }
  }
}

/** What a caller enqueues: the branch head plus the ticket facts it states (validated below). */
export type EnqueueTicket = {
  readonly branch: string
  readonly sha: string
  readonly stream?: string | null
  readonly claimedP0s?: readonly string[]
  readonly nonKernel?: boolean
  readonly trainTooling?: boolean
  readonly docsOnly?: boolean
  readonly opusReviewSha?: string | null
  readonly resliceOf?: string | null
  readonly mainSha?: string | null
  readonly rearm?: RearmRequest
  readonly gateLane?: unknown
  readonly repairBinding?: RepairBinding | null
  readonly remergeBinding?: RepairBinding | null
  readonly movedHeadBinding?: MovedHeadBinding | null
  /** When the job that enqueues started; absent = its repair / remerge binding's dispatch, else an enqueue by hand. */
  readonly jobStartedAt?: string | null
  /** When this enqueue asked for the head's pre-enqueue check (`preEnqueueAskedAt`); absent = it ran none. */
  readonly checkAskedAt?: string | null
} & Readonly<Record<string, unknown>>

/** The upserted ticket, or the untouched one with why it was not (re-)admitted. */
export type EnqueueResult = TrainEntry & {
  /** Did this call admit (or re-arm) the ticket? */
  readonly enqueued: boolean
  readonly refused?: string
  readonly sameSha?: reslice.SameShaHolder | null
}

/**
 * Upsert a ticket. Same branch + same SHA is idempotent (a `failed` ticket stays failed while both the branch
 * and `ticket.mainSha` match the `failedMainSha` it failed on, so a deterministic failure is never re-gated in
 * a loop; an unknown `failedMainSha` is anchored to the first observed main, never a re-arm); a new branch SHA,
 * or a failed ticket re-enqueued after main advanced, re-arms it as `queued` (never a
 * failed head that already landed: a red-reverted landing re-arms only on a new head).
 * Every entry records its owner `lease` (null = unleased); a lease-less re-enqueue of the branch keeps the recorded one,
 * so the orphan-repair sweep re-dispatches a failed leased node under the same landing lease gate. `ticket.lease` is
 * a typed `LeaseSource` (merge-train-lease-source.mts): only `owner` lands in `lease`, `derived` only in `derivedLease`.
 * Every entry records its typed `landing` (merge-batch-ticket-landing.mts; the consumer lands with it): an explicit
 * `ticket.landing` wins, a landing-less re-enqueue keeps the recorded one (legacy / none: defaults).
 * A declared re-slice (`ticket.resliceOf`) retires its older queued / failed slices and re-points their holds
 * (merge-train-reslice.mts); a branch name alone never makes a ticket a slice.
 * Critical lane = fix-forwards only (`lane.admitTicketLane`, logged; else capped to high, stored as `laneAdmission`).
 * An orphan repair's enqueue (`ticket.repairBinding`) over a ticket an operator parked after the repair was
 * dispatched, a dispatcher's remerge (`ticket.remergeBinding`, same shape and check) over a ticket an operator parked
 * after that train first enqueued it, or a moved-head requeue (`ticket.movedHeadBinding`) over a ticket no longer the failed, unparked
 * generation it read, is refused unchanged: `{ ...cur, enqueued: false, refused: <why> }` (the caller ledgers it), and so is
 * a SHA another branch's ticket carries in flight / landed; a queued / failed one retires to this branch instead.
 * An enqueue by a job (`ticket.jobStartedAt`, else a repair / remerge binding) is refused the same way when an operator
 * dropped the branch at or after the start of that job (merge-train-operator-drop.mts).
 * `ticket.rearm` (merge-train-head-refusal.mts `RearmRequest`, default `main-moved`): a `flake-retry` re-arms a failed
 * same head ONCE despite an unmoved main and records it on the ticket (`flakeRearmSha`; kernel-branch-flake-retry.mts).
 * Pre-enqueue standing (pre-enqueue-deferral.mts, the verdict ledger beside the queue file): a head whose last
 * conclusive pre-enqueue check FAILED is refused unchanged (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`); every admitted
 * ticket carries its head's typed `preEnqueue` fact (`unverified` gates solo; `--status` shows it).
 * The ticket's place in line counts from `ticket.checkAskedAt` (merge-train-first-enqueue.mts `queueAgeStart`), not from
 * the end of the check; `enqueuedAt` stays the time the ticket joined the line.
 * A new head over a live in-flight claim records that claim (`supersededClaim`, merge-train-superseded-claim.mts), but a
 * new head over a ticket that is being landed throws `TICKET_BEING_LANDED`: accepted, it would take the ticket the
 * landing is recorded on. Transient like a busy queue lock: the same enqueue is taken once the landing ended.
 * Every commit of the head that origin does not have is read for private content first (public-push-entry.mts), before
 * the queue lock is taken: a find is refused unchanged (`ENQUEUE_REFUSED_PRIVATE_CONTENT`), and a check that could not run
 * throws `PRIVATE_CONTENT_UNCHECKED`, transient as well. `repo`: the repository that holds the head.
 */
export function enqueueBranch(
  ticket: EnqueueTicket,
  {
    file = queuePath(),
    now = () => new Date().toISOString(),
    env = process.env,
    repo = process.cwd(),
  }: {
    readonly file?: string
    readonly now?: () => string
    readonly env?: Record<string, string | undefined>
    readonly repo?: string
  } = {},
): EnqueueResult {
  const { branch, sha } = ticket
  if (!branch || typeof branch !== 'string') throw new Error('enqueueBranch: branch is required')
  if (!SHA_RE.test(String(sha || '')))
    throw new Error(`enqueueBranch: ${branch} needs a 40-hex sha`)
  const priority = lane.parseTicketPriority(ticket.priority) // null = keep previous (default normal)
  const leaseSource = ticketLeaseSource(ticket.lease) // owner / derived only (merge-train-lease-source.mts)
  if (ticket.allowLedgers !== undefined)
    throw new Error('enqueueBranch: allowLedgers rides the lease source, never the ticket')
  const landing = ticket.landing === undefined ? null : ticketLanding(ticket.landing)
  if (![undefined, true, false].includes(ticket.nonKernel))
    throw new Error('enqueueBranch: nonKernel must be a boolean')
  if (![undefined, true, false].includes(ticket.trainTooling))
    throw new Error('enqueueBranch: trainTooling must be a boolean')
  if (![undefined, true, false].includes(ticket.docsOnly))
    throw new Error('enqueueBranch: docsOnly must be a boolean')
  const claimedP0s = ticket.claimedP0s ?? [] // absent = the head claims no P0 (branchLaneFacts computes it)
  if (!Array.isArray(claimedP0s) || !claimedP0s.every(id => typeof id === 'string'))
    throw new Error('enqueueBranch: claimedP0s must be a string array')
  const gateLane = gateHint.ticketGateLane(ticket) // enqueue-time --print-plan hint; null = unclassified
  const rearm = ticket.rearm ?? MAIN_MOVED_REARM
  if (rearm !== MAIN_MOVED_REARM && rearm !== FLAKE_RETRY_REARM)
    throw new Error('enqueueBranch: rearm must be MAIN_MOVED_REARM or FLAKE_RETRY_REARM')
  const moved = ticket.movedHeadBinding ?? null
  const checkAskedAt = ticket.checkAskedAt ?? null
  if (ticket.repairBinding && ticket.remergeBinding)
    throw new Error('enqueueBranch: repairBinding and remergeBinding are exclusive')
  const parkBinding = ticket.repairBinding ?? ticket.remergeBinding ?? null
  if (moved && (parkBinding || moved.branch !== branch))
    throw new Error(
      'enqueueBranch: movedHeadBinding must bind this branch and excludes repair / remerge bindings',
    )
  const guard = runPublicPushEntry({ repo, branch, sha }, env)
  if (guard.kind === 'unchecked')
    throw Object.assign(new Error(guard.line), { code: PRIVATE_CONTENT_UNCHECKED })
  if (guard.kind === 'enqueue') log(guard.line)
  return withQueue(file, q => {
    superseded.endEnqueue(q, branch, process.pid) // taken or refused below: this process's enqueue is over
    const at = now()
    const cur = q.entries.find(e => e.branch === branch)
    // A bound re-enqueue re-checks its park decision HERE, under the lock: an orphan repair dispatched before an
    // operator parked the ticket (merge-train-repair-binding), or a moved head read off a failed ticket an operator
    // dropped / parked since (merge-train-moved-head-binding), never re-arms it.
    const refused =
      operatorDropRefusal(q, branch, ticket.jobStartedAt ?? parkBinding?.dispatchedAt ?? null) ??
      (parkBinding
        ? repairEnqueueRefusal(cur, parkBinding)
        : moved && movedHeadEnqueueRefusal(cur, moved))
    if (refused) return { ...cur, enqueued: false, refused } as EnqueueResult
    if (guard.kind === 'refused')
      return { branch, sha, ...cur, enqueued: false, refused: guard.line } as EnqueueResult
    if (cur?.sha !== sha) refuseWhileLanding(cur, `enqueue of ${sha.slice(0, 12)}`)
    const standing = preEnqueueStanding(dirname(file), branch, sha)
    if (standing.kind === 'refused') {
      noteRefusedHead(cur, sha, at) // the next admitted head re-queues with cause pre_enqueue_refusal
      return (
        log(standing.line),
        { branch, sha, ...cur, enqueued: false, refused: standing.line } as EnqueueResult
      )
    }
    // One commit, one gate: another branch's ticket at this SHA is retired or refuses this one (merge-train-reslice).
    const same = reslice.sameShaVerdict(q, { branch, sha, cur })
    if (same.kind === 'refused')
      return (log(same.line), { branch, sha, ...cur, ...same.ticket } as EnqueueResult)
    // A head that landed is done: its re-enqueue takes no new slice number, so it never retires a newer slice.
    if (cur?.state === 'landed' && cur.sha === sha) return { ...cur, enqueued: false }
    // One admission point: main-red / operator reason / tooling ride critical; an open P0 floors to high.
    const base = reslice.higherPriority(
      priority ?? lane.entryPriority(cur ?? {}),
      same.facts.priority,
    )
    const floor = lane.admitTicketLane(
      { ...ticket, claimedP0s },
      base,
      priority === null ? (cur ?? null) : null,
      env,
    )
    const laneLine = lane.laneAdmissionLine(branch, floor)
    if (laneLine) log(laneLine)
    const drum = drumLane.resolveTicketDrum(
      ticket.drum,
      priority ?? lane.entryPriority(cur ?? {}),
      cur ?? null,
    )
    // Proof-GT ring-fence (PROOF-GT-10X-RESET: d): proof_gt floors to high, background high caps to normal.
    const others = q.entries.filter(e => e.branch !== branch)
    const fenced = ringFence.fenceTicketLane(
      streamKeyOf(ticket.stream || branch),
      { priority: floor.priority, drum: floor.priority === 'high' ? drum : drumLane.NO_DRUM },
      ringFence.proofGtTicketQueued(others),
    )
    if (fenced.moved)
      log(
        `PRIORITY_RINGFENCED branch=${branch} from=${fenced.moved.from} to=${fenced.priority} lane=${fenced.moved.lane}`,
      )
    const fields = {
      stream: streamKeyOf(ticket.stream || branch),
      preflightVerified: ticket.preflightVerified === true,
      skipPreflightReview: ticket.skipPreflightReview === true,
      nonKernel: ticket.nonKernel === true, // isNonKernelBranch at enqueue (fast lane); absent = kernel
      claimedP0s, // Fixes-post-merge ids of the head's commits (branchLaneFacts)
      docsOnly: ticket.docsOnly === true, // gate classifier at enqueue (merge-batch-docs-lane.mts); absent = code
      gateLane, // lane-homogeneous claims (merge-train-lane-hint.mts); null = rides either lane
      opusReviewSha: SHA_RE.test(String(ticket.opusReviewSha || ''))
        ? (ticket.opusReviewSha ?? null)
        : null,
      lease: upsertTicketLease(cur ?? null, sha, leaseSource), // retires / records `cur.derivedLease`
      landing: landing ?? ticketLanding(cur?.landing),
      slice: reslice.declaredSlice(q, branch, ticket.resliceOf ?? null) ?? cur?.slice ?? null,
      drum: floor.priority === 'high' ? drum : drumLane.NO_DRUM, // only a high ticket feeds a drum lane
      // Typed pre-enqueue fact of this head (`unverified` gates solo). Of a branch whose gate failed, a new head that
      // nothing checked, or whose container suites gave way, is unverified too: a repair is no proof.
      preEnqueue: size.earlierHeadFailedGate(cur, sha)
        ? afterGateFailure(standing.fact)
        : standing.fact,
    }
    const self = { branch, stream: fields.stream, slice: fields.slice, state: 'queued' }
    for (const line of reslice.supersedeSameSha(q, same, fields, at)) log(line)
    for (const line of reslice.retireOlderSlices(q, self, at)) log(line)
    if (cur && cur.sha === sha) {
      // Same head: only ever ADD facts (a bare discovery re-enqueue never erases a worker's attestation).
      cur.stream = ticket.stream ? fields.stream : cur.stream
      cur.preflightVerified = cur.preflightVerified || fields.preflightVerified
      if (fields.skipPreflightReview) cur.skipPreflightReview = true
      cur.nonKernel = fields.nonKernel
      cur.claimedP0s = fields.claimedP0s
      cur.docsOnly = fields.docsOnly || cur.docsOnly === true // same head: an unclassified re-enqueue keeps it
      cur.gateLane = fields.gateLane ?? gateHint.ticketGateLane(cur) // same head: an unhinted re-enqueue keeps it
      cur.opusReviewSha = fields.opusReviewSha || cur.opusReviewSha
      cur.lease = fields.lease
      cur.landing = fields.landing
      cur.slice = fields.slice
      cur.drum = fields.drum
      cur.preEnqueue = fields.preEnqueue // the head's latest check (a re-check of the same head replaces it)
      Object.assign(cur, { priority: fenced.priority, laneAdmission: floor })
      if (cur.state === 'queued') keepEarliestAsk(cur, checkAskedAt, at)
      const mainSha = SHA_RE.test(String(ticket.mainSha || '')) ? ticket.mainSha : null
      const flake = flakeRetryRearms(cur, sha, rearm) // the head's one flake re-arm: main need not move
      if (
        !flake &&
        cur.state === 'failed' &&
        mainSha &&
        !SHA_RE.test(String(cur.failedMainSha ?? ''))
      ) {
        // A failure that recorded no main (a reclaim-exhausted dead claim) anchors to the first main a same-head
        // enqueue observes: it re-arms only once main moves past that, never on this enqueue.
        Object.assign(cur, { failedMainSha: mainSha, updatedAt: at })
        return { ...cur, enqueued: false }
      }
      if (!flake && (cur.state !== 'failed' || !mainSha || mainSha === cur.failedMainSha))
        return { ...cur, enqueued: false }
      // A head that already landed (red-revert re-opened it, `landedSha` kept) is in main's history: re-gating it
      // could only settle a NOOP "landing" of reverted work. Only a new head (the re-applied fix) re-arms it.
      if (SHA_RE.test(String(cur.landedSha ?? ''))) {
        log(
          `REARM_REFUSED_LANDED_HEAD branch=${branch} sha=${sha} landed=${cur.landedSha} status=${cur.status}`,
        )
        return { ...cur, enqueued: false }
      }
      // First-enqueue-to-land: one requeue row per re-arm (merge-train-first-enqueue.mts).
      const repair = !!ticket.repairBinding
      const first = carryFirstEnqueue(cur, { sha, at, flake, repair, checkAskedAt })
      Object.assign(cur, {
        ...first,
        refusedHead: null,
        state: 'queued',
        attempts: 0,
        infraFaults: 0,
        status: null,
        reason: '',
        logPath: null,
      })
      if (flake) {
        log(
          `REARM_FLAKE_RETRY branch=${branch} sha=${sha} failed_main=${cur.failedMainSha ?? 'unknown'} ` +
            '(non-kernel cross-host flake: one re-arm per head)',
        )
        cur.flakeRearmSha = sha
      }
      // enqueuedAt = this re-arm (enqueue-to-land / queue-wait); firstEnqueuedAt keeps the first enqueue.
      Object.assign(cur, {
        failedMainSha: null,
        claimedBy: null,
        claimedAt: null,
        enqueuedAt: at,
        updatedAt: at,
      })
      return { ...cur, enqueued: true }
    }
    const entry: Omit<TrainEntry, 'failedMainSha'> = {
      branch,
      sha,
      ...fields,
      priority: fenced.priority,
      laneAdmission: floor,
      state: 'queued',
      attempts: 0,
      infraFaults: 0, // head-class infra faults of this head (merge-infra-verdict settleRow, bounded by RETRY_BUDGET)
      enqueuedAt: at,
      // Earliest enqueue since the last landing + one row per re-queue (merge-train-first-enqueue.mts).
      ...carryFirstEnqueue(cur, {
        ...{ sha, at, flake: false, repair: !!ticket.repairBinding },
        checkAskedAt,
      }),
      refusedHead: null,
      updatedAt: at,
      status: null,
      reason: '',
      logPath: null,
      failure: size.earlierGateFailure(cur, sha) as TicketFailure | null, // a repair's earlier gate failure (pass-rate sample)
      landedSha: null,
      flakeRearmSha: null, // a new head has not spent its one flake re-arm
      // A live claim on the old head keeps gating: recorded, never nulled (merge-train-superseded-claim.mts).
      supersededClaim: superseded.supersededClaimOf(cur, sha),
    }
    if (cur) Object.assign(cur, entry, { claimedBy: null, claimedAt: null })
    else q.entries.push(entry as TrainEntry) // `failedMainSha` is stored by its first settle
    return { ...(entry as TrainEntry), enqueued: true }
  })
}
