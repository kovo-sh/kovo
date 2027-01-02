/**
 * Merge train: auto-repair orphaned failed branches (single owner).
 *
 * A `failed` queue entry whose status is GATE_FAILED / CONFLICT_DEFERRED with NO live owner (no process holding
 * its per-stream repair claim and no live `kovo-dispatch` serving this queue's state dir that declares the stream
 * AND still has a live descendant working it: the shared predicate in merge-train-dispatch-owners.mts) gets exactly
 * one detached repair dispatch per branch. It is eligible at once when no live dispatcher even declares its stream
 * (the train also sweeps right after a cycle settles a ticket failed); while a declaring dispatcher is alive but
 * not working it (it may still repair the ticket itself) the sweep waits until the ticket idled one sweep interval.
 * The dispatch is `kovo-dispatch.mjs --dag <one-node manifest> --auto-merge`. The node keeps the ticket's recorded
 * landing `lease` (globs + allowLedgers), so the repair lands through the same pre-landing lease gate and post-run
 * lease audit as the original DAG node. An unleased ticket (a hand enqueue: `lease: null`) gets a lease derived from its
 * branch diff (merge-train-orphan-derived-lease.mts; recorded apart as `derivedLease`) and repairs the same way; one
 * whose diff is unreadable escalates `unleased_branch`. A ticket enqueued before leases were recorded (no `lease`
 * field) is never repaired unattended (ORPHAN_REPAIR_DEFERRED).
 *
 * Route: a GATE_FAILED ticket goes through the dispatcher's bounded gate-repair decision (kovo-dispatch-gate-repair.mts
 * `unclassifiedBounceRepair`, fed the ticket's gate log, main-red.lock and its persisted `orphanRepairRounds`): an
 * `auto_repair` verdict dispatches exactly that one Opus round with the rendered brief (`--auto-repair 0`: the round
 * is the whole budget); an escalation (or a ticket with no gate log: `unknown_gate_failure`) dispatches nothing, is
 * ledgered on the ticket (`orphanRepairEscalation`, never re-dispatched at that sha) and in the --status ledger
 * (ORPHAN_REPAIR_ESCALATED), and files one `pull` coord-backlog row. Every other status runs `--auto-repair 1` with
 * the orphan brief: `model: opus, allowKernel` + `--kernel-review` when the branch diff touches a kernel-manifest
 * file (or the diff is unknown: fail closed to the kernel lane), else no `model` (the dispatcher's
 * non-kernel implement default) with `--pool auto`.
 *
 * Ownership: the sweeper takes the stream's repair claim (proves no live owner and serializes concurrent
 * sweepers; no cross-bot subsystem lock: merge-train-orphan-lock.mts), records
 * a `orphanRepairPendingSha` / `orphanRepairPendingAt` marker under the queue lock, then
 * releases the claim BEFORE spawning so the dispatch's own resume claim succeeds. Only a confirmed spawn (a
 * child pid) promotes the marker to `orphanRepairAt` / `orphanRepairSha`. The next sweep checks a finished
 * dispatch's own log output for a pre-run rejection and refunds it before considering exhausted budgets.
 * The persisted launch metadata lets this work even if the launching sweeper already exited. The budget bounds
 * attempts to one per branch across shas (a repair always pushes new shas; a CONFLICT_DEFERRED one re-arms when main
 * changes a conflicting file: merge-train-orphan-budget.mts); a live dispatch is visible in the
 * process table thereafter. The budget resets when the ticket lands or is removed from the queue. A spent branch that
 * fails again at a new sha is surfaced once per sha: `ORPHAN_REPAIR_EXHAUSTED branch=… sha=…` plus a ledger
 * record (`orphanRepairExhaustedSha` dedupes it), and is never re-dispatched unattended (a GATE_FAILED one escalates
 * `round_budget_exhausted` through the bounded decision instead). Any failure between the
 * marker and admission (kernel diff, manifest read, brief write, spawn, dispatch rejection) clears the marker, prints
 * `ORPHAN_REPAIR_FAILED branch=… reason=…` and appends that record to `<state>/dispatch-rejections.jsonl`
 * (the `merge-queue-daemon.mjs --status` silent-failure ledger), so the next sweep retries. A ticket no repair can be
 * built from (merge-train-orphan-ticket.mts: a malformed or train-regenerated-only lease, an undispatchable stream, an
 * illegal lane) fails the same every sweep: it spends the round and is surfaced ORPHAN_REPAIR_EXHAUSTED once. A pending marker
 * left by a sweeper that died mid-attempt goes stale after one sweep interval and is retried too. A refunded dispatch
 * rejection, or a dispatch that never wrote a dispatcher line while the head never moved (`dispatch_died_before_output`
 * when silent, else `dispatch_never_started <line>`: e.g. a refused systemd scope),
 * is a `setup` head fault (the repair dispatch never ran) settled through the fault-kind table
 * (merge-infra-verdict settleRow, counted in `orphanRepairInfraFaults`): after RETRY_BUDGET of them the branch's
 * budget stays spent and it is surfaced ORPHAN_REPAIR_EXHAUSTED instead of being re-dispatched every sweep. A dispatch
 * refused over the job itself (`launchRefusal`) is no such fault: it escalates `repair_refused` at once.
 *
 * Repair hand-off: once a launched dispatch has exited (no pre-run rejection), a ticket still `failed` at its sha
 * while the branch head moved past it means the repair committed but its head never re-entered the queue. The sweep
 * enqueues that head (`ORPHAN_REPAIR_ENQUEUED`), so ORPHAN_REPAIR_EXHAUSTED only ever names a repaired head that
 * failed again. A head it cannot hand off (unreadable, rewritten, out of the ticket's lease, enqueue error) is an
 * `ORPHAN_REPAIR_FAILED reason=repair_head_unqueued:<why>` ledger record instead. A head ANY other writer moved (a
 * target-branch repair, a dispatcher's own repair round, a worker push) is enqueued by the same hand-off once quiet
 * and unowned (`REQUEUE_MOVED_HEAD`, merge-train-requeue-moved-head.mts), before any repair at the old sha.
 *
 * Rebuilds: a ticket whose stream has a live newer `-rN` / `-nrN` rebuild (a declaring dispatcher, or a queued,
 * in-flight or landed ticket) is skipped, `ORPHAN_REPAIR_SKIPPED reason=rebuild_live` once per ticket
 * (merge-train-orphan-rebuild.mts). A cutover-shaped stream's brief carries a `## Deliverable Check`
 * (repair-deliverable-check.mts) so the dispatch brief lint admits it.
 *
 * Supersession: a failed CONFLICT_DEFERRED ticket whose stream family (merge-train-operator `streamFamilyOf`) has a
 * landed ticket on another branch that it does not contain, with the same changed-file set (the deferred head vs its
 * main fork point; the landed head vs main just before its landing merge), settles `superseded` / DROPPED through
 * the operator drop path (`CONFLICT_SUPERSEDED`), naming the landed sha. Otherwise it is repaired as before.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { clipBytes } from './kovo-dispatch-compact-output.mts'
import { kernelLaneOf } from './kernel-lane.mts'
import { literalLeaseFiles } from './kovo-dispatch-kernel-launch.mts'
import { type OrphanTicket, orphanTicket } from './merge-train-orphan-ticket.mts'
import { buildOrphanRepairBrief, orphanRepairLogTail } from './merge-train-orphan-brief.mts'
import { refusedHeadVerdict } from './pre-enqueue-deferral.mts'
import { openP0Of } from './merge-train-priority.mts'
import {
  deriveBranchLease,
  recordDerivedLease,
  scopeOrphanTicket,
} from './merge-train-orphan-derived-lease.mts'
import {
  type DispatchLaunch,
  type DispatchObservation,
  orphanDispatchArgs,
  orphanDispatchManifest,
  spawnDetachedDispatch,
  writeOrphanBrief,
} from './merge-train-orphan-dispatch.mts'
import { liveDispatchOriginals, repairDeliverableCheck } from './repair-deliverable-check.mts'
import {
  liveRebuildOf,
  type RebuildSkip,
  settleRebuildSkip,
} from './merge-train-orphan-rebuild.mts'
import {
  branchHead,
  handOffMovedHead,
  requeueMovedHeads,
} from './merge-train-requeue-moved-head.mts'
import { dispatchEnd, dispatchFault, launchRefusal } from './merge-train-orphan-dispatch-log.mts'
import { acquireBrokerClaim, type BrokerClaim } from './kovo-dispatch-repair-claim.mts'
import { kernelRepairBlock } from './kovo-dispatch-repair-brief.mts'
import {
  type EscalateDecision,
  type EscalationReason,
  unclassifiedBounceRepair,
} from './kovo-dispatch-gate-repair.mts'
import { announceEscalation, fileEscalationRow } from './merge-train-orphan-escalation-row.mts'
import {
  liveDispatchDeclares,
  liveDispatchOwners,
  liveDispatchOwns,
  type ProcessRow,
  readProcessTable,
} from './merge-train-dispatch-owners.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import {
  ancestry,
  changedFiles,
  landedChangedFiles,
  recordOrphanRepairFailure,
} from './merge-train-orphan-lock.mts'
import {
  chargeRejection,
  type ConflictAttempt,
  conflictAttempt,
  exhaustedSurfaced,
  REPAIR_MARKERS,
  rearmConflictRepairs,
  refuseRepair,
  surfaceExhausted,
} from './merge-train-orphan-budget.mts'
import { REVERTED_RED_STATUS } from './merge-train-red-revert.mts'
import { fileRepeatFailureClasses } from './merge-train-failure-classes.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { RETRY_BUDGET } from './merge-infra-verdict.mts'
import { applySupersede, landedFamilySiblings, sameFileSet } from './merge-train-operator.mts'
import { repairBindingEnv } from './merge-train-repair-binding.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void

/** One merge-train queue entry (the fields this sweep reads / writes). */
export interface QueueEntry {
  branch: string
  sha: string
  stream: string
  state: string
  status: string | null
  reason: string
  logPath: string | null
  updatedAt: string
  failedMainSha?: string | null
  failure?: { readonly summary?: string } | null
  /** Landing lease recorded at enqueue (null = unleased); absent on tickets enqueued before leases were recorded. */
  lease?: TicketLease | null
  /**
   * The orphan sweep's repair lease for an unleased ticket (merge-train-orphan-derived-lease.mts), derived from the
   * branch diff at `sha`. Never `lease`: only the owner's enqueue lease fences a moved head or a re-enqueue.
   */
  derivedLease?: DerivedLease
  /** Merge-train lane recorded at enqueue (merge-train-priority.mts `entryPriority`; absent = `normal`). */
  priority?: unknown
  /** How that lane was admitted (`admitTicketLane`): an operator reason rides the repair (`keptOperatorReason`). */
  laneAdmission?: unknown
  /** Post-merge ids the head's commits fix (merge-train-claimed-p0s.mts). */
  claimedP0s?: readonly string[]
  orphanRepairAt?: string
  orphanRepairSha?: string
  orphanRepairPendingAt?: string
  orphanRepairPendingSha?: string
  /** Newest failing sha already surfaced as ORPHAN_REPAIR_EXHAUSTED (the branch's repair budget was spent). */
  orphanRepairExhaustedSha?: string
  /** A CONFLICT_DEFERRED ticket's conflict set surfaced with orphanRepairExhaustedSha (its exhausted key). */
  orphanRepairExhaustedFiles?: readonly string[]
  /** A CONFLICT_DEFERRED ticket's last spawned repair: main + its conflicting paths (the re-arm record). */
  orphanRepairConflict?: ConflictAttempt
  /** Refunded dispatch rejections charged to the branch (settleRow `setup` faults, bounded by RETRY_BUDGET). */
  orphanRepairInfraFaults?: number
  /** Repair rounds dispatched for the branch (the bounded gate-repair budget; persisted across daemon restarts). */
  orphanRepairRounds?: number
  /** The GATE_FAILED sha whose bounded-repair decision escalated, and its typed reason: never dispatched. */
  orphanRepairEscalation?: {
    readonly sha: string
    readonly reason: EscalationReason
    readonly detail: string
  }
  /** Pushed landing tip of a landed ticket (merge-train-settlement.mts `markLanded`); null / absent on legacy landings. */
  landedSha?: string | null
  /** A moved head unqueued by a fact of its own, surfaced once until the next push (merge-train-requeue-moved-head). */
  movedHeadUnqueuedSha?: string
  /** The last `enqueueBranch` refusal reported for a moved head: retried every sweep, re-reported only on change. */
  movedHeadRefusal?: { readonly sha: string; readonly why: string }
  /** A live `-rN` / `-nrN` rebuild skip already reported for this sha (merge-train-orphan-rebuild.mts). */
  orphanRepairRebuildSkip?: RebuildSkip
}
/** merge-train-queue `ticketLease`: a leased DAG node's globs + effective ledger exemption. */
export interface TicketLease {
  readonly globs: readonly string[]
  readonly allowLedgers: boolean
}
/** A repair lease the orphan sweep derived from the ticket's branch diff at `sha` (re-derived per sha). */
export interface DerivedLease extends TicketLease {
  readonly sha: string
}
type OrphanQueueEntry = QueueEntry & { orphanRepairDispatch?: DispatchObservation }
interface Queue {
  entries: OrphanQueueEntry[]
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { queuePath, queueStateDir, readQueue, withQueue } = (await import(
  sibling('./merge-train-queue-store.mts')
)) as {
  queuePath(env: Env): string
  queueStateDir(env: Env): string
  readQueue(file: string): Queue
  withQueue<T>(file: string, mutate: (q: Queue) => T): T
}
const kernelReview = (await import(sibling('./kovo-dispatch-kernel-review.mjs'))) as {
  branchChangedFiles(repo: string, branch: string): string[] | null
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
  loadKernelManifest(repo: string): Set<string>
}

/** Failure statuses an unattended repair dispatch can fix (DROPPED / HELD_DECISION / BLOCKED_KERNEL_REVIEW /
 *  MAIN_RED need a human or the main-red lane). */
export const ORPHAN_REPAIR_STATUSES: readonly string[] = Object.freeze([
  'GATE_FAILED',
  'CONFLICT_DEFERRED',
  'STATIC_COLLISION', // merge-train-queued-recheck.mts: a queued branch collides with a sibling that landed
  REVERTED_RED_STATUS, // a landing reverted off a red main (merge-train-red-revert.mts): re-apply + fix
])
/** No gate log: a pre-gate block (e.g. STALE_REVERT) still carries its recorded reason; only a bare ticket is unknown. */
const noGateLog = (e: QueueEntry): EscalateDecision => {
  const recorded = (e.failure?.summary || e.reason || '').trim()
  return recorded
    ? { kind: 'escalate', reason: 'pre_gate_block', detail: clipBytes(recorded) }
    : {
        kind: 'escalate',
        reason: 'unknown_gate_failure',
        detail: 'the ticket recorded no gate log',
      }
}
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** Kernel-lane paths touched by `branch` vs main (manifest entries ∪ `src/server/kernel/**` ∪ the manifest);
 *  null when the diff is unavailable. */
export function kernelDiff(repo: string, branch: string): string[] | null {
  const changed = kernelReview.branchChangedFiles(repo, branch)
  if (!changed) return null
  return kernelReview.kernelLaneFilesTouched(changed, kernelReview.loadKernelManifest(repo))
}

/**
 * The ticket left the train's transient states (`queued`, `in_flight`): only then is an exited repair dispatch's
 * outcome final. Reading it mid-gate would drop the dispatch observation while its repair head is still unknown.
 */
const settledTicket = (e: QueueEntry) => e.state !== 'queued' && e.state !== 'in_flight'

const pendingFresh = (e: QueueEntry, nowMs: number, intervalMs: number) =>
  e.orphanRepairPendingSha === e.sha &&
  nowMs - Date.parse(e.orphanRepairPendingAt ?? '') < intervalMs

/** Test-and-set the (branch, sha) pending marker under the queue lock; false when no longer eligible. */
function markOrphanRepairPending(
  file: string,
  entry: QueueEntry,
  { nowMs, intervalMs }: { nowMs: number; intervalMs: number },
): boolean {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === entry.branch)
    if (!e || e.sha !== entry.sha || !sweepOwed(e)) return false
    if (pendingFresh(e, nowMs, intervalMs)) return false
    Object.assign(e, {
      orphanRepairPendingAt: new Date(nowMs).toISOString(),
      orphanRepairPendingSha: e.sha,
    })
    return true
  })
}

/** How one marked attempt ends: a spawned dispatch, a retryable failure, or a ticket no repair can be built from. */
type RepairSettle =
  | {
      readonly kind: 'spawned'
      readonly at: string
      readonly observation?: DispatchObservation
      readonly conflict: ConflictAttempt | undefined
    }
  | { readonly kind: 'failed' }
  | { readonly kind: 'unpreparable'; readonly at: string }

/** A launched repair dispatch (its child exists): settled after the claim hand-off. */
interface SpawnedRepair {
  readonly pid: number
  readonly dispatchedAt: string
  readonly observation: DispatchObservation | undefined
  readonly conflict: ConflictAttempt | undefined
}

/**
 * Clear this sweep's pending marker; a spawned or unpreparable attempt spends a round (an unpreparable one also marks
 * its sha surfaced: never re-tried). True when the round was spent; a newer sha's state is never touched.
 */
function settleOrphanRepair(file: string, entry: QueueEntry, outcome: RepairSettle): boolean {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === entry.branch)
    if (!e || e.orphanRepairPendingSha !== entry.sha) return false
    delete e.orphanRepairPendingAt
    delete e.orphanRepairPendingSha
    if (outcome.kind === 'failed' || e.sha !== entry.sha) return false
    const orphanRepairRounds = repairRounds(e) + 1
    Object.assign(e, { orphanRepairAt: outcome.at, orphanRepairSha: e.sha, orphanRepairRounds })
    if (outcome.kind === 'unpreparable') e.orphanRepairExhaustedSha = e.sha
    else {
      if (outcome.observation) e.orphanRepairDispatch = outcome.observation
      if (outcome.conflict) e.orphanRepairConflict = outcome.conflict
      else delete e.orphanRepairConflict
    }
    return true
  })
}

/** The branch's one unattended repair was dispatched (at any sha) and the ticket has not landed since. */
const repairBudgetSpent = (e: QueueEntry) => e.orphanRepairSha !== undefined
const hasRepairMarker = (e: OrphanQueueEntry) => REPAIR_MARKERS.some(k => e[k] !== undefined)
/** A failed orphan in a repairable status (age and budget are checked by the callers). */
const repairableFailure = (e: QueueEntry) =>
  e.state === 'failed' && ORPHAN_REPAIR_STATUSES.includes(String(e.status))
const gateFailure = (e: QueueEntry) => e.status === MERGE_STATUS.GATE_FAILED
/** Rounds spent; a repair dispatched before rounds were counted (`orphanRepairSha` only) spent its one round. */
const repairRounds = (e: QueueEntry) => e.orphanRepairRounds ?? (repairBudgetSpent(e) ? 1 : 0)
/** Still owed a sweep decision: an unspent budget, or a gate failure at a new sha after its round (it escalates). */
const sweepOwed = (e: OrphanQueueEntry) =>
  repairableFailure(e) &&
  e.orphanRepairEscalation?.sha !== e.sha &&
  (!repairBudgetSpent(e) ||
    (gateFailure(e) &&
      !e.orphanRepairDispatch &&
      e.orphanRepairSha !== e.sha &&
      e.orphanRepairExhaustedSha !== e.sha))
/** The ticket has not changed for at least one sweep interval. */
const idleFor = (e: QueueEntry, nowMs: number, intervalMs: number) =>
  nowMs - Date.parse(e.updatedAt) >= intervalMs

/**
 * Failed entries eligible by status and per-branch repair budget. Age and ownership are checked by the sweep:
 * an undeclared failure is eligible at once, a declared one only once idle (see the module doc).
 */
export function orphanCandidates(
  queue: Queue,
  { intervalMs, nowMs }: { intervalMs: number; nowMs: number },
): QueueEntry[] {
  return queue.entries.filter(e => sweepOwed(e) && !pendingFresh(e, nowMs, intervalMs))
}

type ConflictSets = ReadonlyMap<string, readonly string[]>
/** Spent-budget orphans failing at a sha (a conflict: sha + conflict set `c`) not yet surfaced exhausted. */
function exhaustedOrphans(queue: Queue, nowMs: number, intervalMs: number, c: ConflictSets) {
  return queue.entries.filter(
    e =>
      repairableFailure(e) &&
      !gateFailure(e) && // a gate failure escalates through the bounded decision (sweepOwed)
      idleFor(e, nowMs, intervalMs) &&
      repairBudgetSpent(e) &&
      !e.orphanRepairDispatch &&
      e.orphanRepairSha !== e.sha &&
      !exhaustedSurfaced(e, c),
  )
}

/** A landed ticket earns a fresh repair budget: clear its markers (no write when none are set). */
function resetLandedRepairBudgets(file: string, queue: Queue): void {
  if (!queue.entries.some(e => e.state === 'landed' && hasRepairMarker(e))) return
  withQueue(file, q => {
    for (const e of q.entries) if (e.state === 'landed') for (const k of REPAIR_MARKERS) delete e[k]
  })
}

/** Surface each spent-budget orphan once per failing sha (a conflict: per sha + conflict set) instead of re-dispatching. */
function surfaceExhaustedOrphans(
  file: string,
  env: Env,
  o: { nowMs: number; intervalMs: number; say: Say; conflicts: ConflictSets },
): void {
  const { nowMs, say, conflicts } = o
  const fresh = withQueue(file, q =>
    exhaustedOrphans(q, nowMs, o.intervalMs, conflicts).map(e => {
      e.orphanRepairExhaustedSha = e.sha
      const files = conflicts.get(e.branch)
      if (e.status === MERGE_STATUS.CONFLICT_DEFERRED && files) e.orphanRepairExhaustedFiles = files
      return { ...e }
    }),
  )
  for (const e of fresh) {
    const message =
      `orphan auto-repair budget spent (repair dispatched at ${String(e.orphanRepairSha).slice(0, 12)}); ` +
      `${e.status} again at ${e.sha.slice(0, 12)} — needs an owner`
    surfaceExhausted(env, e, { line: `status=${e.status}`, message, nowMs, say })
  }
}

export interface OrphanSweepDeps {
  readonly repo: string
  readonly intervalMs: number
  readonly env?: Env
  readonly file?: string
  readonly now?: () => number
  readonly say?: Say
  readonly processTable?: () => readonly ProcessRow[]
  readonly acquireClaim?: (stream: string) => Pick<BrokerClaim, 'release' | 'handOff'> | null
  readonly kernelDiff?: (branch: string) => string[] | null
  readonly spawnDispatch?: (launch: DispatchLaunch) => number | DispatchObservation | undefined
}
export interface OrphanRepairJob {
  readonly stream: string
  readonly branch: string
  readonly sha: string
  readonly kernel: boolean
  /** A bounded gate-repair round (module doc: Route). */
  readonly bounded: boolean
  readonly args: readonly string[]
  readonly promptFile: string
  readonly pid: number
}

/** One sweep: dispatch a repair for every unowned orphan (injectable deps for tests). */
export function sweepOrphanRepairs(deps: OrphanSweepDeps): OrphanRepairJob[] {
  const { repo, intervalMs, env = process.env, file = queuePath(env) } = deps
  if (!Number.isFinite(intervalMs) || intervalMs < 0)
    throw new Error(
      `sweepOrphanRepairs: intervalMs must be a non-negative number (got ${intervalMs})`,
    )
  const say = deps.say ?? ((line: string) => process.stderr.write(`${line}\n`))
  const nowMs = (deps.now ?? Date.now)()
  const queue = readQueue(file)
  const dir = join(queueStateDir(env), 'orphan-repairs')
  let table: readonly ProcessRow[] | undefined
  const readTable = deps.processTable ?? (() => readProcessTable('/proc', env))
  const processes = () => (table ??= readTable())
  resetLandedRepairBudgets(file, queue)
  try {
    // Systemic-fix rule 6: a failure class repeating across branches gets one coordinator backlog ticket.
    fileRepeatFailureClasses({ queue, repo, stateDir: queueStateDir(env), env, nowMs, say })
  } catch (err) {
    say(`merge-train: FAILURE_CLASS_SWEEP_FAILED ${errText(err)} (orphan repairs continue)`)
  }
  reconcileDispatches()
  settleSupersededConflicts()
  let liveOwners: ReturnType<typeof liveDispatchOwners> | undefined
  const owners = () => (liveOwners ??= liveDispatchOwners(processes()))
  const acquireClaim = deps.acquireClaim ?? ((s: string) => acquireBrokerClaim(s, { env, say }))
  // Any other writer's moved head re-enters the queue (merge-train-requeue-moved-head.mts): never repaired at the old sha.
  const repairInFlight = (e: OrphanQueueEntry) =>
    !!e.orphanRepairDispatch || pendingFresh(e, nowMs, intervalMs)
  const sweep = { repo, file, env, nowMs, intervalMs, say, repairInFlight, owners, acquireClaim }
  const requeued = requeueMovedHeads(sweep)
  for (const e of queue.entries) if (requeued.has(e.branch)) e.state = 'queued' // this sweep's snapshot
  const conflicts = rearmConflictRepairs({ repo, file, entries: queue.entries, withQueue, say })
  if (exhaustedOrphans(queue, nowMs, intervalMs, conflicts).length)
    surfaceExhaustedOrphans(file, env, { nowMs, intervalMs, say, conflicts })
  const candidates = orphanCandidates(queue, { intervalMs, nowMs })
  if (candidates.length === 0) return []
  const live = owners()
  if (live.unreadable.length) {
    // Scoped fail-closed: such a dispatcher owns only the failed tickets it still has live work for.
    const who = live.unreadable.map(u => `${u.pid}(${u.error})`).join(',')
    say(`merge-train: ORPHAN_REPAIR_OWNER_UNREADABLE dispatcher manifest(s): ${who}`)
  }
  const diff = deps.kernelDiff ?? ((branch: string) => kernelDiff(repo, branch))
  const out: OrphanRepairJob[] = []
  for (const stored of candidates) {
    const entry = { ...stored, stream: streamKeyOf(stored.stream || stored.branch) } // legacy `agents/<x>` keys
    if (liveDispatchOwns(live, entry)) continue
    const rebuild = liveRebuildOf(entry, { live, entries: queue.entries })
    if (rebuild) {
      if (settleRebuildSkip(file, entry, rebuild, withQueue))
        say(
          `merge-train: ORPHAN_REPAIR_SKIPPED reason=rebuild_live stream=${entry.stream} rebuild=${rebuild}`,
        )
      continue
    }
    // A declaring dispatcher may still repair it itself: only an idle ticket is taken from it.
    if (!idleFor(entry, nowMs, intervalMs) && liveDispatchDeclares(live, entry)) continue
    if (entry.lease === undefined) {
      say(
        `merge-train: ORPHAN_REPAIR_DEFERRED branch=${entry.branch} reason=lease_unrecorded (re-enqueue to repair)`,
      )
      continue
    }
    const claim = acquireClaim(entry.stream) // one owner per branch; no cross-bot lock (merge-train-orphan-lock.mts)
    if (!claim) continue
    // An unleased ticket repairs under a lease derived from its diff; an underivable one escalates (nothing spawns).
    const scope = scopeOrphanTicket(repo, entry)
    let marked = false
    try {
      let job: Omit<OrphanRepairJob, 'pid'> | undefined
      try {
        marked = markOrphanRepairPending(file, entry, { nowMs, intervalMs })
        if (!marked) continue
        if (scope.kind === 'underivable') {
          escalateOrphan(entry, scope.escalation)
          continue
        }
        if (
          scope.kind === 'derived' &&
          !withQueue(file, q => recordDerivedLease(q.entries, entry.branch, scope.lease))
        )
          throw new Error('derived lease not recorded: the ticket moved or took a lease meanwhile')
        const ticket = orphanTicket(entry, scope.kind === 'derived' ? scope.lease : null)
        if (ticket.kind === 'unpreparable') {
          spendUnpreparable(entry, ticket.reason) // fails the same on every sweep: one spent round, surfaced once
          continue
        }
        const prepared = prepareJob(entry, ticket, dir, diff(entry.branch), {
          env,
          repo,
          queueDir: dirname(file),
          say,
          processes,
        })
        if (prepared.kind === 'escalate' && prepared.reason === 'red_main_lock') {
          settleOrphanRepair(file, entry, { kind: 'failed' }) // a fact about main, not this head: the next sweep retries
          say(`merge-train: ORPHAN_REPAIR_DEFERRED branch=${entry.branch} reason=red_main_lock`)
          continue
        }
        if (prepared.kind === 'escalate') {
          escalateOrphan(entry, prepared) // under the claim: concurrent sweepers escalate once
          continue
        }
        job = prepared.job
      } finally {
        if (!job) claim.release() // no spawn: this daemon is never recorded as the claim's holder
      }
      const ready = job // handOff records the spawned dispatch (which takes the claim itself) as the holder
      const launched = claim.handOff(() => spawnJob(entry, ready))
      settleSpawned(entry, ready, launched) // after handOff: a settle throw never restores an ended holder
      out.push({ ...ready, pid: launched.pid })
    } catch (err) {
      if (!marked) throw err // queue lock / claim failure: nothing pending, the caller logs ORPHAN_SWEEP_FAILED
      const reason = errText(err)
      settleOrphanRepair(file, entry, { kind: 'failed' })
      reportFailure(entry, reason, JSON.stringify(reason))
    }
  }
  return out

  function reconcileDispatches(): void {
    const launched = queue.entries.filter(e => e.state !== 'landed' && e.orphanRepairDispatch)
    if (launched.length === 0) return
    const running = new Set(processes().map(p => p.pid))
    for (const entry of launched) {
      const observation = entry.orphanRepairDispatch
      if (!observation || running.has(observation.pid)) continue
      // An exited repair is settled only against a terminal ticket: a queued / in-flight one is revisited later.
      if (!settledTicket(entry)) continue
      const stream = streamKeyOf(entry.branch)
      const logFile = join(dir, `${stream}.log`)
      const unmoved = () => branchHead(repo, entry.branch) === entry.sha
      const end = dispatchEnd(logFile, observation.logOffset, unmoved)
      const refusal = launchRefusal(end)
      const fault = dispatchFault(end)
      const settled = withQueue(file, q => {
        const current = q.entries.find(e => e.branch === entry.branch)
        const launch = current?.orphanRepairDispatch
        if (
          !current ||
          !launch ||
          launch.pid !== observation.pid ||
          launch.logOffset !== observation.logOffset ||
          current.orphanRepairAt !== entry.orphanRepairAt ||
          !settledTicket(current)
        )
          return false
        delete current.orphanRepairDispatch
        if (refusal) return refuseRepair(current, refusal)
        return fault ? chargeRejection(current) : 'settled'
      })
      if (!settled) continue
      if (refusal) {
        const refused = { ...entry, stream, sha: entry.orphanRepairSha ?? entry.sha }
        const escalation = escalationOf(refused, refusal)
        announceEscalation(escalation, fileEscalationRow(escalation))
        continue
      }
      if (end.kind === 'log_unreadable')
        reportFailure({ ...entry, stream }, end.detail, JSON.stringify(end.detail))
      if (!fault) {
        delete entry.orphanRepairDispatch
        enqueueRepairHead(entry, stream)
        continue
      }
      // Keep the current sweep's snapshot marked so any retry starts on the following sweep.
      const { reason, printed } = fault
      const sha = entry.orphanRepairSha ?? entry.sha
      reportFailure({ ...entry, stream, sha }, reason, printed)
      const message = `orphan repair dispatch failed to run ${RETRY_BUDGET} times (last ${reason}) — needs an owner`
      if (settled === 'exhausted')
        surfaceExhausted(env, { ...entry, sha }, { line: `reason=${printed}`, message, nowMs, say })
    }
  }

  /** A finished repair whose commits moved the branch past its still-failed ticket: enqueue that head. */
  function enqueueRepairHead(launched: QueueEntry, stream: string): void {
    const cur = readQueue(file).entries.find(e => e.branch === launched.branch)
    if (!cur || cur.state !== 'failed' || cur.orphanRepairAt !== launched.orphanRepairAt) return
    const binding = { branch: cur.branch, dispatchedAt: String(launched.orphanRepairAt) }
    const io = { repo, file, env, nowMs, say, as: { kind: 'orphan_repair', binding } as const }
    handOffMovedHead({ ...cur, stream }, branchHead(repo, cur.branch), io)
  }

  /** A bounded-repair escalation: one `pull` backlog row, the typed reason on the ticket and the --status ledger. */
  function escalateOrphan(entry: QueueEntry, d: EscalateDecision): void {
    const escalation = escalationOf(entry, d)
    const row = fileEscalationRow(escalation)
    withQueue(file, q => {
      const e = q.entries.find(x => x.branch === entry.branch)
      if (!e || e.orphanRepairPendingSha !== entry.sha) return
      delete e.orphanRepairPendingAt
      delete e.orphanRepairPendingSha
      if (e.sha === entry.sha)
        e.orphanRepairEscalation = { sha: e.sha, reason: d.reason, detail: d.detail }
    })
    announceEscalation(escalation, row)
  }

  function escalationOf(entry: QueueEntry, decision: EscalateDecision) {
    const { stream, branch, sha } = entry
    const leaseGlobs = entry.lease?.globs ?? []
    const at = new Date(nowMs).toISOString()
    return { repo, env, stream, branch, sha, leaseGlobs, decision, at, say }
  }

  /** Failed CONFLICT_DEFERRED tickets whose family already landed the same file set settle superseded. */
  function settleSupersededConflicts(): void {
    for (const e of queue.entries) {
      if (e.state !== 'failed' || e.status !== MERGE_STATUS.CONFLICT_DEFERRED) continue
      const siblings = landedFamilySiblings(queue, e.branch)
      if (siblings.length === 0) continue
      const mine = changedFiles(repo, 'refs/heads/main', e.sha)
      const by = siblings.find(
        s =>
          ancestry(repo, s.sha, e.sha) === false && sameFileSet(mine, landedChangedFiles(repo, s)),
      )
      if (!by) continue
      const at = new Date(nowMs).toISOString()
      if (!withQueue(file, q => applySupersede(q, e, by, at))) continue
      e.state = 'superseded' // this sweep's snapshot: never repaired / surfaced below
      const landed = (by.landedSha || by.sha).slice(0, 12)
      say(`merge-train: CONFLICT_SUPERSEDED branch=${e.branch} by=${by.branch} landed=${landed}`)
    }
  }

  /** Launch the repair dispatch; throws only while no child exists (BrokerClaim.handOff's contract). */
  function spawnJob(entry: QueueEntry, job: Omit<OrphanRepairJob, 'pid'>): SpawnedRepair {
    const dispatchedAt = new Date(nowMs).toISOString() // = the ticket's orphanRepairAt (settleOrphanRepair)
    const conflict = conflictAttempt(repo, entry) // the main this repair merges (the CONFLICT_DEFERRED re-arm record)
    const launch = {
      stream: job.stream,
      repo,
      args: job.args,
      env: repairBindingEnv(env, { branch: entry.branch, dispatchedAt }),
      logFile: join(dir, `${job.stream}.log`),
      say,
    }
    const dispatched = deps.spawnDispatch
      ? deps.spawnDispatch(launch)
      : spawnDetachedDispatch(launch)
    const observation = typeof dispatched === 'object' ? dispatched : undefined
    const pid = observation?.pid ?? dispatched
    if (typeof pid !== 'number') throw new Error('dispatch spawn returned no pid')
    return { pid, dispatchedAt, observation, conflict }
  }

  function settleSpawned(
    entry: QueueEntry,
    job: Omit<OrphanRepairJob, 'pid'>,
    { pid, dispatchedAt, observation, conflict }: SpawnedRepair,
  ): void {
    settleOrphanRepair(file, entry, { kind: 'spawned', at: dispatchedAt, observation, conflict })
    say(
      `merge-train: ORPHAN_REPAIR stream=${job.stream} branch=${job.branch} sha=${job.sha.slice(0, 12)} ` +
        `status=${entry.status} route=${routeLabel(job)} pid=${pid}`,
    )
  }

  /** An unpreparable ticket (merge-train-orphan-ticket.mts): its round is spent and it is surfaced exhausted once. */
  function spendUnpreparable(entry: QueueEntry, reason: string): void {
    const at = new Date(nowMs).toISOString()
    if (!settleOrphanRepair(file, entry, { kind: 'unpreparable', at })) return
    const message = `orphan repair unpreparable (${reason}); repair budget spent — needs an owner`
    surfaceExhausted(env, entry, { line: `reason=${JSON.stringify(reason)}`, message, nowMs, say })
  }

  function reportFailure(entry: QueueEntry, reason: string, printedReason: string): void {
    const at = new Date(nowMs).toISOString()
    recordOrphanRepairFailure(
      env,
      {
        ts: at,
        stream: entry.stream,
        streams: [entry.stream],
        reason: 'ORPHAN_REPAIR_FAILED',
        message: reason,
        branch: entry.branch,
        sha: entry.sha,
        pid: process.pid,
      },
      say,
    )
    say(`merge-train: ORPHAN_REPAIR_FAILED branch=${entry.branch} reason=${printedReason}`)
  }
}

/**
 * Brief + argv for one marked orphan (kernel diff unknown => kernel lane), or the bounded gate-repair escalation of a
 * GATE_FAILED one (module doc: Route).
 */
function prepareJob(
  entry: QueueEntry,
  ticket: Extract<OrphanTicket, { kind: 'dispatchable' }>,
  dir: string,
  kernelFiles: string[] | null,
  io: {
    readonly env: Env
    readonly repo: string
    readonly queueDir: string
    readonly say: (line: string) => void
    readonly processes: () => readonly ProcessRow[]
  },
): { readonly kind: 'job'; readonly job: Omit<OrphanRepairJob, 'pid'> } | EscalateDecision {
  const { lease, mergePriority, criticalReason } = ticket
  let kernel = kernelFiles === null || kernelFiles.length > 0
  let brief: string
  const bounded = gateFailure(entry)
  if (bounded) {
    if (!entry.logPath) return noGateLog(entry)
    const verdict = unclassifiedBounceRepair({
      stream: ticket.stream,
      branch: entry.branch,
      lease: lease?.globs ?? null,
      deriveLease: () => deriveBranchLease(io.repo, 'refs/heads/main', entry.sha),
      say: io.say,
      merge: { line: entry.reason, summary: entry.failure?.summary, logPath: entry.logPath },
      isRedLock: kernelRepairBlock(io.env as NodeJS.ProcessEnv) !== null, // an unreadable lock counts as held
      touchesKernel: kernel,
      priorRepairRounds: repairRounds(entry),
    })
    if (verdict.kind === 'escalate') return verdict
    kernel = verdict.decision.requiresKernelReview
    brief = verdict.brief
  } else {
    const tail = orphanRepairLogTail(entry.logPath)
    const preEnqueue = refusedHeadVerdict(io.queueDir, entry)
    brief = buildOrphanRepairBrief(entry, { tail, kernelFiles: kernelFiles ?? [], preEnqueue })
  }
  const { repo, say, processes } = io // a cutover-shaped stream's brief must carry a Deliverable Check (brief lint)
  const check = repairDeliverableCheck({
    stream: ticket.stream,
    originals: () => liveDispatchOriginals(processes(), ticket.stream),
    diff: { repo, base: 'refs/heads/main', head: entry.sha },
    tag: 'merge-train: ORPHAN_REPAIR',
    say,
  })
  if (check.kind === 'escalate') return check // deterministic: escalated once, never re-tried at this sha
  brief += check.text
  mkdirSync(dir, { recursive: true })
  const fileStem = `${ticket.stream}-${entry.sha.slice(0, 12)}`
  const promptFile = resolve(dir, `${fileStem}.md`)
  const generated = writeOrphanBrief(promptFile, brief, ticket.stream)
  const manifestFile = resolve(dir, `${fileStem}.dag.json`)
  // A kernel job's repair keeps its flag even when the branch touches no kernel file yet: its lease still names one.
  kernel ||= lease !== null && kernelLaneOf(repo, literalLeaseFiles(lease.globs)).length > 0
  const manifest = orphanDispatchManifest({
    stream: ticket.stream,
    promptFile,
    kernel,
    bounded,
    lease,
    mergePriority,
    criticalReason,
    openP0: openP0Of(entry.claimedP0s ?? [], io.env as NodeJS.ProcessEnv),
    joinHead: entry.status === MERGE_STATUS.CONFLICT_DEFERRED ? entry.sha : null,
  })
  writeFileSync(manifestFile, `${JSON.stringify(manifest, null, 2)}\n`)
  const args = orphanDispatchArgs({ manifestFile, kernel, bounded, brief: generated })
  const { branch, sha } = entry
  return {
    kind: 'job',
    job: { stream: ticket.stream, branch, sha, kernel, bounded, args, promptFile },
  }
}

const routeLabel = (j: { kernel: boolean; bounded: boolean }) =>
  `${j.kernel ? 'opus+kernel' : j.bounded ? 'opus' : 'default/pool'}${j.bounded ? '/bounded' : ''}`
