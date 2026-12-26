#!/usr/bin/env node
/**
 * Single rolling merge-train queue (one consumer owns <base>; zero MERGE_DEFERRED / BASE_MOVED races).
 *
 * Producers (workers, dispatch, the merge-queue daemon's branch discovery) `enqueueBranch()` tickets into
 * `<queue dir>/merge-train-queue.json` (lib/kovo-state-dir.mts `resolveMergeTrainQueueDir`, `queueStateDir`). Every
 * read-modify-write runs under an exclusive `flock` on `<queue>.lock` (kernel-released on process death,
 * so a crashed producer never wedges the queue) and is published by tmp + rename (readers never see a
 * torn file). The consumer (`merge-queue-daemon.mjs --once --queued-only|--drain`) claims every ready
 * ticket with `dequeueReadyBatch()`, gates one merged tip, and settles each claim with `applyBatchResults()` / `markLanded()` /
 * `markFailed()`. Settlement is a CAS on (sha, state): a re-enqueued head stays queued, and a ticket that left the
 * claimed state meanwhile (operator drop -> superseded, landed) stays put (SETTLE_SKIPPED), never revived.
 *
 * Also hosts two merge-lane helpers that must stay fail-closed:
 *   - `verifyPremergeReview()`: a `refs/notes/premerge-opus-review` note lets merge-batch skip ONLY the
 *     redundant post-merge Opus seam review, and only when the note is a concrete PASS bound to the
 *     branch's exact tree SHA AND the exact base SHA being merged onto. `skipPreflightReview` tickets only
 *     skip the PRE-merge review: without such a note they still get the post-merge Opus review.
 *     The merged-tree worker-gate and the R3-05 kernel review lane are never skipped.
 *   - `coalesceSingleTicket()`: a short-of-target claimable set waits up to KOVO_MERGE_COALESCE_MS (default 60s; 0
 *     under `node --test` unless set) ONLY while sibling `pre-enqueue-check` leases are live (0s when solo or P0),
 *     so branches finishing together share ONE merge-batch gate instead of N serial gates.
 *   - `redLockFields()` / `describeRedLock()`: structured `failed_jobs=` / `failed_tests=` diagnostics for
 *     `main-red.lock` (from `gh run view --json jobs` + the failed-job log) so repair workers dispatch
 *     without manual triage.
 *
 * CLI:
 *   node scripts/lib/merge-train-queue.mjs enqueue --branch <b> [--sha <s>] [--stream <id>] [--repo <dir>]
 *                                                  [--preflight-verified] [--opus-review-sha <s>]
 *                                                  [--priority critical|high|normal|low|p0..p3] [--critical-reason r] [--skip-check]
 *                                                  [--drum <id>]  (high only: feeds that value-stream drum lane)
 *     Runs the pre-enqueue check (pre-enqueue-check.mts: graph-selected tests + tsc on the branch merged with
 *     current main, placed on the pool) first; a failure exits 1 without a ticket. `--skip-check` (logged) is for
 *     already-gated tickets; a same-SHA re-enqueue of a queued / in-flight ticket skips it (`same_sha_ticket`).
 *     A head whose failed ticket's gate failed deterministically on a test is refused first, exit 1
 *     (`ENQUEUE_REFUSED_SAME_HEAD`, merge-train-head-refusal.mts; timing flakes never refuse), and so is a head whose
 *     last conclusive pre-enqueue check failed, `--skip-check` or not (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`).
 *     A NEW head over a GATE_FAILED record first re-runs that gate's failing test files (`failure.failedTests`);
 *     a still-failing file refuses it, exit 1 (`ENQUEUE_REFUSED_REFAIL`, pre-enqueue-refail.mts; ledgered).
 *     Before it, enqueue-autofix.mts may commit an oxfmt fix; the ticket takes the fixed sha.
 *   node scripts/lib/merge-train-queue.mjs status
 *   node scripts/lib/merge-train-queue.mjs red-lock-fields --run <gh-run-id> [--gh <bin>]
 *   enqueue / status / hold / release / drop / batch-band (and createDagMergeTrain) run only on the merge-train host
 *   named by `<state>/merge-train-host.json` (merge-train-host.mts): elsewhere the CLI forwards over ssh, in-process
 *   callers get a typed refusal, and a missing record refuses.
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
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { bootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { signalDrainerWake } from './drainer-wake.mts'
import { earlyStartRefusal } from './kovo-dispatch-dag-early-record.mts'
import { processCodeFreshness } from './merge-train-code-freshness.mts'
import { formatMergeLogClockLine } from './merge-log-clock.mts'
import { resolveKovoStatePath, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { followFreshMergeWait } from './merge-train-fresh-wait.mts'
import { describeStandingConsumer, standingConsumerPath } from './merge-train-standing-consumer.mts'
import {
  KERNEL_MANIFEST_REL,
  isTrainSpecialPath as isKernelPath,
  parseKernelManifest,
} from './kovo-dispatch-kernel-review.mjs'
import * as lane from './merge-train-priority.mts'
import * as gateHint from './merge-train-lane-hint.mts'
import { inCriticalScope, migrateLegacyOpenP0Admissions } from './merge-train-critical-scope.mts'
import { fastLaneWaitBeside } from './merge-train-fast-lane-wait.mts'
import * as drumLane from './merge-train-drum.mts'
import * as ringFence from './proof-gt-ringfence.mts'
import * as op from './merge-train-operator.mts'
import { hostHoldFacts, sweepHolds } from './merge-train-hold-sweep.mts'
import * as size from './merge-train-batch-size.mts'
import { markClaimsStopped, recordClaimStopsOnSignal } from './merge-train-claim-stop.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import * as reslice from './merge-train-reslice.mts'
import { enqueueRefusalOf, settleEnqueueRefusal } from './merge-train-enqueue-refusal.mts'
import { DEFAULT_LANDING, ticketLanding } from './merge-batch-ticket-landing.mts'
import { remergeFacts } from './merge-train-remerge-facts.mts'
import { runOnceDrain } from './merge-train-once-kick.mts'
import { runEnqueueKernelLane } from './merge-train-enqueue-kernel-lane.mts'
import {
  migrateLegacyDerivedLeases,
  ticketLeaseSource,
  upsertTicketLease,
} from './merge-train-lease-source.mts'
import { claimedP0sOf } from './merge-train-claimed-p0s.mts'
import {
  coalesceSingleTicket as coalesceTickets,
  coalesceTurn,
  coalesceWindowMs,
} from './merge-train-coalesce.mts'
export {
  COALESCE_WINDOW_MS,
  FEEDER_LEASE_KINDS,
  coalesceWindowMs,
  countFeederLeases,
} from './merge-train-coalesce.mts'
import { preEnqueueCheckCli } from './pre-enqueue-check.mts'
import * as docsLane from './merge-batch-docs-lane.mts'
import { rowHeadMismatch } from './merge-batch-pin.mts'
import {
  FLAKE_RETRY_REARM,
  MAIN_MOVED_REARM,
  flakeRetryRearms,
  rearmRefusal,
  repoRefusalIo,
  sameHeadRefusal,
} from './merge-train-head-refusal.mts'
import { gateLogFailedTests } from './pre-enqueue-refail.mts'
import { preEnqueueStanding } from './pre-enqueue-deferral.mts'
import {
  carryFirstEnqueue,
  noteRefusedHead,
  queueAgeStart,
  settleRequeue,
} from './merge-train-first-enqueue.mts'
import { dropSupersededP0Tickets } from './post-merge-p0-superseded.mts'
import {
  describeRedLock,
  diagnoseCiRun,
  parseKvLines,
  redLockFields,
} from './merge-train-red-lock.mts'
import {
  isMergeStatus,
  LANDED_STATUSES,
  MERGE_STATUS,
  NEUTRAL_STATUSES,
  RETRY_STATUSES,
} from './merge-status.mts'
import { RETRY_BUDGET, assertNever, settleRow } from './merge-infra-verdict.mts'
import {
  recordRepairEnqueueRefusal,
  repairBindingFor,
  repairEnqueueRefusal,
} from './merge-train-repair-binding.mts'
import { movedHeadEnqueueRefusal } from './merge-train-moved-head-binding.mts'
import * as superseded from './merge-train-superseded-claim.mts'
import { assertTrainHostLocal, routeTrainCli } from './merge-train-host.mts'

// main-red.lock CI diagnosis lives in merge-train-red-lock.mts; re-exported so the queue stays its one import.
export {
  describeRedLock,
  diagnoseCiRun,
  failedTestsFromLog,
  parseRedLock,
  redLockFields,
} from './merge-train-red-lock.mts'

const SCRIPT_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
export const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'
export const PREMERGE_NOTES_REF = 'refs/notes/premerge-opus-review'
/** Re-queue budget: dequeues a ticket (or sweeps a recall-queue item) may spend on RETRY_STATUSES (merge-status.mts);
 *  the train's ONE retry budget (merge-infra-verdict RETRY_BUDGET), which also bounds a head's repeating infra faults. */
export const MAX_ATTEMPTS = RETRY_BUDGET
const LOCK_WAIT_SEC = 15
/** `code` of the error `withQueue` throws when the queue flock stays busy past LOCK_WAIT_SEC (transient, never final). */
export const QUEUE_LOCK_BUSY = 'EMERGEQUEUELOCKBUSY'
const SHA_RE = /^[0-9a-f]{40}$/
const PLACEHOLDER_REVIEWERS = new Set(['', 'self', 'tbd', 'none', 'claude', 'opus', 'unknown'])
const COALESCE_MS = 50
/** CLI verbs that read / write the queue: run only on the merge-train host (merge-train-host.mts routeTrainCli). */
const TRAIN_HOST_COMMANDS = new Set([
  'enqueue',
  'status',
  'batch-band',
  'force-land',
  ...op.OPERATOR_COMMANDS,
])

function log(msg) {
  process.stderr.write(`merge-train-queue: ${msg}\n`)
}

/** The queue dir: lib/kovo-state-dir.mts `resolveMergeTrainQueueDir` (the state root, else the gate dir). */
export function queueStateDir(env = process.env) {
  return resolveMergeTrainQueueDir(env)
}

export function queuePath(env = process.env) {
  return join(queueStateDir(env), 'merge-train-queue.json')
}

/**
 * The ONE standing-consumer liveness record path for the queue at `queuePath(env)`: the `--daemon` consumer that
 * drains this queue writes it (merge-queue-daemon.mjs) and ticket waiters read it (createDagMergeTrain).
 */
export function queueStandingConsumerPath(env = process.env) {
  return standingConsumerPath(queueStateDir(env))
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
export function acquireQueueLock(lockPath, waitSeconds = 0) {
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
    log(`notice — could not write lock owner file: ${err.message}`)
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
        if (err.code !== 'ENOENT') log(`notice — could not remove lock owner file: ${err.message}`)
      }
      closeSync(fd)
    },
  }
}

function emptyQueue() {
  return { schema: QUEUE_SCHEMA, updatedAt: null, entries: [] }
}

/** Operator hold (merge-train-operator.mts `applyHold`) under the queue flock; returns the new hold. */
export function setHold(branch, untilLanded, reason, file = queuePath()) {
  return withQueue(file, q =>
    op.applyHold(q, branch, untilLanded, reason, new Date().toISOString()),
  )
}

/** Operator drop (merge-train-operator.mts `applyDrop`) under the queue flock; returns the dropped ticket count. */
export function dropBranch(branch, reason, file = queuePath()) {
  return withQueue(file, q => op.applyDrop(q, branch, reason, new Date().toISOString()))
}

/** Read the queue (no lock). Missing -> empty; a corrupt file is a hard error (never silently reset). */
export function readQueue(file = queuePath()) {
  if (!existsSync(file)) return emptyQueue()
  const data = JSON.parse(readFileSync(file, 'utf8'))
  if (!data || data.schema !== QUEUE_SCHEMA || !Array.isArray(data.entries)) {
    throw new Error(`merge-train queue ${file} has an unexpected schema; refusing to overwrite it`)
  }
  migrateLegacyDerivedLeases(data.entries) // pre-0a648f0fa derived `lease` -> `derivedLease` (persisted on next write)
  migrateLegacyOpenP0Admissions(data.entries) // retired critical `open_p0` admission -> `high` (STRICT-CRITICAL)
  return data
}

/** Run `mutate(queue)` under the queue flock and atomically publish any change. Returns mutate's value. */
export function withQueue(file, mutate) {
  const lock = acquireQueueLock(`${file}.lock`, LOCK_WAIT_SEC)
  if (!lock)
    throw Object.assign(
      new Error(`merge-train queue lock ${file}.lock busy for ${LOCK_WAIT_SEC}s`),
      {
        code: QUEUE_LOCK_BUSY,
      },
    )
  const landed = []
  let out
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
 * `entries`' PID liveness: a claimant PID is live only while every claim it holds still names its boot and start time
 * (`claimOwner`, boot-safe-lock.mts), so a PID recycled after a reboot never keeps a claim. A recheck owner passes its
 * fact's recorded `owner` identity (a reused PID reads dead); a legacy owner-less fact or pre-boot-id claim keeps the
 * bare PID probe.
 */
const pidAliveIn =
  entries =>
  (pid, owner = null) =>
    ownerAlive(pid, owner) &&
    entries.every(e => e.claimedBy !== pid || ownerAlive(pid, parseBootIdentity(e.claimOwner)))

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
 * `ticket.rearm` (merge-train-head-refusal.mts `RearmRequest`, default `main-moved`): a `flake-retry` re-arms a failed
 * same head ONCE despite an unmoved main and records it on the ticket (`flakeRearmSha`; kernel-branch-flake-retry.mts).
 * Pre-enqueue standing (pre-enqueue-deferral.mts, the verdict ledger beside the queue file): a head whose last
 * conclusive pre-enqueue check FAILED is refused unchanged (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`); every admitted
 * ticket carries its head's typed `preEnqueue` fact (`unverified` gates solo; `--status` shows it).
 * A new head over a live in-flight claim records that claim (`supersededClaim`, merge-train-superseded-claim.mts).
 * A head that may still hold unlanded upstream code of an early start in `repo` is refused unchanged
 * (`ENQUEUE_REFUSED_EARLY_START`, kovo-dispatch-dag-early-record.mts).
 */
export function enqueueBranch(
  ticket,
  {
    file = queuePath(),
    now = () => new Date().toISOString(),
    env = process.env,
    repo = process.cwd(),
  } = {},
) {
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
  if (ticket.repairBinding && ticket.remergeBinding)
    throw new Error('enqueueBranch: repairBinding and remergeBinding are exclusive')
  const parkBinding = ticket.repairBinding ?? ticket.remergeBinding ?? null
  if (moved && (parkBinding || moved.branch !== branch))
    throw new Error(
      'enqueueBranch: movedHeadBinding must bind this branch and excludes repair / remerge bindings',
    )
  const early = earlyStartRefusal(repo, branch, sha)
  return withQueue(file, q => {
    const at = now()
    const cur = q.entries.find(e => e.branch === branch)
    if (early) return (log(early), { branch, sha, ...cur, enqueued: false, refused: early })
    // A bound re-enqueue re-checks its park decision HERE, under the lock: an orphan repair dispatched before an
    // operator parked the ticket (merge-train-repair-binding), or a moved head read off a failed ticket an operator
    // dropped / parked since (merge-train-moved-head-binding), never re-arms it.
    const refused = parkBinding
      ? repairEnqueueRefusal(cur, parkBinding)
      : moved && movedHeadEnqueueRefusal(cur, moved)
    if (refused) return { ...cur, enqueued: false, refused }
    const standing = preEnqueueStanding(dirname(file), branch, sha)
    if (standing.kind === 'refused') {
      noteRefusedHead(cur, sha, at) // the next admitted head re-queues with cause pre_enqueue_refusal
      return (log(standing.line), { branch, sha, ...cur, enqueued: false, refused: standing.line })
    }
    // One commit, one gate: another branch's ticket at this SHA is retired or refuses this one (merge-train-reslice).
    const same = reslice.sameShaVerdict(q, { branch, sha, cur })
    if (same.kind === 'refused') return (log(same.line), { branch, sha, ...cur, ...same.ticket })
    // One admission point: main-red / operator reason / tooling ride critical; an open P0 floors to high.
    const base = reslice.higherPriority(
      priority ?? lane.entryPriority(cur ?? {}),
      same.facts.priority,
    )
    const floor = lane.admitTicketLane(
      { ...ticket, claimedP0s },
      base,
      priority === null ? cur : null,
      env,
    )
    if (lane.laneAdmissionLine(branch, floor)) log(lane.laneAdmissionLine(branch, floor))
    const drum = drumLane.resolveTicketDrum(
      ticket.drum,
      priority ?? lane.entryPriority(cur ?? {}),
      cur,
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
      claimedP0s, // Fixes-post-merge / Closes-post-review ids of the head's commits (branchLaneFacts)
      docsOnly: ticket.docsOnly === true, // gate classifier at enqueue (merge-batch-docs-lane.mts); absent = code
      gateLane, // lane-homogeneous claims (merge-train-lane-hint.mts); null = rides either lane
      opusReviewSha: SHA_RE.test(String(ticket.opusReviewSha || '')) ? ticket.opusReviewSha : null,
      lease: upsertTicketLease(cur ?? null, sha, leaseSource), // retires / records `cur.derivedLease`
      landing: landing ?? ticketLanding(cur?.landing),
      slice: reslice.declaredSlice(q, branch, ticket.resliceOf ?? null) ?? cur?.slice ?? null,
      drum: floor.priority === 'high' ? drum : drumLane.NO_DRUM, // only a high ticket feeds a drum lane
      preEnqueue: standing.fact, // typed pre-enqueue fact of this head (`unverified` gates solo)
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
      cur.preEnqueue = standing.fact // the head's latest check (a re-check of the same head replaces it)
      Object.assign(cur, { priority: fenced.priority, laneAdmission: floor })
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
      const first = carryFirstEnqueue(cur, { sha, at, flake, repair: !!ticket.repairBinding })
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
    const entry = {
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
      ...carryFirstEnqueue(cur, { sha, at, flake: false, repair: !!ticket.repairBinding }),
      refusedHead: null,
      updatedAt: at,
      status: null,
      reason: '',
      logPath: null,
      failure: size.earlierGateFailure(cur, sha), // a repair's earlier gate failure (pass-rate sample)
      landedSha: null,
      flakeRearmSha: null, // a new head has not spent its one flake re-arm
      // A live claim on the old head keeps gating: recorded, never nulled (merge-train-superseded-claim.mts).
      supersededClaim: superseded.supersededClaimOf(cur, sha),
    }
    if (cur) Object.assign(cur, entry, { claimedBy: null, claimedAt: null })
    else q.entries.push(entry)
    return { ...entry, enqueued: true }
  })
}

/**
 * Claim up to min(`max`, adaptive N <= SOLO_ROUNDS_BUDGET x `soloSlots` (null: default slots), claimed lane's pass-rate size) queued
 * tickets oldest first for ONE rolling cycle (merge-train-batch-size.mts; BATCH_SIZE). Dead claims reclaimed first.
 * Oldest = `queueAgeStart` (merge-train-first-enqueue.mts): a conflict repair keeps its place, a gate failure does not.
 * Only the highest ready lane is claimed (merge-train-priority.mts lane, non-kernel fast lane + starvation rules).
 * A queued `fix-p0-<id>` ticket whose P0 closed meanwhile is settled SUPERSEDED, never claimed.
 * Open post-merge reviews never hold a claim (`DECISION: REVIEW-LIMIT-2`): they block release cuts only.
 * `criticalOnly`: claim only `critical` tickets of that scope (merge-train-critical-scope.mts): the critical lane
 * (merge-train-critical-lane.mts) claims `emergency` ones only.
 * `admit(entry)`: claim only admitted tickets (the cycle landing, merge-batch-ticket-landing.mts); the rest stay queued.
 * A claimant claiming as itself records an external stop on its claims (merge-train-claim-stop.mts).
 * Unverified tickets (pre-enqueue-deferral.mts): a lead claims alone and the others stay queued; it never holds the
 * train: while it gates, a speculative candidate stacks on it (merge-train-speculative.mts), discarded if it fails.
 * `role`: a head claim (default) or a speculative candidate stacked on a head of a pass-rate lane: a candidate on a
 * rest head is the kernel class when one is ready (merge-train-priority.mts `kernelLeads`, REST-BEFORE-KERNEL-HEAD).
 * `holdFacts`: the git / dispatcher facts dead operator holds are swept with (null: host facts, cwd repo).
 * A ticket whose check re-runs (`recheck_pending`, merge-train-unverified-recheck.mts) is left queued while its owner
 * lives, so the verified tickets behind it are claimed and batched (`recheckPendingHold`).
 */
export function dequeueReadyBatch({
  file = queuePath(),
  max = Infinity,
  claimant = process.pid,
  now = Date.now,
  soloSlots = null,
  env = process.env,
  criticalOnly = /** @type {false | import('./merge-train-critical-scope.mts').CriticalScope} */ (
    false
  ),
  admit = () => true,
  holdFacts = /** @type {import('./merge-train-hold-sweep.mts').HoldFacts | null} */ (null),
  role = /** @type {import('./merge-train-priority.mts').ClaimRole} */ (lane.HEAD_CLAIM),
  // A red batch's kept members these tickets re-gate with (merge-batch-top-up.mts): they count against the size.
  joins = /** @type {readonly import('./merge-train-queue.d.mts').MergeTrainTicket[]} */ ([]),
} = {}) {
  return withQueue(file, q => {
    const at = new Date().toISOString()
    const pidAlive = pidAliveIn(q.entries)
    for (const line of size.reclaimDeadClaims(q.entries, pidAlive, at)) log(line)
    for (const line of dropSupersededP0Tickets(q.entries, env, at)) log(line) // closed P0 fix-forwards
    // Dead / expired operator holds (merge-train-hold-sweep.mts): HOLD_AUTO_RELEASED / HOLD_EXPIRED
    for (const line of sweepHolds(q, holdFacts ?? hostHoldFacts(process.cwd(), env, now())))
      log(line)
    const prior = superseded.supersededClaimHold(q.entries, pidAlive) // old-head gates still running
    for (const line of prior.lines) log(line)
    const rechecks = size.recheckPendingHold(q.entries, pidAlive) // re-checking unverified tickets stay queued
    for (const line of rechecks.lines) log(line)
    const waiting = new Set([...rechecks.pending, ...prior.held])
    for (const e of q.entries) {
      const adm = e.state === 'queued' ? op.branchAdmission(q, e.branch) : null
      if (adm?.kind !== 'held') continue
      waiting.add(e.branch) // operator hold: claimed once its target lands or the hold is released
      log(`${op.heldLine(adm.hold)} (left queued)`)
    }
    const queued = q.entries
      .filter(e => e.state === 'queued' && !waiting.has(e.branch))
      .filter(e => (!criticalOnly || inCriticalScope(e, criticalOnly)) && admit(e))
      .filter(e => !joins.length || size.mayJoinRetest(e, joins))
      .sort((a, b) => queueAgeStart(a).localeCompare(queueAgeStart(b)))
    const aging = { boostMs: lane.priorityAgeBoostMs(env), nowMs: lane.queueClockMs(q.entries) }
    const drum = drumLane.readActiveDrum(env) // the DBR engine's active drum (never throws)
    const sel = lane.selectPriorityBatch(
      queued,
      lane.queueLastLane(q),
      Infinity,
      aging,
      drumLane.activeDrumId(drum),
    )
    const sweeps = lane.queueNonKernelSweeps(q) // non-kernel fast lane + its kernel starvation guard
    const fullSweeps = gateHint.queueFullSweeps(q) // gate-lane split + its FULL starvation guard
    // One class (kernel | non-kernel) and one gate lane (FULL | scoped) unless a P0 claim.
    const claim = lane.composeClaim(sel, { nonKernel: sweeps, full: fullSweeps }, role)
    const bound = size.sizeReadyBatch(q, soloSlots, now(), claim.lane) // that pass-rate lane's own size
    const solo = size.isolateUnverified(claim.tickets) // an unverified ticket is never grouped
    const ready = solo.tickets.slice(0, Math.max(0, Math.min(max, bound.n) - joins.length))
    if (ready.length && joins.length) {
      // No batch of its own: the lane rotation and the starvation guards count claimed batches only.
      log(`${size.formatBatchSizeLine(bound, ready.length, queued.length)} joins=${joins.length}`)
    } else if (ready.length) {
      if (solo.line) log(solo.line)
      q.lastLane = sel.lane
      q.lastClaim = { lane: sel.lane, rider: lane.claimedRider(ready, sel)?.branch ?? null, at } // --status
      q.consecutiveNonKernelSweeps = lane.nextNonKernelSweeps(sweeps, sel.picked, ready)
      q.consecutiveFullSweeps = gateHint.nextFullSweeps(fullSweeps, sel.picked, ready)
      if (drumLane.drumStateLine(drum)) log(drumLane.drumStateLine(drum))
      log(size.formatBatchSizeLine(bound, ready.length, queued.length))
      log(
        lane.formatClaimLine(ready, sel, q.consecutiveNonKernelSweeps) +
          gateHint.gateLaneClaimTag(ready, q.consecutiveFullSweeps) +
          lane.claimRoleTag(role),
      )
    }
    for (const e of ready) {
      Object.assign(e, {
        state: 'in_flight',
        claimedBy: claimant,
        claimOwner: bootIdentity(claimant),
        claimedAt: at,
        updatedAt: at,
        attempts: (e.attempts || 0) + 1,
      })
      delete e.claimStop // a fresh claim: an earlier claimant's stop record is settled
      if (joins.length) e.joinedBatch = joins[0].joinedBatch ?? joins[0].claimedAt
      else delete e.joinedBatch
    }
    if (ready.length && claimant === process.pid) {
      const record = sig =>
        withQueue(file, ({ entries }) => markClaimsStopped(entries, claimant, sig))
      recordClaimStopsOnSignal(file, record, log)
    }
    // `drumLead`: a drum / non-P0 batch's lead (merge-batch-piggyback.mts ejects its piggybacked riders first).
    return ready.map(e => ({ ...e, drumLead: lane.isPiggybackLead(sel, e) }))
  })
}

/** Tickets the next dequeueReadyBatch() could claim (queued + in-flight claims of a dead consumer). */
export function claimableTickets(file = queuePath()) {
  return claimable(file)
}
export function claimableCount(file = queuePath()) {
  return claimable(file).length
}
/**
 * Is a `critical` ticket of `scope` (`any` | `emergency`, merge-train-critical-scope.mts) claimable now? The critical
 * lane polls `emergency`; the speculation polls both (merge-train-speculative.mts).
 * @param {string | undefined} file
 * @param {import('./merge-train-critical-scope.mts').CriticalScope} scope
 */
export function criticalClaimable(file, scope) {
  return claimable(file ?? queuePath()).some(e => inCriticalScope(e, scope))
}
const claimable = file => {
  const q = readQueue(file) // the tickets dequeueReadyBatch leaves queued are not claimable
  const pidAlive = pidAliveIn(q.entries)
  const prior = superseded.supersededClaimHold(q.entries, pidAlive) // a read: never written back
  const rechecking = size.recheckPendingHold(q.entries, pidAlive).pending // a read: never written back
  const waits = e =>
    op.activeHold(q, e.branch) || rechecking.has(e.branch) || prior.held.has(e.branch)
  return q.entries.filter(
    e => (e.state === 'queued' && !waits(e)) || (e.state === 'in_flight' && !pidAlive(e.claimedBy)),
  )
}

/** coalesceSingleTicket (lib/merge-train-coalesce.mts) over this queue's claimable tickets and target batch. */
export function coalesceSingleTicket({ file = queuePath(), ...opts } = {}) {
  return coalesceTickets({
    ...opts,
    claimable: () => claimable(file),
    targetBatchSize: () => size.coalesceTargetSize(readQueue(file), Date.now()),
    log,
  })
}

const CLAIMED = ['in_flight'] // settle CAS `from`: a consumer's claim (dequeueReadyBatch) ...
const LIVE = ['queued', 'in_flight'] // ... or any live ticket (a pushed landing, the stall sweeper)
/** `requeue` (settleRequeue kind): required when `patch` re-queues the ticket, so every re-queue stamps requeues[].at. */
function settle(q, landed, branch, sha, patch, from, requeue = null) {
  if ((patch.state === 'queued') !== (requeue !== null))
    throw new Error(
      `settle ${branch}: a re-queue needs a requeue kind (state=${patch.state} requeue=${requeue})`,
    )
  const e = q.entries.find(x => x.branch === branch)
  if (!e) return false
  // A claimant settle of a superseded old-head claim (merge-train-superseded-claim.mts) ends it, whatever the ticket's
  // head; a settle that may not end a claim (queuedOnly: `from` lacks in_flight) leaves the live old-head gate held.
  if (from.includes('in_flight') && superseded.settleSupersededClaim(e, sha))
    log(`SUPERSEDED_CLAIM_ENDED branch=${branch} sha=${String(sha).slice(0, 12)} cause=settled`)
  if (e.sha !== sha) return false // re-enqueued at a newer head while in flight: leave it queued
  if (e.state === 'landed' && patch.state === 'landed') return true // settled at its push: cycle end is a no-op
  if (!from.includes(e.state)) {
    log(`SETTLE_SKIPPED branch=${branch} state=${e.state} want=${patch.state}`)
    return false
  }
  const at = new Date().toISOString()
  if (requeue) settleRequeue(e, requeue, patch.status ?? null, at)
  Object.assign(e, patch, { claimedBy: null, updatedAt: at })
  delete e.claimStop // settled: no claim left for a stop record to describe
  delete e.claimOwner
  for (const line of reslice.retireSettledSlices(q, e, e.updatedAt)) log(line)
  if (patch.state === 'landed') landed.push(branch)
  return true
}

/** `from`: the states a ticket settles from (default any live ticket; force-land settles a `failed` one). */
export function markLanded(branch, sha, { file = queuePath(), landedSha = '', from = LIVE } = {}) {
  const reason = landedSha ? `landed ${landedSha}` : ''
  // `landedSha` (the pushed landing tip) is the landing record red-revert maps first-parent history through.
  const patch = { state: 'landed', status: 'MERGED', reason, landedSha: landedSha || null }
  return withQueue(file, (q, landed) => settle(q, landed, branch, sha, patch, from))
}

/** Per-attempt facts a terminal real verdict clears: `infraFaults` > 0 on a failed ticket means its LAST attempt was an
 *  infra fault (force-land's `no_verdict`), and `logPath` / `mainRed` are always the last attempt's. */
const VERDICT_CLEARS_ATTEMPT = Object.freeze({ infraFaults: 0, logPath: null, mainRed: null })

export function markFailed(
  branch,
  sha,
  { file = queuePath(), status = 'FAILED', reason = '', mainSha, queuedOnly = false },
) {
  const failure = failureRecord(
    { branch, sha },
    { status, reason, logPath: null },
    'failed',
    mainSha,
    [],
  )
  // A real verdict: it replaces every per-attempt fact of an earlier attempt (an infra retry's `infraFaults` and gate
  // log, a stale `mainRed`), so force-land never reads an earlier attempt's no-verdict as this verdict's.
  const patch = {
    state: 'failed',
    status,
    reason,
    failedMainSha: mainSha,
    failure,
    ...VERDICT_CLEARS_ATTEMPT,
  }
  // queuedOnly (merge-train-queued-recheck.mts): a ticket a consumer claimed meanwhile is never failed under it.
  return withQueue(file, (q, landed) =>
    settle(q, landed, branch, sha, patch, queuedOnly ? ['queued'] : LIVE),
  )
}

/** A merge-batch row's base-red tests (settleFail's classification); absent / malformed: none known, so the refail
 *  set keeps every failing test (fail closed). */
function rowBaseRedTests(r) {
  return Array.isArray(r.baseRedTests) ? r.baseRedTests.filter(t => typeof t === 'string') : []
}

function verdictPatch(r, attempts, infraFaults) {
  // `mainRed`: merge-batch's structured red-main fact (MAIN_RED_UNKNOWN); every verdict overwrites a stale one.
  const base = {
    status: r.status,
    reason: r.note || '',
    logPath: r.logPath || null,
    mainRed: r.mainRed || null,
  }
  if (LANDED_STATUSES.includes(r.status)) {
    const landedSha = r.status === MERGE_STATUS.MERGED && SHA_RE.test(String(r.sha)) ? r.sha : null
    return [{ ...base, state: 'landed', landedSha }, 'landed']
  }
  if (NEUTRAL_STATUSES.includes(r.status))
    return [
      { ...base, state: 'queued', attempts: Math.max(0, attempts - 1) },
      'requeued',
      'neutral',
    ]
  // An infra fault named no verdict: re-queued with the attempt refunded, until a head fault spends RETRY_BUDGET.
  const infra = settleRow(r, infraFaults)
  switch (infra.kind) {
    case 'verdict':
      break
    case 'infra_retry':
      return [
        {
          ...base,
          state: 'queued',
          attempts: Math.max(0, attempts - 1),
          infraFaults: infra.infraFaults,
        },
        'requeued',
        'infra_retry',
      ]
    case 'infra_exhausted':
      return [
        {
          ...base,
          state: 'failed',
          infraFaults: infra.infraFaults,
          reason: `infra retry budget exhausted after ${infra.infraFaults} fault(s) on this head: ${base.reason}`,
        },
        'failed',
      ]
    default:
      return assertNever(infra)
  }
  // A terminal real verdict clears an earlier attempt's infra faults (a re-queued one keeps the head's budget).
  if (!RETRY_STATUSES.includes(r.status))
    return [{ ...base, state: 'failed', infraFaults: 0 }, 'failed']
  if (attempts < MAX_ATTEMPTS) return [{ ...base, state: 'queued' }, 'requeued', 'retry']
  return [
    {
      ...base,
      state: 'failed',
      infraFaults: 0,
      reason: `re-queue budget exhausted after ${attempts} attempt(s): ${base.reason}`,
    },
    'failed',
  ]
}

/** Shepherd-readable record of the latest rejecting verdict (GATE_FAILED / CONFLICT_DEFERRED / BLOCKED_KERNEL_REVIEW
 *  ...); landed clears it bar a repair's earlier-head gate failure (`size.earlierGateFailure`, applyBatchResults),
 *  neutral re-queues (red main, dry-run) keep the previous record. */
function failureRecord(claim, patch, bucket, mainSha, baseRedTests) {
  if (NEUTRAL_STATUSES.includes(patch.status)) return undefined
  const { status, logPath, reason: summary } = patch
  return {
    branch: claim.branch,
    sha: claim.sha,
    failedMainSha: mainSha || null,
    status,
    logPath,
    summary,
    // The re-enqueue refail check's input (pre-enqueue-refail.mts), minus merge-batch's base-red classification.
    failedTests: gateLogFailedTests(logPath, baseRedTests),
  }
}

const HEAD_MISMATCH_PATCH = Object.freeze({
  state: 'failed',
  status: MERGE_STATUS.MISSING,
  logPath: null,
  mainRed: null,
  infraFaults: 0,
})

/**
 * Settle every claimed ticket from a merge-batch summary `results` array in ONE locked write.
 * MERGED/NOOP -> landed; RETRY_STATUSES (conflict / base moved / ff race / ...) -> re-queued (until MAX_ATTEMPTS);
 * red-main / MAIN_RED / dry-run / an `infra_fault` row -> re-queued without spending an attempt (a head's repeating infra
 * fault ends failed after RETRY_BUDGET: merge-infra-verdict settleRow); everything else -> failed.
 * Also folds a sized-lane batch's outcome into that lane's adaptive batch size (`q.batchSize` | `q.kernelBatchSize`).
 */
export function applyBatchResults(claimed, results, { file = queuePath(), mainSha }) {
  const byBranch = new Map((results || []).map(r => [r.branch, r]))
  return withQueue(file, (q, landed) => {
    const out = { landed: [], requeued: [], failed: [], stale: [] }
    for (const c of claimed) {
      const row = byBranch.get(c.branch)
      const r = isMergeStatus(row?.status)
        ? row
        : { status: MERGE_STATUS.UNRESOLVED, note: 'no valid merge-batch verdict' }
      const cur = q.entries.find(x => x.branch === c.branch)
      const attempts = cur ? cur.attempts || 0 : 0
      // A row naming another head than the claim (merge-batch-pin.mts) never settles it landed: failed, typed.
      const moved = rowHeadMismatch(c.sha, r)
      const [patch, bucket, requeue = null] = moved
        ? [{ ...HEAD_MISMATCH_PATCH, reason: moved }, 'failed']
        : verdictPatch(r, attempts, cur ? cur.infraFaults || 0 : 0)
      patch.failedMainSha = bucket === 'failed' ? mainSha : null // fix-on-sight: re-gate once main moves
      const failure =
        bucket === 'landed'
          ? size.earlierGateFailure(cur, c.sha)
          : failureRecord(c, patch, bucket, mainSha, rowBaseRedTests(r))
      if (failure !== undefined) patch.failure = failure
      if (settle(q, landed, c.branch, c.sha, patch, CLAIMED, requeue)) out[bucket].push(c.branch)
      else out.stale.push(c.branch)
    }
    const adapt = size.recordBatchOutcome(q, claimed, results || [])
    if (adapt) log(adapt)
    return out
  })
}

/** Put claims back (consumer crashed before producing verdicts). */
export function releaseClaims(claimed, { file = queuePath() } = {}) {
  return withQueue(file, (q, landed) => {
    for (const c of claimed) {
      const e = q.entries.find(x => x.branch === c.branch)
      const attempts = Math.max(0, (e?.attempts || 1) - 1)
      settle(q, landed, c.branch, c.sha, { state: 'queued', attempts }, CLAIMED, 'released')
    }
    return true
  })
}

/**
 * Put back ONE claim only while the queue still names that exact claim (in_flight, same sha, claimant pid and claim
 * time), compared under the same queue flock as the release: a re-claim between a caller's read and this lock (a
 * dead-claim reclaim handing the ticket to a new live claimant) is never re-queued under its running gate.
 * `'not_owned'`: the ticket was re-claimed, settled or re-headed since; left untouched.
 */
export function releaseOwnedClaim(claim, { file = queuePath() } = {}) {
  return withQueue(file, (q, landed) => {
    const e = q.entries.find(x => x.branch === claim.branch)
    const owned =
      e?.state === 'in_flight' &&
      e.sha === claim.sha &&
      e.claimedBy === claim.claimedBy &&
      e.claimedAt === claim.claimedAt
    if (!owned) return 'not_owned'
    const attempts = Math.max(0, (e.attempts || 1) - 1)
    settle(q, landed, claim.branch, claim.sha, { state: 'queued', attempts }, CLAIMED, 'released')
    return 'released'
  })
}

function gitOut(repo, args) {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', maxBuffer: 16 << 20 })
  return { ok: r.status === 0, out: (r.stdout || '').trim() }
}

const mainHead = repo =>
  gitOut(repo, ['rev-parse', '--verify', '--quiet', 'refs/heads/main^{commit}']).out
function changedPaths(repo, range) {
  const diff = gitOut(repo, ['diff', '--name-only', '--no-renames', '-z', range])
  return diff.ok ? diff.out.split('\0').filter(Boolean) : null
}

/**
 * Lane facts from the real `base...head` diff: `nonKernel` (fast lane), `trainTooling` (a non-kernel diff wholly
 * inside the merge-train tooling set: a requested `critical` is admitted, `lane.admitTicketLane`) and `claimedP0s`
 * (the `Fixes-post-merge:` / `Closes-post-review:` ids of the `base..head` commits: an open one rides critical).
 * Every enqueuer of a real head computes them here (the DAG landing, the queue CLI, merge-train-requeue-moved-head.mts).
 */
export function branchLaneFacts(repo, base, head) {
  const changed = changedPaths(repo, `${base}...${head}`)
  const nonKernel = isNonKernelBranch(repo, base, head, changed)
  return {
    nonKernel,
    trainTooling: nonKernel && lane.isTrainToolingDiff(changed),
    claimedP0s: claimedP0sOf(repo, base, head),
  }
}

function isNonKernelBranch(repo, base, head, changed) {
  if (!changed || changed.some(isKernelPath)) return false
  const branchBase = gitOut(repo, ['merge-base', base, head]).out
  try {
    return [base, branchBase, head].every(ref => {
      const manifest = gitOut(repo, ['show', `${ref}:${KERNEL_MANIFEST_REL}`])
      if (!manifest.ok) return false
      const files = parseKernelManifest(manifest.out)
      return !changed.some(path => files.has(path))
    })
  } catch (err) {
    log(`could not classify ${head.slice(0, 8)} as non-kernel: ${err.message}`)
    return false
  }
}

export function formatPremergeReviewNote({ verdict = 'PASS', tree, base, reviewer }) {
  return `premerge-opus-review/v1\nverdict=${verdict}\ntree=${tree}\nbase=${base}\nreviewer=${reviewer}\n`
}

/**
 * May merge-batch skip the per-branch Opus seam review for `branchSha` merged onto `baseSha`? Fail-closed:
 * only a concrete PASS note whose `tree=` is exactly `branchSha^{tree}` and whose `base=` is exactly
 * `baseSha` (and, when the queue ticket names one, whose commit equals `opusReviewSha`) qualifies.
 */
export function verifyPremergeReview({ repo, branchSha, baseSha, opusReviewSha = null }) {
  if (!SHA_RE.test(String(branchSha || '')) || !SHA_RE.test(String(baseSha || '')))
    return { ok: false, reason: 'non-sha input' }
  if (opusReviewSha && opusReviewSha !== branchSha)
    return { ok: false, reason: `ticket reviewed ${opusReviewSha.slice(0, 8)}, head moved` }
  const note = gitOut(repo, ['notes', `--ref=${PREMERGE_NOTES_REF}`, 'show', branchSha])
  if (!note.ok || !note.out) return { ok: false, reason: 'no premerge review note' }
  const n = parseKvLines(note.out)
  if (n.verdict !== 'PASS') return { ok: false, reason: `note verdict ${n.verdict || 'missing'}` }
  const reviewer = String(n.reviewer || '').toLowerCase()
  if (PLACEHOLDER_REVIEWERS.has(reviewer) || /[<>\s]/.test(reviewer))
    return { ok: false, reason: 'placeholder reviewer id' }
  const tree = gitOut(repo, ['rev-parse', '--verify', '--quiet', `${branchSha}^{tree}`]).out
  if (!SHA_RE.test(tree) || n.tree !== tree)
    return { ok: false, reason: 'note tree SHA does not match branch tree' }
  if (n.base !== baseSha) return { ok: false, reason: 'note base SHA does not match merge base' }
  return { ok: true, reason: `premerge review ${n.reviewer}` }
}

async function consumeCycle(base, push, remoteGate) {
  const { runQueuedBatch } = await import('../merge-batch.mjs')
  // R3-05 runs through merge-batch's single defaultKernelReview (fresh child + widened manifest); never inject
  // a train-only reviewer here (tests/merge-batch-kernel-lane-unmanifested-file.test.ts guards the drift).
  return runQueuedBatch({ base, push, remoteGate }, {})
}

/**
 * Sweep cycles until the queue has nothing claimable: each cycle claims EVERY ready ticket into one
 * merge-batch pass; tickets that arrived while the gate ran are picked up by the very next cycle.
 * Stops with CODE_STALE when merge-train code changed since load (lib/merge-train-code-freshness.mts), and with
 * YIELD_FAST_LANE while an operator `--fast-lane` waits for the flock (it lands next; the consumer resumes after).
 * `deps.sweepOrphans(point)` runs at each `cycle_start` and right `after_failure` (a cycle settled a ticket failed:
 * its repair never waits for the next interval); the standing daemon sweeps on its own timer, so it skips cycle_start.
 */
export async function drainRollingTrain(opts, deps) {
  const { acquireConsumerFlock, yieldFastLaneLine } =
    await import('./merge-train-consumer-flock.mts') // it imports us
  const cycles = []
  let sweptAfterFailure = false
  for (;;) {
    if (deps.stopped()) return { status: 'STOPPED', cycles }
    if (existsSync(deps.redLock))
      return { status: 'BLOCKED_RED_LOCK', redLock: describeRedLock(deps.redLock), cycles }
    // Cycle boundary (flock released, claims settled): never claim with merge-train code that is now stale.
    const code = (deps.codeFreshness ?? processCodeFreshness).check()
    if (code.stale)
      return { status: 'CODE_STALE', codeStale: { old: code.old, new: code.new }, cycles }
    // One clock line per cycle: a long-lived log (the standing consumer's) dates this cycle's lines no earlier than
    // its own start, never at the drain's start (merge-log-clock.mts windowing). Before the flock: it holds nothing.
    log(formatMergeLogClockLine(Date.now()))
    if (deps.sweepOrphans && !sweptAfterFailure) await deps.sweepOrphans('cycle_start') // failed + unowned -> repair
    // The one consumer acquire: an operator `--fast-lane` waiting on this flock takes the next turn.
    const acquired = acquireConsumerFlock(deps.lockPath, deps.redLock)
    if (acquired.kind === 'yield_fast_lane') {
      log(yieldFastLaneLine(acquired.fastLane))
      return { status: 'YIELD_FAST_LANE', fastLane: acquired.fastLane, cycles }
    }
    if (acquired.kind === 'busy') return { status: 'LOCK_BUSY', cycles }
    const { lock } = acquired
    // One turn per flock hold (coalesceTurn, total over every coalesce reason): claim + gate a head batch, or yield.
    let turn
    try {
      const coalesce = await (
        deps.coalesce ??
        (y => coalesceSingleTicket({ file: deps.file, stopped: deps.stopped, ...y }))
      )({ fastLaneWait: () => fastLaneWaitBeside(deps.redLock) }) // the wait yields to a fast lane too
      turn =
        coalesceTurn(coalesce) === 'yield_fast_lane'
          ? { kind: 'yield_fast_lane' } // release the flock unclaimed: never gate a normal head batch first
          : { kind: 'claim', coalesce, r: await deps.runCycle(opts) }
    } finally {
      lock.release()
    }
    if (turn.kind === 'yield_fast_lane') {
      const fastLane = fastLaneWaitBeside(deps.redLock)
      if (!fastLane) continue // the fast lane already gave up: re-run the cycle boundary checks
      log(yieldFastLaneLine(fastLane))
      return { status: 'YIELD_FAST_LANE', fastLane, cycles }
    }
    const { coalesce, r } = turn
    if (r.error) return { status: 'CYCLE_FAILED', error: r.error, cycles }
    if (!r.dequeued) return { status: cycles.length ? 'DRAINED' : 'IDLE', cycles }
    cycles.push({
      coalesce,
      dequeued: r.dequeued,
      merged: r.merged,
      settled: r.queue ? r.queue.settled : null,
      gateCalls: r.gateCalls,
      landings: r.landings,
    })
    sweptAfterFailure = !!(
      deps.sweepOrphans &&
      r.queue?.settled?.failed.length &&
      !existsSync(deps.redLock)
    )
    if (sweptAfterFailure) await deps.sweepOrphans('after_failure')
  }
}

/** Train landings push <base> to origin by default: explicit `--push`/`--no-push` wins, else push unless
 *  KOVO_MERGE_NO_PUSH=1 or the repo has no `origin` remote (hermetic local repos stay push-free). */
export function trainPush(opts, env = process.env) {
  if (typeof opts.push === 'boolean') return opts.push
  if (!opts.repo || env.KOVO_MERGE_NO_PUSH === '1') return false
  return gitOut(opts.repo, ['remote', 'get-url', 'origin']).ok
}

/** Sweep the queue to exhaustion (`--drain` / `--once --queued-only`). */
export async function runRollingTrain(opts, deps) {
  const file = deps.file || queuePath()
  const { runConsumeCycle } = await import('./merge-queue-consumer.mts') // the consumer imports us
  let stopping = false
  const onSignal = () => {
    stopping = true
  }
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  mkdirSync(dirname(file), { recursive: true })
  const stopped = () => stopping
  const windowMs = opts.coalesceMs ?? coalesceWindowMs()
  const coalesce = y => coalesceSingleTicket({ file, windowMs, stopped, ...y })
  const sweepOrphans = async () => {
    const { sweepOrphanRepairs } = await import('./merge-train-orphan-sweep.mts') // claim lib imports us
    try {
      sweepOrphanRepairs({ file, repo: opts.repo, intervalMs: opts.interval * 1000 })
    } catch (err) {
      log(`ORPHAN_SWEEP_FAILED ${err.message} (landings continue; next sweep retries)`)
    }
  }
  const full = { runCycle: runConsumeCycle, coalesce, sweepOrphans, ...deps, file, stopped }
  opts = { ...opts, push: trainPush(opts) }
  const print = r =>
    process.stdout.write(
      opts.json ? `${JSON.stringify(r)}\n` : `merge-train: ${r.status} cycles=${r.cycles.length}\n`,
    )
  try {
    const last = await drainRollingTrain(opts, full)
    print(last)
    const hasFailures = last.cycles.some(c => c.settled?.failed.length)
    return Number(
      last.status === 'CYCLE_FAILED' ||
        (opts.mode === 'drain' && last.status === 'LOCK_BUSY') ||
        (opts.mode === 'once' && hasFailures),
    )
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

/** One `enqueueBranch`: `{ kind: 'busy' }` while the queue flock is held (retry), else the upserted `ticket`. */
function tryEnqueueBranch(ticket, o) {
  try {
    return { kind: 'ticket', ticket: enqueueBranch(ticket, o) }
  } catch (err) {
    if (err?.code === QUEUE_LOCK_BUSY) return { kind: 'busy', message: err.message }
    throw err
  }
}

/** Share a daemon invocation across concurrently completing DAG nodes and wait for their exact tickets. */
export function createDagMergeTrain({ repo, env, say, lockTimeoutMs, lockPollMs }) {
  // ONE resolved queue dir: the ticket file and its consumer-liveness record (queueStandingConsumerPath) live under it.
  const file = queuePath(env)
  /** branch -> { sha, opts, since } of its last enqueue; `since` = this train's first enqueue (run-scoped). */
  const tickets = new Map()
  const startedAt = new Date().toISOString()
  let tick
  const kick = () => {
    tick ??= delay(COALESCE_MS)
      .then(async () => {
        const args = [
          join(SCRIPT_DIR, 'merge-queue-daemon.mjs'),
          '--once',
          '--queued-only',
          '--json',
        ]
        // Streamed, never buffered: an unbounded drain log never kills the drain (merge-train-once-kick.mts).
        return runOnceDrain(process.execPath, args, { cwd: repo, env, say })
      })
      .finally(() => {
        tick = undefined
      })
    return tick
  }
  const outcome = (branch, status, exit, note = '', logPath = null, mainRed = null) => {
    const line = `merge-train: ${status} ${branch}${note ? ` — ${note}` : ''}`
    say(`[kovo-dispatch] ${line}`)
    return {
      exit,
      status,
      line,
      ...(logPath ? { logPath } : {}),
      ...(mainRed ? { mainRed } : {}),
      ...(exit ? { summary: line } : {}),
    }
  }
  // Same path merge-queue-daemon.mjs checks (its child inherits `env`); never kick a sweep while present.
  const gateDir = resolveKovoStatePath('gate', env)
  const redLockFile = join(gateDir, 'main-red.lock')
  // A live `--daemon` consumer of THIS queue wakes on our enqueue and drains: waiters then only re-read their
  // ticket. One registered for another queue dir is no driver here: the waiter kicks sweeps on its own queue.
  const standingFile = queueStandingConsumerPath(env)
  // No-driver kick backoff is capped by the lone-ticket coalesce window (a sweep may hold it that long anyway).
  const backoffCapMs = coalesceWindowMs(env)
  // Long-lived waits re-enter on freshly loaded wait code when merge-train code changes (merge-train-fresh-wait.mts).
  const wait = (branch, sha) =>
    followFreshMergeWait({ lockTimeoutMs, now: Date.now, say }, step =>
      step.impl.waitForTicket(branch, sha, {
        readTicket: b => readQueue(file).entries.find(e => e.branch === b),
        redLock: () => (existsSync(redLockFile) ? describeRedLock(redLockFile) : null),
        sweepDriver: () => describeStandingConsumer(standingFile),
        backoffCapMs,
        kick,
        outcome,
        say,
        checkCode: step.checkCode,
        now: Date.now,
        sleep: delay,
        lockTimeoutMs: step.lockTimeoutMs,
        lockPollMs,
      }),
    )
  // The ONE landing wait: always keyed by the branch's CURRENT tip (rev-parsed here), never a remembered SHA.
  const enqueueTip = async (
    branch,
    {
      stream,
      preflightVerified,
      priority,
      criticalReason = null,
      drum = null,
      lease, // a typed LeaseSource (owner / derived) or undefined
      landing,
      resliceOf = null,
    },
    rearm,
    remerge,
  ) => {
    assertTrainHostLocal(dirname(file)) // off the train host: a typed refusal, never a ticket in a retired queue
    const { out: sha } = gitOut(repo, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
    if (!sha) return outcome(branch, 'MISSING', 1, 'finished branch tip does not resolve')
    const prior = tickets.get(branch)
    // A preflight attestation covers only the tree it reviewed: a rebased / repaired tip re-earns it.
    const verified = preflightVerified && (!prior || prior.sha === sha)
    const { nonKernel, trainTooling, claimedP0s } = branchLaneFacts(repo, 'main', sha)
    const skipPreflightReview = !verified && nonKernel
    if (prior && prior.sha !== sha)
      say(
        `[kovo-dispatch] MERGE_REMERGE_TIP job=${stream} pinned=${prior.sha.slice(0, 12)} ` +
          `tip=${sha.slice(0, 12)} (stale pin dropped; enqueueing the current tip)`,
      )
    const opts = {
      stream,
      preflightVerified: verified,
      priority,
      criticalReason, // admitTicketLane: a requested critical lane keeps its operator reason (never capped to high)
      drum,
      lease,
      landing,
      resliceOf,
    }
    const since = prior?.since ?? (remerge ? startedAt : new Date().toISOString())
    tickets.set(branch, { sha, opts, since })
    // An orphan repair is bound to its ticket generation; a remerge to the generation this train enqueued (since its
    // first enqueue, else since the train started): enqueueBranch re-checks an operator park under the queue lock, so
    // a drop / held decision landing while the auto-repair ran is never revived (merge-train-repair-binding.mts).
    const repairBinding = repairBindingFor(env, branch)
    const remergeBinding = remerge && !repairBinding ? { branch, dispatchedAt: since } : null
    // A busy queue flock is transient (a holder frozen mid-mutation): retry on the landing wait's poll cadence
    // within its lock budget, never settle the node on it. Only a real ticket (or the spent budget) is a result.
    const deadline = Date.now() + lockTimeoutMs
    let ticket
    for (;;) {
      const attempt = tryEnqueueBranch(
        {
          branch,
          sha,
          ...opts,
          skipPreflightReview,
          nonKernel,
          trainTooling,
          claimedP0s,
          mainSha: mainHead(repo),
          repairBinding,
          remergeBinding,
          rearm,
        },
        { file, repo },
      )
      if (attempt.kind === 'ticket') {
        ticket = attempt.ticket
        break
      }
      if (Date.now() >= deadline)
        return outcome(branch, MERGE_STATUS.LOCK_TIMEOUT, 1, `enqueue: ${attempt.message}`)
      say(
        `[kovo-dispatch] MERGE_QUEUE_LOCK_BUSY job=${stream} retry_in=${lockPollMs}ms (${attempt.message})`,
      )
      await delay(lockPollMs)
    }
    // Only a real refusal is ledgered and DROPPED; a SHA another ticket carries follows it (merge-train-enqueue-refusal).
    const refusal = enqueueRefusalOf(ticket)
    if (refusal.kind !== 'admitted')
      return settleEnqueueRefusal(refusal, { branch, sha, stream }, { env, say, wait, outcome })
    say(
      `[kovo-dispatch] MERGE_ENQUEUED job=${stream} sha=${sha.slice(0, 12)} state=${ticket.state}`,
    )
    return wait(branch, sha)
  }
  /** Re-enqueue with the first enqueue's ticket facts (see `remerge`), under the `rearm` request. */
  const reenqueue = async (branch, node, rearm) => {
    assertTrainHostLocal(dirname(file))
    const ticket = readQueue(file).entries.find(e => e.branch === branch) ?? null
    const facts = remergeFacts(branch, tickets.get(branch)?.opts ?? null, ticket, node)
    if (facts.kind !== 'refused') return enqueueTip(branch, facts.opts, rearm, true)
    const { out: sha } = gitOut(repo, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
    const rec = { branch, sha: sha || '', stream: facts.stream, message: facts.message }
    await recordRepairEnqueueRefusal(env, rec, say)
    return outcome(branch, MERGE_STATUS.DROPPED, 1, `remerge refused: ${facts.message}`)
  }
  return {
    enqueue: async (branch, opts) => enqueueTip(branch, opts, MAIN_MOVED_REARM, false),
    /**
     * Re-merge after an auto-repair / red-main wait: re-enqueue at the branch's CURRENT tip with the first
     * enqueue's ticket facts (merge-train-remerge-facts.mts: this train's enqueue, else the queue ticket's recorded
     * facts, else the owning DAG node's declared `node` facts, else a ledgered refusal; `node` null = no DAG node
     * declares the branch). A same-SHA re-enqueue only re-queues a failed ticket once main moved, so an
     * unchanged tip returns its honest verdict.
     */
    remerge: async (branch, node) => reenqueue(branch, node, MAIN_MOVED_REARM),
    /**
     * `remerge` of an unchanged failed head whose gate failed only on non-kernel cross-host flakes
     * (kernel-branch-flake-retry.mts): re-arms it ONCE per head even though main has not moved.
     */
    flakeRetry: async (branch, node) => reenqueue(branch, node, FLAKE_RETRY_REARM),
  }
}

function cliArgs(argv) {
  const o = { _: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--preflight-verified') o.preflightVerified = true
    else if (a === '--skip-preflight-review') o.skipPreflightReview = true
    else if (a === '--push') o.push = true
    else if (a === '--skip-check') o.skipCheck = true
    else if (a === '--kernel-post-review') o.kernelPostReview = true
    else if (a === '--clear') o.clear = true
    else if (a.startsWith('--')) o[a.slice(2)] = argv[++i]
    else o._.push(a)
  }
  return o
}

export async function cli(argv) {
  const o = cliArgs(argv)
  const cmd = o._[0]
  // Queue reads / writes run only on the merge-train host (merge-train-host.mts): elsewhere forwarded or refused.
  if (TRAIN_HOST_COMMANDS.has(cmd)) {
    const route = routeTrainCli('scripts/lib/merge-train-queue.mjs', argv, queueStateDir())
    if (route.kind === 'forwarded') return route.code
  }
  if (cmd === 'consume') {
    process.stdout.write(
      `${JSON.stringify(await consumeCycle(o.base, o.push, o['remote-gate']))}\n`,
    )
    return 0
  }
  if (cmd === 'red-lock-fields') {
    process.stdout.write(redLockFields(diagnoseCiRun({ runId: o.run, ghBin: o.gh || 'gh' })))
    return 0
  }
  if (cmd === 'status') {
    const queue = readQueue()
    process.stderr.write(lane.formatStatusLines(queue.entries)) // stdout stays the JSON document
    const lastClaim = lane.lastClaimStatusLine(queue)
    if (lastClaim) process.stderr.write(`${lastClaim.trim()}\n`)
    process.stderr.write(op.formatHoldLines(queue))
    process.stdout.write(`${JSON.stringify(queue)}\n`)
    return 0
  }
  if (op.OPERATOR_COMMANDS.has(cmd)) {
    const usage = line => process.stderr.write(`${line}\n`)
    return op.operatorCli(cmd, o, { setHold, dropBranch, log, usage })
  }
  if (cmd === 'force-land') {
    const { forceLandCli } = await import('./merge-train-force-land.mts') // lands through merge-batch (imports us)
    const loadBuildTip = async () => (await import('./merge-batch-build-tip.mts')).buildTip
    return forceLandCli(o, {
      queueFile: queuePath(),
      queueDir: queueStateDir(),
      readQueue,
      markLanded,
      push: trainPush,
      loadBuildTip,
    })
  }
  if (cmd === 'batch-band') {
    const line = size.batchBandCli(o, mutate => withQueue(queuePath(), mutate))
    if (line === null)
      process.stderr.write('merge-train-queue: batch-band needs --min <n> --max <n> | --clear\n')
    else process.stdout.write(`${line}\n`)
    return line === null ? 2 : 0
  }
  if (cmd === 'enqueue') {
    const repo = resolve(o.repo || process.cwd())
    const sha =
      o.sha ||
      gitOut(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${o.branch}^{commit}`]).out
    const current = readQueue().entries.find(e => e.branch === o.branch) ?? null // same-SHA bump: no re-check
    const requested = lane.parseTicketPriority(o.priority) ?? lane.entryPriority(current ?? {})
    drumLane.resolveTicketDrum(o.drum, requested, current) // --drum needs a high ticket: reject before the check
    const refusal = sameHeadRefusal(current, sha, repoRefusalIo(repo)) // a known deterministic verdict
    if (refusal.kind === 'refused')
      return (process.stderr.write(`merge-train: ${refusal.line}\n`), 1)
    const standing = preEnqueueStanding(queueStateDir(), o.branch, sha) // a FAIL head never re-checks: new sha
    if (standing.kind === 'refused')
      return (process.stderr.write(`merge-train: ${standing.line}\n`), 1)
    const early = earlyStartRefusal(repo, o.branch, sha) // before the paid check; enqueueBranch re-checks the final head
    if (early) return (process.stderr.write(`merge-train: ${early}\n`), 1)
    const rearm = rearmRefusal(current, sha, mainHead(repo), MAIN_MOVED_REARM) // enqueueBranch would no-op: say so
    if (rearm.kind === 'refused') return (process.stderr.write(`merge-train: ${rearm.line}\n`), 1)
    // --kernel-post-review: the dispatcher's R3-05 async lane (stamp + fast-forward) before the pre-enqueue check.
    const kernelLane = o.kernelPostReview
      ? runEnqueueKernelLane(
          { repo, branch: o.branch, sha, stream: o.stream || o.branch, env: process.env },
          { say: log },
        )
      : { kind: 'enqueue', sha }
    if (kernelLane.kind === 'refused')
      return (
        process.stderr.write(`merge-train: ${kernelLane.line}\n`), kernelLane.retryable ? 75 : 1
      )
    const check = {
      repoRoot: repo,
      branch: o.branch,
      sha: kernelLane.sha,
      skip: o.skipCheck === true,
      stream: o.stream || o.branch,
      ticket: current,
    }
    const checkedSha = preEnqueueCheckCli(check, log) // the enqueue autofix may move the branch
    if (checkedSha === null) return 1
    const main = mainHead(repo)
    const docs = await docsLane.classifyDocsLane({
      repo,
      mainSha: main,
      head: checkedSha,
      env: process.env,
    })
    const ticket = {
      branch: o.branch,
      sha: checkedSha,
      stream: o.stream,
      preflightVerified: o.preflightVerified,
      skipPreflightReview: o.skipPreflightReview,
      ...branchLaneFacts(repo, 'main', checkedSha),
      docsOnly: docs.kind === 'docs-only',
      gateLane: docsLane.decisionGateLane(docs),
      opusReviewSha: o['opus-review-sha'],
      priority: o.priority,
      drum: o.drum ?? null,
      criticalReason: o['critical-reason'] ?? null,
      resliceOf: o['reslice-of'] ?? null,
      mainSha: main,
      landing: DEFAULT_LANDING,
      repairBinding: repairBindingFor(process.env, o.branch), // set only inside an orphan repair's process tree
    }
    const r = enqueueBranch(ticket, { repo })
    // A docs-only ticket skips the priority line: it lands through the operator fast lane (merge-batch-docs-lane.mts).
    const fast =
      docs.kind === 'docs-only' && r.enqueued === true
        ? docsLane.launchDocsLane({
            repo,
            branch: o.branch,
            push: trainPush({ push: null, repo }),
            logDir: join(queueStateDir(), 'merge-queue-logs'),
            env: process.env,
          })
        : null
    log(
      docsLane.docsLaneLine({ branch: o.branch, sha: checkedSha, decision: docs, fastLane: fast }),
    )
    process.stdout.write(`${JSON.stringify(r)}\n`)
    if (r.enqueued === false && !r.refused && ['failed', 'superseded', 'dropped'].includes(r.state))
      process.stderr.write(
        `merge-train: ENQUEUE_NOT_REARMED branch=${o.branch} sha=${checkedSha.slice(0, 12)} state=${r.state} ` +
          `failed_main=${String(r.failedMainSha || 'unknown').slice(0, 12)} (re-arms once main moves; see rearmRefusal)\n`,
      )
    const why = enqueueRefusalOf(r)
    if (why.kind !== 'refused') return 0 // admitted, or a SHA in flight / landed on another ticket (no refusal)
    const rec = {
      branch: o.branch,
      sha: checkedSha,
      stream: o.stream || o.branch,
      message: why.message,
    }
    await recordRepairEnqueueRefusal(process.env, rec, l => process.stderr.write(`${l}\n`))
    return 1
  }
  process.stderr.write(
    'usage: merge-train-queue.mjs enqueue --branch <b> [--sha s] [--skip-preflight-review]' +
      ' [--priority critical|high|normal|low|p0..p3] [--critical-reason merge-infra|main-red|p0] [--drum <id>]' +
      ' [--reslice-of <stream>] [--skip-check] [--kernel-post-review]' +
      ' | status | red-lock-fields --run <id> [--gh bin]' +
      ' | hold --branch <b> --until-landed <b2> [--reason r] | release --branch <b> | drop --branch <b> --reason r' +
      ' | batch-band --min <n> --max <n> | batch-band --clear' +
      ' | force-land --branch <b> --by <name> --reason <text> [--repo <dir>]\n',
  )
  return 2
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cli(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`merge-train-queue: ${err.message}\n`)
      process.exitCode = 1
    },
  )
}
