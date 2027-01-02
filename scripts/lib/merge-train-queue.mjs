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
 * This file holds the claim and drain side and the command-line entry point. Its siblings:
 *   - merge-train-queue-store.mts: queue file, lock, `withQueue`, `enqueueBranch`, operator hold / drop;
 *   - merge-train-settlement.mts: `applyBatchResults`, `markLanded`, `markFailed`, claim releases;
 *   - merge-train-git-facts.mts: `verifyPremergeReview`, `branchLaneFacts`, `trainPush`;
 *   - merge-train-dag-train.mts: `createDagMergeTrain`; merge-train-queue-cli.mts: `cli`.
 *
 * Merge-lane helpers that must stay fail-closed:
 *   - `verifyPremergeReview()` (merge-train-git-facts.mts): a `refs/notes/premerge-opus-review` note lets merge-batch skip ONLY the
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
 *     On a host with a private sources file every commit of the branch is first read for private content
 *     (public-push-entry.mts; `ENQUEUE_REFUSED_PRIVATE_CONTENT` exit 1, `ENQUEUE_REFUSED_PRIVATE_UNCHECKED` exit 75).
 *     Runs the pre-enqueue check (pre-enqueue-check.mts: graph-selected tests + tsc on the branch merged with
 *     current main, placed on the pool) first; a failure exits 1 without a ticket. `--skip-check` (logged) is for
 *     already-gated tickets; a same-SHA re-enqueue of a queued / in-flight ticket skips it (`same_sha_ticket`).
 *     A head whose failed ticket's gate failed deterministically on a test is refused first, exit 1
 *     (`ENQUEUE_REFUSED_SAME_HEAD`, merge-train-head-refusal.mts; timing flakes never refuse), and so is a head whose
 *     last conclusive pre-enqueue check failed, `--skip-check` or not (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`).
 *     A NEW head over a GATE_FAILED record first re-runs that gate's failing test files (`failure.failedTests`);
 *     a still-failing file refuses it, exit 1 (`ENQUEUE_REFUSED_REFAIL`, pre-enqueue-refail.mts; ledgered).
 *     Before it, enqueue-autofix.mts may commit an oxfmt fix; the ticket takes the fixed sha.
 *     While it runs, no claim takes the branch's queued ticket at another head (`whileEnqueueAtWork`).
 *   node scripts/lib/merge-train-queue.mjs status
 *   node scripts/lib/merge-train-queue.mjs red-lock-fields --run <gh-run-id> [--gh <bin>]
 *   enqueue / status / hold / release / drop / batch-band (and createDagMergeTrain) run only on the merge-train host
 *   named by `<state>/merge-train-host.json` (merge-train-host.mts): elsewhere the CLI forwards over ssh, in-process
 *   callers get a typed refusal, and a missing record refuses.
 */
import { existsSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { bootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { processCodeFreshness } from './merge-train-code-freshness.mts'
import { formatMergeLogClockLine } from './merge-log-clock.mts'
import * as lane from './merge-train-priority.mts'
import { overdueP0Tickets } from './merge-train-overdue-p0.mts'
import * as gateHint from './merge-train-lane-hint.mts'
import { TICKET_BEING_LANDED } from './merge-train-landing-note.mts'
import { PRIVATE_CONTENT_UNCHECKED } from './public-push-entry.mts'
import { inCriticalScope } from './merge-train-critical-scope.mts'
import { fastLaneWaitBeside } from './merge-train-fast-lane-wait.mts'
import * as drumLane from './merge-train-drum.mts'
import * as op from './merge-train-operator.mts'
import { hostHoldFacts, sweepHolds } from './merge-train-hold-sweep.mts'
import * as size from './merge-train-batch-size.mts'
import { markClaimsStopped, recordClaimStopsOnSignal } from './merge-train-claim-stop.mts'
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
import { queueAgeStart } from './merge-train-first-enqueue.mts'
import { dropSupersededP0Tickets } from './post-merge-p0-superseded.mts'
import { describeRedLock } from './merge-train-red-lock.mts'
import * as superseded from './merge-train-superseded-claim.mts'
import { trainPush } from './merge-train-git-facts.mts'
import { cli } from './merge-train-queue-cli.mts'
import { log, queuePath, readQueue, withQueue } from './merge-train-queue-store.mts'

// main-red.lock CI diagnosis lives in merge-train-red-lock.mts; re-exported so the queue stays its one import.
export {
  describeRedLock,
  diagnoseCiRun,
  failedTestsFromLog,
  parseRedLock,
  redLockFields,
} from './merge-train-red-lock.mts'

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
 * Claim up to min(`max`, SOLO_ROUNDS_BUDGET x `soloSlots` (null: default slots), claimed lane's pass-rate size) queued
 * tickets oldest first for ONE rolling cycle (merge-train-batch-size.mts; BATCH_SIZE). Dead claims reclaimed first.
 * Oldest = `queueAgeStart` (merge-train-first-enqueue.mts): a conflict repair keeps its place, a gate failure does not.
 * Only the highest ready lane is claimed (merge-train-priority.mts lane, non-kernel fast lane + starvation rules);
 * a batch is led by the fix of a post-merge P0 past its resolve target (merge-train-overdue-p0.mts).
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
 * lives, so the verified tickets behind it are claimed and batched (`recheckPendingHold`). So is a ticket whose branch has
 * another head still gating or being enqueued (merge-train-superseded-claim.mts `oneGateHold`).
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
  joins = /** @type {readonly import('./merge-train-queue-store.mts').MergeTrainTicket[]} */ ([]),
} = {}) {
  return withQueue(file, q => {
    const at = new Date().toISOString()
    const pidAlive = pidAliveIn(q.entries)
    for (const line of size.reclaimDeadClaims(q.entries, pidAlive, at)) log(line)
    for (const line of dropSupersededP0Tickets(q.entries, env, at)) log(line) // closed P0 fix-forwards
    // Dead / expired operator holds (merge-train-hold-sweep.mts): HOLD_AUTO_RELEASED / HOLD_EXPIRED
    for (const line of sweepHolds(q, holdFacts ?? hostHoldFacts(process.cwd(), env, now())))
      log(line)
    const prior = superseded.oneGateHold(q, pidAlive) // old-head gates still running, newer heads being enqueued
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
      .filter(e => !joins.length || size.mayJoinRetest(e, joins, dirname(file)))
    const { drum, overdue, sel, sweeps, fullSweeps, bound, solo, ready } = composeBatch(q, queued, {
      ...{ max, now, soloSlots, env, role, queueDir: dirname(file) },
      joined: joins.length,
    })
    if (overdue.kind === 'unreadable') log(overdue.line)
    if (ready.length && joins.length) {
      // No batch of its own: the lane rotation and the starvation guards count claimed batches only.
      log(`${size.formatBatchSizeLine(bound, ready.length, queued.length)} joins=${joins.length}`)
    } else if (ready.length) {
      if (solo.line) log(solo.line)
      q.lastLane = sel.lane
      const rider = lane.claimedRider(ready, sel)?.branch ?? null
      q.lastClaim = { lane: sel.lane, rider, at, isSolo: solo.isSolo } // --status; the turn of an isolated lead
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
    const leads = new Set(ready.filter(e => lane.isPiggybackLead(sel, e)))
    return ready.map(e => ({ ...e, drumLead: leads.has(e) }))
  })
}

/**
 * The batch a claim makes of `tickets` on `q` (claims nothing; writes only `q.batchCeiling`): the highest lane's
 * tickets, oldest first, of one class and gate lane, cut to that pass-rate lane's own batch size and to `max`, less the
 * `joined` tickets already in it. A batch of its own (no `joined`) is led by its overdue P0 fixes (`overdue`).
 */
function composeBatch(q, tickets, { max, now, soloSlots, env, role, joined, queueDir }) {
  const queued = [...tickets].sort((a, b) => queueAgeStart(a).localeCompare(queueAgeStart(b)))
  const aging = { boostMs: lane.priorityAgeBoostMs(env), nowMs: lane.queueClockMs(q.entries) }
  const drum = drumLane.readActiveDrum(env) // the DBR engine's active drum (never throws)
  const activeDrum = drumLane.activeDrumId(drum)
  const usual = lane.selectPriorityBatch(queued, lane.queueLastLane(q), Infinity, aging, activeDrum)
  const fixes = joined ? [] : queued
  const overdue = overdueP0Tickets(fixes, size.failedHeads(q.entries), now(), env)
  const sel =
    overdue.kind === 'known'
      ? lane.leadWithOverdueP0(usual, overdue.tickets, aging, activeDrum)
      : usual
  const sweeps = lane.queueNonKernelSweeps(q) // non-kernel fast lane + its kernel starvation guard
  const fullSweeps = gateHint.queueFullSweeps(q) // gate-lane split + its FULL starvation guard
  // One class (kernel | non-kernel) and one gate lane (FULL | scoped) unless a P0 claim.
  const claim = lane.composeClaim(sel, { nonKernel: sweeps, full: fullSweeps }, role)
  const bound = size.sizeReadyBatch(q, soloSlots, now(), claim.lane) // that pass-rate lane's own size
  const solo = size.isolateUnverified(claim.tickets, q.lastClaim?.isSolo === true, queueDir)
  const ready = solo.tickets.slice(0, Math.max(0, Math.min(max, bound.n) - joined))
  return { drum, overdue, sel, sweeps, fullSweeps, bound, solo, ready }
}

/** Tickets the next dequeueReadyBatch() could claim (queued + in-flight claims of a dead consumer). */
export function claimableTickets(file = queuePath()) {
  return claimable(file)
}
export function claimableCount(file = queuePath()) {
  return claimable(file).length
}
/**
 * Would ONE head claim made now take every claimable ticket (that `admit` admits)? The claim's own composition and
 * size answer it, so tickets a claim never groups (two classes or gate lanes, a second isolated one) do not fit.
 * A read: nothing is claimed or written back.
 */
export function fitsNextBatch({
  file = queuePath(),
  max = Infinity,
  now = Date.now,
  soloSlots = null,
  env = process.env,
  admit = () => true,
} = {}) {
  const q = readQueue(file)
  const waiting = claimableIn(q).filter(e => admit(e))
  const head = {
    max,
    now,
    soloSlots,
    env,
    role: lane.HEAD_CLAIM,
    joined: 0,
    queueDir: dirname(file),
  }
  return composeBatch(q, waiting, head).ready.length === waiting.length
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
const claimable = file => claimableIn(readQueue(file))
/** `q`'s claimable tickets: the ones dequeueReadyBatch leaves queued are not. */
const claimableIn = q => {
  const pidAlive = pidAliveIn(q.entries)
  const { held } = superseded.oneGateHold(q, pidAlive) // a read: never written back
  const rechecking = size.recheckPendingHold(q.entries, pidAlive).pending // a read: never written back
  const waits = e => op.activeHold(q, e.branch) || rechecking.has(e.branch)
  return q.entries.filter(
    e =>
      !held.has(e.branch) && // a dead claim too: the claim re-queues it first, then leaves it queued
      ((e.state === 'queued' && !waits(e)) || (e.state === 'in_flight' && !pidAlive(e.claimedBy))),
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

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cli(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`merge-train-queue: ${err.message}\n`)
      // Retriable: taken once the landing ended, or once the private content check can run.
      process.exitCode = [TICKET_BEING_LANDED, PRIVATE_CONTENT_UNCHECKED].includes(err.code)
        ? 75
        : 1
    },
  )
}
