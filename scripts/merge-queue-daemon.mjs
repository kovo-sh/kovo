#!/usr/bin/env node
/**
 * Merge-train queue consumer, `--status` report and operator `--fast-lane` (VELOCITY c, stream V4).
 *
 * Tickets enter the merge-train queue ONLY via `enqueueBranch` (workers, dispatch, merge-stream.sh,
 * `lib/merge-train-queue.mjs enqueue`). `--drain` and `--daemon` consume exactly those tickets; they never
 * discover or enqueue branches, so held / dropped / deferred tickets are never re-armed by a consumer.
 *
 *   --drain   one rolling train: every cycle claims all ready tickets into one merge-batch gate, until idle. With
 *             `main-red.lock` present it first lands the oldest emergency (main-red) ticket alone, waiving only the
 *             observed lock id (lib/merge-train-red-fix-forward.mts, RED_FIX_FORWARD line).
 *   --daemon  standing queued-only consumer: wakes on a queue-file change (fs.watch on its directory, with
 *             `--interval` polling as fallback), takes the shared consumer flock non-blocking, drains one
 *             rolling train, repeats. `main-red.lock` -> land the oldest emergency fix-forward ticket alone (one per
 *             wake, RED_FIX_FORWARD lines), then one red-revert attempt per lock (revert the culprit landing
 *             through the gate: lib/merge-train-red-revert.mts, RED_REVERT_* lines) and the proof the lock owes on
 *             main's current head (RED_LOCK_* lines), else idle. SIGINT/SIGTERM
 *             finish the current cycle and exit 0; a second signal kills the in-flight merge-batch process group.
 *   --once    one rolling train of the queued tickets, like `--drain`, except that it lands nothing while
 *             `main-red.lock` is present, exits 1 when a ticket failed and exits 0 when the consumer lock is busy.
 *             `--queued-only` is accepted and changes nothing.
 *
 * Usage:
 *   node scripts/merge-queue-daemon.mjs --drain [--push|--no-push] [--json]
 *   node scripts/merge-queue-daemon.mjs --daemon [--interval 60] [--push|--no-push] [--json]
 *   node scripts/merge-queue-daemon.mjs --once [--queued-only] [--push|--no-push] [--json]
 *   node scripts/merge-queue-daemon.mjs --status [--json]
 *   node scripts/merge-queue-daemon.mjs --fast-lane b1,b2 [--push]   (operator: land b1, b2 in order under the
 *             consumer flock; lib/merge-train-stall.mts. --status also reports a `stall` / TRAIN_STALL line and the
 *             last merge-train-liveness.mts watchdog tick as `merge_train_liveness`.)
 *
 * Options:
 *   --base <ref>          Base branch (default: main)
 *   --repo <dir>          Repository to operate on (default: cwd)
 *   --coalesce-ms <ms>    Queue consumers: hold a short-of-target claim up to <ms> while pre-enqueue-check leases live
 *                         (default KOVO_MERGE_COALESCE_MS, else 60000; 0 under `node --test` unless set); exported
 *                         as KOVO_MERGE_COALESCE_MS to the consume cycles (speculative-batch coalescing)
 *   --interval <s>        `--daemon` fallback poll interval when no queue-file change arrives (default 60)
 *   --remote-gate <mode>  auto (default) | local. KOVO_MERGE_REMOTE_GATE is merge-stream.sh's own (it may name a host): never read here.
 *
 * Environment: KOVO_PUSH_HOST=1 says that this host pushes to the public remote (lib/public-push-entry.mts): `enqueue`
 * then refuses private content before any check. Every push is checked with or without it (lib/public-push.mts).
 *
 * Exit codes: 0 idle / merged / BLOCKED_RED_LOCK / LOCK_BUSY / YIELD_FAST_LANE (`--once`); 1 a cycle failed, `--drain` found the
 * consumer lock busy, or (`--once` only) a ticket failed; `--drain` settles failed tickets and still exits 0;
 * 2 usage error.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { firstE2lStatusLine, firstEnqueueToLand } from './lib/merge-train-first-enqueue.mts'
import { groupPrecheckStatusLine, readGroupPrecheckStatus } from './lib/merge-train-group-precheck.mts'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { runConsumeCycle, runQueuedDaemon } from './lib/merge-queue-consumer.mts'
import { formatMergeLogClockLine } from './lib/merge-log-clock.mts'
import { liveStandingConsumer } from './lib/merge-train-standing-consumer.mts'
import { queueStandingConsumerPath } from './lib/merge-train-dag-train.mts'
import { processCodeFreshness } from './lib/merge-train-code-freshness.mts'
import { resolveBatchPush } from './lib/merge-batch-ticket-landing.mts'
import { trainPush } from './lib/merge-train-git-facts.mts'
import { pushHostWarning } from './lib/public-push-entry.mts'
import { queuePath, readQueue } from './lib/merge-train-queue-store.mts'
import { runRollingTrain } from './lib/merge-train-queue.mjs'
import { acquireConsumerFlock, consumerFlockPath, yieldFastLaneLine } from './lib/merge-train-consumer-flock.mts'
import { attemptRedRevert, defaultRedRevertDeps, settleOwedReopen } from './lib/merge-train-red-revert.mts'
import { readRedRevertRecord, redRevertStatusLine } from './lib/merge-train-red-revert-record.mts'
import { attemptRedFixForward, defaultRedFixForwardDeps, drainRedFixForward, readRedFixForwardRecord,
  redFixForwardStatusLine } from './lib/merge-train-red-fix-forward.mts'
import { ciRedStatusLines, collectCiRedStatus } from './lib/ci-red-status.mts'
import { collectSilentFailures, defaultSilentFailureDeps, silentFailureLines } from './lib/merge-queue-silent-failures.mts'
import { collectP0Status, p0StatusLines } from './lib/post-merge-p0-dispatch.mts'
import { readReleaseReadiness, releaseReadinessLine, startReleaseReadinessWatch } from './lib/release-readiness.mts'
import { p0RetryRows, p0RetryStatusLines, startP0UnownedRetryTimer } from './lib/post-merge-p0-retry-timer.mts'
import { ownerAlive } from './lib/boot-safe-lock.mts'
import { flockHeld } from './lib/kovo-dispatch-repair-claim.mts'
import { foldInfraVerdict } from './lib/merge-infra-verdict.mts'
import { readFileTextOrNull } from './lib/file-lock.mts'
import { startAutoReplay, startPostMergeReview } from './lib/post-merge-review.mts'
import { reviewGapsAtConsumerStart } from './lib/post-merge-review-gaps.mts'
import { landedReviewSettings, startLandedReview } from './lib/merge-batch-finish.mts'
import { collectFlakyStatus, flakyStatusLines } from './lib/flaky-test-ledger.mts'
import { landingPushIncidentStatusLine, readLandingPushIncident } from './lib/merge-batch-push-incident.mts'
import { heldBranches } from './lib/merge-train-operator.mts'
import { hostHoldFacts, staleHoldLines } from './lib/merge-train-hold-sweep.mts'
import { collectTrainStall, defaultFastLaneDeps, mergeLockDir, parseFastLaneBranches, readMergeLockOwner, runFastLane,
  trainStallLine } from './lib/merge-train-stall.mts'
import { fastLaneWaitStatusLine, readFastLaneWait } from './lib/merge-train-fast-lane-wait.mts'
import { criticalLaneStatusLines, readCriticalLaneRecord } from './lib/merge-train-critical-lane.mts'
import { lastClaimStatusLine } from './lib/merge-train-priority.mts'
import { docsLaneStatusLine, openDocsLaneTickets } from './lib/merge-batch-docs-lane.mts'
import { forceLandStatusLines, readForceLandRows } from './lib/merge-train-force-land.mts'
import { livenessStatusLine, readLivenessStatus } from './merge-train-liveness.mts'

const STATE_SCHEMA = 'kovo.merge-queue.state/v1'
const FIRST_E2L_WINDOW_MS = 24 * 60 * 60_000 // `first_e2l_24h` window (informational)
const STATUS_SCHEMA = 'kovo.merge-queue.status/v3' // v3: the direct pass's branch / rework / last_train fields are gone

// --------------------------------------------------------------------------------------------
// CLI
// --------------------------------------------------------------------------------------------

const USAGE = `usage:
  merge-queue-daemon.mjs --drain [--push|--no-push] [--json]            (queued tickets only, until idle)
  merge-queue-daemon.mjs --daemon [--interval 60] [--push|--no-push] [--json]   (standing queued-only consumer)
  merge-queue-daemon.mjs --once [--queued-only] [--push|--no-push] [--json]      (one drain; exit 1 on a failed ticket)
  merge-queue-daemon.mjs --status [--json]
  merge-queue-daemon.mjs --fast-lane b1,b2 [--push]   (land in order under the consumer flock)
options: --base <ref> --repo <dir> --coalesce-ms <ms>
         --remote-gate auto|local (default: auto)`

export function parseArgs(argv) {
  const opts = {
    mode: '',
    push: null, // null = push when origin exists unless KOVO_MERGE_NO_PUSH=1 (trainPush); --fast-lane: off
    json: false,
    branches: null, // --fast-lane
    interval: 60,
    base: 'main',
    repo: process.cwd(),
    remoteGate: 'auto',
    coalesceMs: null,
    help: false,
  }
  const need = (i, flag) => {
    if (i + 1 >= argv.length) throw new UsageError(`${flag} requires a value`)
    return argv[i + 1]
  }
  const setMode = (m) => {
    if (opts.mode && opts.mode !== m) throw new UsageError(`--${opts.mode} and --${m} are mutually exclusive`)
    opts.mode = m
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    switch (a) {
      case '--once': setMode('once'); break
      case '--queued-only': break // every consumer drains queued tickets only (merge-train-once-kick.mts passes it)
      case '--daemon': setMode('daemon'); break
      case '--status': setMode('status'); break
      case '--drain': setMode('drain'); break
      case '--fast-lane': setMode('fast-lane'); opts.branches = parseFastLaneBranches(need(i, a)); i++; break
      case '--push': opts.push = true; break
      case '--no-push': opts.push = false; break
      case '--json': opts.json = true; break
      case '--interval': opts.interval = positiveNumber(need(i, a), a); i++; break
      case '--coalesce-ms': opts.coalesceMs = nonNegativeNumber(need(i, a), a); i++; break
      case '--base': opts.base = need(i, a); i++; break
      case '--repo': opts.repo = resolve(need(i, a)); i++; break
      case '--remote-gate': opts.remoteGate = need(i, a); i++; break
      case '-h':
      case '--help': opts.help = true; break
      default: throw new UsageError(`unknown argument: ${a}`)
    }
  }
  if (!opts.mode && !opts.help) throw new UsageError('one of --once, --daemon, --status, --drain is required')
  if (!['auto', 'local'].includes(opts.remoteGate)) { // the train never pins a gate host: refused, not run as `auto`
    throw new UsageError(`invalid --remote-gate '${opts.remoteGate}' (expected auto|local)`)
  }
  return opts
}

class UsageError extends Error {}

function positiveNumber(v, flag) {
  const n = Number(v)
  if (!Number.isFinite(n) || n <= 0) throw new UsageError(`${flag} must be a positive number (got '${v}')`)
  return n
}

function nonNegativeNumber(v, flag) {
  const n = Number(v)
  if (!Number.isFinite(n) || n < 0) throw new UsageError(`${flag} must be a non-negative number (got '${v}')`)
  return n
}

// --------------------------------------------------------------------------------------------
// Paths, logging, git helpers
// --------------------------------------------------------------------------------------------

function paths() {
  const dir = resolveKovoStatePath('gate') // the one merge-train state resolver
  return {
    dir,
    queueLock: consumerFlockPath(dir),
    redLock: join(dir, 'main-red.lock'),
    // Keyed by the queue this daemon drains (queuePath()), not the gate dir: the waiters of that queue read it.
    standing: queueStandingConsumerPath(),
    state: join(dir, 'merge-queue-state.json'),
  }
}

function log(msg) {
  process.stderr.write(`merge-queue: ${msg}\n`)
}

function git(repo, args) {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  if (r.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed (rc=${r.status}): ${(r.stderr || '').trim().slice(0, 500)}`)
  }
  return (r.stdout || '').trim()
}

function writeJsonAtomic(file, value) {
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`)
  renameSync(tmp, file)
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    // Missing or torn state is not fatal: the queue state is advisory.
    return null
  }
}

function persistState(opts, prev, patch) {
  const p = paths()
  const next = {
    ...prev,
    schema: STATE_SCHEMA,
    repo: opts.repo,
    base: opts.base,
    updatedAt: new Date().toISOString(),
    ...patch,
  }
  try {
    writeJsonAtomic(p.state, next)
  } catch (err) {
    log(`notice — could not persist queue state ${p.state}: ${err.message}`)
  }
}

// --------------------------------------------------------------------------------------------
// --status
// --------------------------------------------------------------------------------------------

export function collectStatus(opts) {
  const p = paths()
  const state = readJson(p.state) || {}
  // Read-only /proc/locks probe: status never takes the consumer lock it reports (a probe-acquire made a concurrent
  // consumer LOCK_BUSY and deferred red-revert). An unreadable lock table reads as held by an unknown owner.
  // The `.owner` nonce is the holder's lease: never published in status.
  const lockHolder = foldInfraVerdict(flockHeld(p.queueLock), {
    conclusive: (busy) =>
      busy ? (readFileTextOrNull(`${p.queueLock}.owner`)?.replace(/^nonce=.*\n?/m, '').trim() ?? 'unknown') : null,
    inconclusive: (_fault, detail) => `unknown(${detail})`,
  })
  const ownerPid = Number(/^pid=(\d+)$/m.exec(lockHolder ?? '')?.[1]) || null
  const queueLock = { held: lockHolder !== null, ownerPid }
  const queueDoc = readQueue()
  const entries = queueDoc.entries
  const silent = collectSilentFailures(defaultSilentFailureDeps({
    stateDir: p.dir, repo: opts.repo, base: opts.base, entries, queueLock,
  }))
  const stall = collectTrainStall(opts.repo, entries, heldBranches(queueDoc))
  return {
    schema: STATUS_SCHEMA,
    base: opts.base,
    redLock: existsSync(p.redLock),
    queueLockHeld: lockHolder !== null,
    queueLockOwner: lockHolder,
    standingConsumer: liveStandingConsumer(p.standing),
    last_pass: state.last_pass ? { status: state.last_pass.status, startedAt: state.last_pass.startedAt,
      ...(state.last_pass.kind === 'fast_lane' ? { fast_lane: state.last_pass } : {}) } : null,
    postMergeP0: collectP0Status(p.dir), // per open P0: age, owner stream, claim state, last dispatch error
    p0Retry: p0RetryRows(p.dir, { now: Date.now(), isAlive: ownerAlive, env: process.env }), // unowned P0 backoff
    releaseReadiness: readReleaseReadiness(p.dir), // newest releasable main commit + what blocks the tip (release-readiness.mts)
    flakyTests: collectFlakyStatus(p.dir), // FLAKY-TESTS ledger: per test occurrences, fix owner
    // fix-p0 tickets the train dropped because their P0 closed elsewhere (post-merge-p0-superseded.mts)
    superseded: entries.filter((e) => e.state === 'superseded').map((e) => ({ branch: e.branch, status: e.status, reason: e.reason })),
    ...silent,
    stall,
    mergeTrainLiveness: readLivenessStatus(p.dir), // last merge-train-liveness.mts tick: state, idle seconds
    landingPushBlocked: readLandingPushIncident(p.dir), // LANDING_PUSH_BLOCKED: origin refuses landings (halted)
    forceLand: readForceLandRows(p.dir), // operator force-landings (merge-train-force-land.mts `force-land.jsonl`)
    redRevert: readRedRevertRecord(p.dir), // last red-revert attempt (RED_REVERT_REVERTED / RED_REVERT_FAIL_CLOSED)
    redFixForward: readRedFixForwardRecord(p.dir), // last emergency fix-forward landed under the lock (RED_FIX_FORWARD)
    ciRed: collectCiRedStatus(process.env), // GitHub red never locks main: newest ci_red_no_lock / lock retirement
    criticalLane: readCriticalLaneRecord(p.dir), // last critical-lane run (CRITICAL_LANE start / land)
    fastLaneWait: readFastLaneWait(p.dir), // a live --fast-lane waiting for the running batch (consumers yield)
    lastClaim: queueDoc.lastClaim ?? null, // the last claim's lane + oldest-normal rider (merge-train-priority.mts)
    docsLane: openDocsLaneTickets(entries), // docs-only tickets on the fast lane (merge-batch-docs-lane.mts)
    staleHolds: staleHoldLines(queueDoc, hostHoldFacts(opts.repo, process.env, Date.now())), // HOLD_STALE
    silentFailureCount: silent.silentFailureCount + stall.silentCount,
    firstE2l: firstEnqueueToLand(entries, Date.now() - FIRST_E2L_WINDOW_MS, Date.now()), // merge-train-first-enqueue.mts
    // queued-recheck group pre-check ledger: UNPLACED tickets per hour + outcomes (merge-train-group-precheck.mts)
    groupPrecheck: readGroupPrecheckStatus(queuePath(), Date.now() - FIRST_E2L_WINDOW_MS, Date.now()),
  }
}

function printStatus(s, repo, stdout) {
  const lines = [
    `merge-queue status (base=${s.base}${s.redLock ? ', MAIN RED LOCK PRESENT' : ''}${s.queueLockHeld ? `, pass running: ${s.queueLockOwner}` : ''})`,
    `  standing_consumer:   ${s.standingConsumer ? `pid=${s.standingConsumer.pid} since ${s.standingConsumer.at}` : '-'}`,
    `  superseded:          ${s.superseded.length ? s.superseded.map((e) => `${e.branch} [${e.status}]`).join(', ') : '-'}`,
  ]
  lines.push(releaseReadinessLine(s.releaseReadiness, repo, Date.now()))
  lines.push(...p0StatusLines(s.postMergeP0), ...p0RetryStatusLines(s.p0Retry), ...flakyStatusLines(s.flakyTests))
  lines.push(`  silent_failures:     ${s.silentFailureCount}`, ...silentFailureLines(s), firstE2lStatusLine(s.firstE2l))
  lines.push(groupPrecheckStatusLine(s.groupPrecheck))
  const stallLine = trainStallLine(s.stall)
  if (stallLine) lines.push(stallLine)
  lines.push(livenessStatusLine(s.mergeTrainLiveness))
  if (s.fullSweepLine) lines.push(s.fullSweepLine)
  const pushBlocked = landingPushIncidentStatusLine(s.landingPushBlocked)
  if (pushBlocked) lines.push(pushBlocked)
  const redRevert = redRevertStatusLine(s.redRevert)
  if (redRevert) lines.push(redRevert)
  const redFixForward = redFixForwardStatusLine(s.redFixForward)
  if (redFixForward) lines.push(redFixForward)
  lines.push(...forceLandStatusLines(s.forceLand))
  lines.push(...ciRedStatusLines(s.ciRed))
  lines.push(...criticalLaneStatusLines(s.criticalLane))
  const fastLaneWait = fastLaneWaitStatusLine(s.fastLaneWait)
  if (fastLaneWait) lines.push(fastLaneWait)
  const lastClaim = lastClaimStatusLine(s)
  if (lastClaim) lines.push(lastClaim)
  const docsLane = docsLaneStatusLine(s.docsLane)
  if (docsLane) lines.push(docsLane)
  lines.push(...s.staleHolds.map((l) => `  ${l}`))
  stdout(`${lines.join('\n')}\n`)
}

// --------------------------------------------------------------------------------------------
// --daemon: lib/merge-queue-consumer.mts (standing queued-only consumer)
// --------------------------------------------------------------------------------------------
// main
// --------------------------------------------------------------------------------------------

export async function main(argv, stdout = (text) => process.stdout.write(text)) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`merge-queue: ${err.message}\n${USAGE}\n`)
      return 2
    }
    throw err
  }
  if (opts.help) {
    stdout(`${USAGE}\n`)
    return 0
  }
  opts.repo = git(opts.repo, ['rev-parse', '--show-toplevel'])
  // One window: the consume child (merge-train-speculative.mts coalescing) reads it from the env it inherits.
  if (opts.coalesceMs !== null) process.env.KOVO_MERGE_COALESCE_MS = String(opts.coalesceMs)
  if (opts.mode === 'status') {
    // Lazy: the sweep ledger reader's import graph stays off every non-status daemon start.
    const sweep = await import('./lib/merge-queue-full-sweep-overdue.mts')
    const fullSweep = sweep.readFullSweepOverdue(opts.repo, paths().dir, Date.now()) // owed sweep no GitHub Verify run covered
    sweep.syncConsultLatch(fullSweep, process.env, (l) => process.stderr.write(`${l}\n`)) // latch follows sweep state
    const s = { ...collectStatus(opts), fullSweep, fullSweepLine: sweep.fullSweepOverdueLine(fullSweep) }
    if (opts.json) stdout(`${JSON.stringify(s)}\n`)
    else printStatus(s, opts.repo, stdout)
    return 0
  }
  const p = paths()
  if (opts.mode === 'fast-lane') {
    const persist = (record) => persistState(opts, readJson(p.state) || {}, { last_pass: record })
    const io = { lockPath: p.queueLock, redLock: p.redLock, stateDir: p.dir, log, persist }
    log(formatMergeLogClockLine(Date.now())) // dates this pass's lines in an appended docs-lane log
    return runFastLane(opts.branches, defaultFastLaneDeps(opts, io))
  }
  const unguardedEntry = trainPush(opts) ? pushHostWarning(process.env) : null
  if (unguardedEntry) log(unguardedEntry)
  const revertIo = { lockFile: p.redLock, stateDir: p.dir, queueFile: queuePath(), env: process.env, log,
    acquireLock: () => {
      const acquired = acquireConsumerFlock(p.queueLock, p.redLock)
      if (acquired.kind === 'yield_fast_lane') log(yieldFastLaneLine(acquired.fastLane))
      return acquired.kind === 'acquired' ? acquired.lock : null
    } }
  const onRedLock = async (abortSignal) => (await attemptRedRevert(await defaultRedRevertDeps(
    { ...opts, push: trainPush(opts) }, { ...revertIo, abortSignal })))?.outcome === 'REVERTED' || !existsSync(p.redLock)
  const onRedFixForward = (abortSignal) => attemptRedFixForward(
    defaultRedFixForwardDeps({ ...opts, push: trainPush(opts) }, { ...revertIo, abortSignal }))
  const daemonDeps = { lockPath: p.queueLock, redLock: p.redLock, standingFile: p.standing, log, onRedLock, onRedFixForward,
    codeFreshness: processCodeFreshness, runCycle: runConsumeCycle,
    settleOwedReopen: () => settleOwedReopen({ repo: opts.repo, base: opts.base, push: resolveBatchPush(trainPush(opts), process.env),
      stateDir: p.dir, queueFile: queuePath(), log, now: () => new Date().toISOString() }) }
  if (opts.mode === 'daemon') {
    // Every tick re-syncs the gate unit cache consult latch to the current full-sweep state (closes it once a green run covers main).
    const sweep = await import('./lib/merge-queue-full-sweep-overdue.mts')
    daemonDeps.runCycle = sweep.withFullSweepLatchSync(runConsumeCycle, { repo: opts.repo, stateDir: p.dir, env: process.env, log })
    // Unowned post-merge P0s are retried on a timer too, not only on landings (lib/post-merge-p0-retry-timer.mts).
    const p0Retry = startP0UnownedRetryTimer({ repo: opts.repo, stateDir: p.dir, log, env: process.env })
    // Infra-errored post-merge reviews are re-dispatched once the reviewer preflight passes (landings do the same).
    startAutoReplay({ repo: opts.repo, stateDir: p.dir }, 'consumer_start', spawn, log)
    // Landings without any review row (a batch killed after its push, a path that starts none) get theirs now.
    const { opusReview, queueFile } = landedReviewSettings(process.env, p.dir)
    const landingPid = () => {
      const owner = readMergeLockOwner(mergeLockDir(opts.repo))
      return owner?.pid && ownerAlive(owner.pid, owner.identity) ? owner.pid : null
    }
    if (opusReview) reviewGapsAtConsumerStart({ repo: opts.repo, base: opts.base, stateDir: p.dir, queueFile }, landingPid,
      (range) => startLandedReview(range, null, startPostMergeReview), log)
    // Every landing, verdict and P0 close writes the review ledger: re-evaluate the newest releasable commit after each.
    const readiness = startReleaseReadinessWatch({ repo: opts.repo, stateDir: p.dir, log, spawnChild: spawn })
    try { return await runQueuedDaemon(opts, daemonDeps) } finally { p0Retry.stop(); readiness.stop() }
  }
  // Queue consumers never discover branches: tickets come only from enqueueBranch producers.
  const rolling = { lockPath: p.queueLock, redLock: p.redLock }
  if (opts.mode === 'drain') await drainRedFixForward(onRedFixForward) // red lock: land an emergency fix-forward first
  return runRollingTrain(opts, rolling)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code },
    (err) => {
      process.stderr.write(`merge-queue: fatal: ${err.stack || err.message}\n`)
      process.exitCode = 1
    },
  )
}
