#!/usr/bin/env node
/**
 * Single rolling merge-train queue (one consumer owns <base>; zero MERGE_DEFERRED / BASE_MOVED races).
 *
 * Producers (workers, dispatch, the merge-queue daemon's branch discovery) `enqueueBranch()` tickets into
 * `${KOVO_STATE_DIR:-$KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}/merge-train-queue.json`. Every
 * read-modify-write runs under an exclusive `flock` on `<queue>.lock` (kernel-released on process death,
 * so a crashed producer never wedges the queue) and is published by tmp + rename (readers never see a
 * torn file). The consumer (`merge-queue-daemon.mjs --once --queued-only|--drain`) claims every ready
 * ticket with `dequeueReadyBatch()`, gates one merged tip, and settles each claim with `applyBatchResults()` / `markLanded()` /
 * `markFailed()`. Settlement is SHA-guarded: a branch re-enqueued at a new head while its old head was
 * in flight stays queued for the next rolling cycle instead of being marked landed/failed.
 *
 * Also hosts two merge-lane helpers that must stay fail-closed:
 *   - `verifyPremergeReview()`: a `refs/notes/premerge-opus-review` note lets merge-batch skip ONLY the
 *     redundant post-merge Opus seam review, and only when the note is a concrete PASS bound to the
 *     branch's exact tree SHA AND the exact base SHA being merged onto. `skipPreflightReview` tickets only
 *     skip the PRE-merge review: without such a note they still get the post-merge Opus review.
 *     The merged-tree worker-gate and the R3-05 kernel review lane are never skipped.
 *   - `coalesceSingleTicket()`: a lone claimable ticket waits up to KOVO_MERGE_COALESCE_MS (default 15s; 0 under
 *     `node --test` unless set) while feeder leases (`coding-worker` / `worker-gate` in the pool-leases ledger)
 *     are still live, so branches finishing together share ONE merge-batch gate instead of N serial gates.
 *   - `redLockFields()` / `describeRedLock()`: structured `failed_jobs=` / `failed_tests=` diagnostics for
 *     `main-red.lock` (from `gh run view --json jobs` + the failed-job log) so repair workers dispatch
 *     without manual triage.
 *
 * CLI:
 *   node scripts/lib/merge-train-queue.mjs enqueue --branch <b> [--sha <s>] [--stream <id>] [--repo <dir>]
 *                                                  [--preflight-verified] [--opus-review-sha <s>]
 *                                                  [--priority critical|high|normal|low|p0..p3] [--skip-check]
 *     Runs the pre-enqueue check (pre-enqueue-check.mts: graph-selected tests + tsc on the branch merged with
 *     current main, placed on the pool) first; a failure exits 1 without a ticket. `--skip-check` (logged) is for
 *     already-gated tickets; a same-SHA re-enqueue of a queued / in-flight ticket skips it (`same_sha_ticket`).
 *   node scripts/lib/merge-train-queue.mjs status
 *   node scripts/lib/merge-train-queue.mjs red-lock-fields --run <gh-run-id> [--gh <bin>]
 */
import { execFile, spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { processCodeFreshness } from './merge-train-code-freshness.mts'
import { resolveKovoStateDir, resolveKovoStatePath } from './kovo-state-dir.mts'
import { followFreshMergeWait } from './merge-train-fresh-wait.mts'
import { describeStandingConsumer, standingConsumerPath } from './merge-train-standing-consumer.mts'
import {
  KERNEL_MANIFEST_REL,
  isTrainSpecialPath as isKernelPath,
  parseKernelManifest,
} from './kovo-dispatch-kernel-review.mjs'
import * as lane from './merge-train-priority.mts'
import * as size from './merge-train-batch-size.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import { DEFAULT_LANDING, ticketLanding } from './merge-batch-ticket-landing.mts'
import { readLeaseSnapshot } from './pool-leases.mjs'
import { preEnqueueCheckCli } from './pre-enqueue-check.mts'
import { dropSupersededP0Tickets } from './post-merge-p0-superseded.mts'
import {
  isMergeStatus,
  LANDED_STATUSES,
  MERGE_STATUS,
  NEUTRAL_STATUSES,
  RETRY_STATUSES,
} from './merge-status.mts'

const SCRIPT_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
export const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'
export const PREMERGE_NOTES_REF = 'refs/notes/premerge-opus-review'
/** Dequeues a ticket may spend on re-queue outcomes (RETRY_STATUSES in merge-status.mts). */
export const MAX_ATTEMPTS = 3
const LOCK_WAIT_SEC = 15
const GH_TIMEOUT_MS = 4000
const MAX_DIAG_ITEMS = 12
const SHA_RE = /^[0-9a-f]{40}$/
const PLACEHOLDER_REVIEWERS = new Set(['', 'self', 'tbd', 'none', 'claude', 'opus', 'unknown'])
const runFile = promisify(execFile)
const COALESCE_MS = 50
/** Lone-ticket coalesce window (KOVO_MERGE_COALESCE_MS overrides; a tunable, not a feature flag). */
export const COALESCE_WINDOW_MS = 15_000
/** Pool-lease kinds whose holders end by enqueueing a branch: a coding worker, or its preflight gate. */
export const FEEDER_LEASE_KINDS = Object.freeze(['coding-worker', 'worker-gate'])
const COALESCE_POLL_MS = 1000
const COOLDOWN_LEASE_CALLER = 'kovo-dispatch:cooldown'

function log(msg) {
  process.stderr.write(`merge-train-queue: ${msg}\n`)
}

export function queueStateDir(env = process.env) {
  return resolveKovoStateDir({
    ...env,
    KOVO_STATE_DIR: env.KOVO_STATE_DIR?.trim() || env.KOVO_GATE_STATE_DIR,
  })
}

export function queuePath(env = process.env) {
  return join(queueStateDir(env), 'merge-train-queue.json')
}

/**
 * Acquire an exclusive `flock` on `lockPath`. The lock is taken by `flock(1)` on a file descriptor
 * this process owns (flock locks belong to the open file description, so it stays held after the
 * helper exits) and is released when the fd is closed or this process dies. Node opens files with
 * O_CLOEXEC, so spawned children never inherit (and never pin) the lock.
 * Returns `{ release }` or `null` when the lock is busy.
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
  try {
    writeFileSync(`${lockPath}.owner`, `pid=${process.pid}\nsince=${new Date().toISOString()}\n`)
  } catch (err) {
    log(`notice — could not write lock owner file: ${err.message}`)
  }
  let released = false
  return {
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

/** Read the queue (no lock). Missing -> empty; a corrupt file is a hard error (never silently reset). */
/**
 * Operator holds (`hold --branch X --until-landed Y`): a held ticket stays queued but is never claimed until the
 * branch it waits on has a landed ticket (auto-release) or the hold is released. Holds live on the queue file.
 */
export function activeHold(q, branch) {
  const h = (q.holds ?? []).find(x => x.branch === branch)
  if (!h) return null
  const landed = q.entries.some(e => e.branch === h.untilLanded && e.state === 'landed')
  return landed ? null : h
}

/** Add / replace (`untilLanded` set) or drop (`untilLanded` null) the hold on `branch`; returns the new hold. */
export function setHold(branch, untilLanded, reason, file = queuePath()) {
  return withQueue(file, q => {
    const rest = (q.holds ?? []).filter(h => h.branch !== branch)
    const hold = untilLanded ? { branch, untilLanded, reason, at: new Date().toISOString() } : null
    q.holds = hold ? [...rest, hold] : rest
    return hold
  })
}

export function readQueue(file = queuePath()) {
  if (!existsSync(file)) return emptyQueue()
  const data = JSON.parse(readFileSync(file, 'utf8'))
  if (!data || data.schema !== QUEUE_SCHEMA || !Array.isArray(data.entries)) {
    throw new Error(`merge-train queue ${file} has an unexpected schema; refusing to overwrite it`)
  }
  return data
}

/** Run `mutate(queue)` under the queue flock and atomically publish any change. Returns mutate's value. */
export function withQueue(file, mutate) {
  const lock = acquireQueueLock(`${file}.lock`, LOCK_WAIT_SEC)
  if (!lock) throw new Error(`merge-train queue lock ${file}.lock busy for ${LOCK_WAIT_SEC}s`)
  try {
    const q = readQueue(file)
    const before = JSON.stringify(q)
    const out = mutate(q)
    if (JSON.stringify(q) === before) return out // no-op: never touch the file (watchers would spin)
    q.updatedAt = new Date().toISOString()
    const tmp = `${file}.tmp.${process.pid}`
    writeFileSync(tmp, `${JSON.stringify(q, null, 2)}\n`)
    renameSync(tmp, file)
    return out
  } finally {
    lock.release()
  }
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}

/**
 * The ticket's landing lease (a leased `--dag` node: `ticket.lease` globs + effective `allowLedgers`) as
 * `{ globs, allowLedgers }`, or null when the producer declares none. A malformed lease throws (never dropped).
 */
function ticketLease({ lease, allowLedgers }) {
  if (lease === undefined || lease === null) return null
  if (!Array.isArray(lease) || !lease.length || lease.some(g => typeof g !== 'string' || !g.trim()))
    throw new Error('enqueueBranch: lease must be a non-empty array of glob strings')
  if (allowLedgers !== undefined && typeof allowLedgers !== 'boolean')
    throw new Error('enqueueBranch: allowLedgers must be a boolean')
  return { globs: [...lease], allowLedgers: allowLedgers !== false }
}

/**
 * Upsert a ticket. Same branch + same SHA is idempotent (a `failed` ticket stays failed while both the branch
 * and `ticket.mainSha` match the `failedMainSha` it failed on, so a deterministic failure is never re-gated in
 * a loop); a new branch SHA, or a failed ticket re-enqueued after main advanced, re-arms it as `queued`.
 * Every entry records its `lease` (null = unleased); a lease-less re-enqueue of the branch keeps the recorded one,
 * so the orphan-repair sweep re-dispatches a failed leased node under the same landing lease gate.
 * Every entry records its typed `landing` (merge-batch-ticket-landing.mts; the consumer lands with it): an explicit
 * `ticket.landing` wins, a landing-less re-enqueue keeps the recorded one (legacy / none: defaults).
 */
export function enqueueBranch(
  ticket,
  { file = queuePath(), now = () => new Date().toISOString() } = {},
) {
  const { branch, sha } = ticket
  if (!branch || typeof branch !== 'string') throw new Error('enqueueBranch: branch is required')
  if (!SHA_RE.test(String(sha || '')))
    throw new Error(`enqueueBranch: ${branch} needs a 40-hex sha`)
  const priority = lane.parseTicketPriority(ticket.priority) // null = keep previous (default normal)
  const lease = ticketLease(ticket)
  const landing = ticket.landing === undefined ? null : ticketLanding(ticket.landing)
  return withQueue(file, q => {
    const at = now()
    const cur = q.entries.find(e => e.branch === branch)
    const fields = {
      stream: streamKeyOf(ticket.stream || branch),
      preflightVerified: ticket.preflightVerified === true,
      skipPreflightReview: ticket.skipPreflightReview === true,
      opusReviewSha: SHA_RE.test(String(ticket.opusReviewSha || '')) ? ticket.opusReviewSha : null,
      lease: lease ?? cur?.lease ?? null,
      landing: landing ?? ticketLanding(cur?.landing),
    }
    if (cur && cur.sha === sha) {
      // Same head: only ever ADD facts (a bare discovery re-enqueue never erases a worker's attestation).
      cur.stream = ticket.stream ? fields.stream : cur.stream
      cur.preflightVerified = cur.preflightVerified || fields.preflightVerified
      if (fields.skipPreflightReview) cur.skipPreflightReview = true
      cur.opusReviewSha = fields.opusReviewSha || cur.opusReviewSha
      cur.lease = fields.lease
      cur.landing = fields.landing
      cur.priority = priority ?? lane.entryPriority(cur)
      const mainMoved =
        SHA_RE.test(String(ticket.mainSha || '')) && ticket.mainSha !== cur.failedMainSha
      if (cur.state !== 'failed' || !mainMoved) return { ...cur, enqueued: false }
      Object.assign(cur, { state: 'queued', attempts: 0, status: null, reason: '', logPath: null })
      Object.assign(cur, { failedMainSha: null, claimedBy: null, claimedAt: null, updatedAt: at })
      return { ...cur, enqueued: true }
    }
    const entry = {
      branch,
      sha,
      ...fields,
      priority: priority ?? (cur ? lane.entryPriority(cur) : 'normal'),
      state: 'queued',
      attempts: 0,
      enqueuedAt: at,
      updatedAt: at,
      status: null,
      reason: '',
      logPath: null,
      failure: null,
    }
    if (cur) Object.assign(cur, entry, { claimedBy: null, claimedAt: null })
    else q.entries.push(entry)
    return { ...entry, enqueued: true }
  })
}

/**
 * Claim up to min(`max`, adaptive N <= SOLO_ROUNDS_BUDGET x `soloSlots` (null: default slots), pass-rate size) queued
 * tickets oldest first for ONE rolling cycle (merge-train-batch-size.mts; BATCH_SIZE). Dead claims reclaimed first.
 * Only the highest ready lane is claimed (merge-train-priority.mts lane + starvation rules). Returns copies.
 * A queued `fix-p0-<id>` ticket whose P0 closed meanwhile is settled SUPERSEDED, never claimed.
 */
export function dequeueReadyBatch({
  file = queuePath(),
  max = Infinity,
  claimant = process.pid,
  now = Date.now,
  soloSlots = null,
  env = process.env,
} = {}) {
  return withQueue(file, q => {
    const at = new Date().toISOString()
    for (const line of size.reclaimDeadClaims(q.entries, pidAlive, at)) log(line)
    for (const line of dropSupersededP0Tickets(q.entries, env, at)) log(line) // closed P0 fix-forwards
    const queued = q.entries
      .filter(e => e.state === 'queued' && !activeHold(q, e.branch))
      .sort((a, b) => String(a.enqueuedAt).localeCompare(String(b.enqueuedAt)))
    const bound = size.sizeReadyBatch(q, soloSlots, now())
    const aging = { boostMs: lane.priorityAgeBoostMs(env), nowMs: lane.queueClockMs(q.entries) }
    const { lane: picked, picked: ready } = lane.selectPriorityBatch(
      queued,
      lane.queueLastLane(q),
      Math.min(max, bound.n),
      aging,
    )
    if (ready.length) {
      q.lastLane = picked
      if (picked !== 'critical') log(size.formatBatchSizeLine(bound, ready.length, queued.length))
      log(
        `claimed ${ready.map(e => `${e.branch}@${e.sha.slice(0, 12)}${lane.priorityTag(e)}`).join(' ')}` +
          (ready.some(e => lane.entryPriority(e) !== picked)
            ? ` lane=${picked} (age-boosted)`
            : ''),
      )
    }
    for (const e of ready) {
      Object.assign(e, {
        state: 'in_flight',
        claimedBy: claimant,
        claimedAt: at,
        updatedAt: at,
        attempts: (e.attempts || 0) + 1,
      })
    }
    return ready.map(e => ({ ...e }))
  })
}

/** Coalesce window in ms: KOVO_MERGE_COALESCE_MS, else 15s (0 under the `node --test` runner). Invalid -> throws. */
export function coalesceWindowMs(env = process.env) {
  const raw = env.KOVO_MERGE_COALESCE_MS
  if (raw === undefined || raw === '') return env.NODE_TEST_CONTEXT ? 0 : COALESCE_WINDOW_MS
  const ms = Number(raw)
  if (!Number.isFinite(ms) || ms < 0)
    throw new Error(`KOVO_MERGE_COALESCE_MS must be a non-negative number of ms (got '${raw}')`)
  return ms
}

/**
 * Live feeder leases (FEEDER_LEASE_KINDS) in the cross-process pool-leases ledger. Post-job cooldown leases
 * (kovo-dispatch-helpers.mjs recordCooldownLease) belong to workers that already finished: never counted.
 */
export function countFeederLeases(opts = {}) {
  return readLeaseSnapshot(opts).leases.filter(
    l => FEEDER_LEASE_KINDS.includes(l.jobKind) && l.caller !== COOLDOWN_LEASE_CALLER,
  ).length
}

/** Tickets the next dequeueReadyBatch() would claim (queued + in-flight claims of a dead consumer). */
export function claimableCount(file = queuePath()) {
  return claimable(file).length
}
const claimable = file => {
  const q = readQueue(file)
  return q.entries.filter(
    e =>
      (e.state === 'queued' && !activeHold(q, e.branch)) ||
      (e.state === 'in_flight' && !pidAlive(e.claimedBy)),
  )
}

/**
 * Hold a lone claimable ticket for up to `windowMs` while feeder leases are live, so concurrently finishing
 * branches batch into one gate. Ends early once no feeder lease remains or `stopped()`. A ledger read error
 * ends the wait (logged): coalescing only ever delays, it never blocks a landing.
 * A lone CRITICAL ticket never waits (solo priority lane).
 * Returns `{ waitedMs, queued, feeders, reason }` (reason: disabled | not_single | critical | no_feeders |
 * feeders_done | window_elapsed | stopped | lease_ledger_error).
 */
export async function coalesceSingleTicket({
  file = queuePath(),
  windowMs = coalesceWindowMs(),
  feeders = countFeederLeases,
  pollMs = COALESCE_POLL_MS,
  sleep = delay,
  now = Date.now,
  stopped = () => false,
} = {}) {
  const lone = claimable(file)
  let queued = lone.length
  const done = (reason, waitedMs, active) => ({ waitedMs, queued, feeders: active, reason })
  if (!(windowMs > 0)) return done('disabled', 0, null)
  if (queued !== 1) return done('not_single', 0, null)
  if (lane.entryPriority(lone[0]) === 'critical') return done('critical', 0, null)
  const readFeeders = () => {
    try {
      return feeders()
    } catch (err) {
      log(`coalesce: lease ledger unreadable (${err?.message ?? err}); not waiting`)
      return null
    }
  }
  let active = readFeeders()
  if (active === null) return done('lease_ledger_error', 0, null)
  if (active === 0) return done('no_feeders', 0, 0)
  const start = now()
  const deadline = start + windowMs
  log(`coalesce: 1 queued ticket; waiting up to ${windowMs}ms for ${active} active feeder lease(s)`)
  let reason = 'window_elapsed'
  while (now() < deadline) {
    if (stopped()) {
      reason = 'stopped'
      break
    }
    await sleep(Math.min(pollMs, Math.max(1, deadline - now())))
    queued = claimableCount(file)
    active = readFeeders()
    if (active === null) {
      reason = 'lease_ledger_error'
      break
    }
    if (active === 0) {
      reason = 'feeders_done'
      break
    }
  }
  const waitedMs = now() - start
  log(`coalesce: ${reason} after ${waitedMs}ms; ${queued} claimable ticket(s)`)
  return done(reason, waitedMs, active)
}

function settle(q, branch, sha, patch) {
  const e = q.entries.find(x => x.branch === branch)
  if (!e || e.sha !== sha) return false // re-enqueued at a newer head while in flight: leave it queued
  if (e.state === 'landed' && patch.state === 'landed') return true // settled at its push: cycle end is a no-op
  return !!Object.assign(e, patch, { claimedBy: null, updatedAt: new Date().toISOString() })
}

export function markLanded(branch, sha, { file = queuePath(), landedSha = '' } = {}) {
  const reason = landedSha ? `landed ${landedSha}` : ''
  return withQueue(file, q => settle(q, branch, sha, { state: 'landed', status: 'MERGED', reason }))
}

export function markFailed(
  branch,
  sha,
  { file = queuePath(), status = 'FAILED', reason = '', mainSha },
) {
  const failure = failureRecord(
    { branch, sha },
    { status, reason, logPath: null },
    'failed',
    mainSha,
  )
  const patch = { state: 'failed', status, reason, failedMainSha: mainSha, failure }
  return withQueue(file, q => settle(q, branch, sha, patch))
}

function verdictPatch(r, attempts) {
  const base = { status: r.status, reason: r.note || '', logPath: r.logPath || null }
  if (LANDED_STATUSES.includes(r.status)) return [{ ...base, state: 'landed' }, 'landed']
  if (NEUTRAL_STATUSES.includes(r.status))
    return [{ ...base, state: 'queued', attempts: Math.max(0, attempts - 1) }, 'requeued']
  if (!RETRY_STATUSES.includes(r.status)) return [{ ...base, state: 'failed' }, 'failed']
  if (attempts < MAX_ATTEMPTS) return [{ ...base, state: 'queued' }, 'requeued']
  return [
    {
      ...base,
      state: 'failed',
      reason: `re-queue budget exhausted after ${attempts} attempt(s): ${base.reason}`,
    },
    'failed',
  ]
}

/** Shepherd-readable record of the latest rejecting verdict (GATE_FAILED / CONFLICT_DEFERRED / BLOCKED_KERNEL_REVIEW
 *  ...); landed clears it, neutral re-queues (red main, dry-run) keep the previous record. */
function failureRecord(claim, patch, bucket, mainSha) {
  if (bucket === 'landed') return null
  if (NEUTRAL_STATUSES.includes(patch.status)) return undefined
  const { status, logPath, reason: summary } = patch
  return {
    branch: claim.branch,
    sha: claim.sha,
    failedMainSha: mainSha || null,
    status,
    logPath,
    summary,
  }
}

/**
 * Settle every claimed ticket from a merge-batch summary `results` array in ONE locked write.
 * MERGED/NOOP -> landed; RETRY_STATUSES (conflict / base moved / ff race / ...) -> re-queued (until MAX_ATTEMPTS);
 * red-main / MAIN_RED / dry-run -> re-queued without spending an attempt; everything else -> failed.
 * Also folds a normal-lane batch's outcome into the adaptive batch size (`q.batchSize`, BATCH_ADAPT).
 */
export function applyBatchResults(claimed, results, { file = queuePath(), mainSha }) {
  const byBranch = new Map((results || []).map(r => [r.branch, r]))
  return withQueue(file, q => {
    const out = { landed: [], requeued: [], failed: [], stale: [] }
    for (const c of claimed) {
      const row = byBranch.get(c.branch)
      const r = isMergeStatus(row?.status)
        ? row
        : { status: MERGE_STATUS.UNRESOLVED, note: 'no valid merge-batch verdict' }
      const cur = q.entries.find(x => x.branch === c.branch)
      const attempts = cur ? cur.attempts || 0 : 0
      const [patch, bucket] = verdictPatch(r, attempts)
      patch.failedMainSha = bucket === 'failed' ? mainSha : null // fix-on-sight: re-gate once main moves
      const failure = failureRecord(c, patch, bucket, mainSha)
      if (failure !== undefined) patch.failure = failure
      if (settle(q, c.branch, c.sha, patch)) out[bucket].push(c.branch)
      else out.stale.push(c.branch)
    }
    const adapt = size.recordBatchOutcome(q, claimed, results || [])
    if (adapt) log(adapt)
    return out
  })
}

/** Put claims back (consumer crashed before producing verdicts). */
export function releaseClaims(claimed, { file = queuePath() } = {}) {
  return withQueue(file, q => {
    for (const c of claimed) {
      const e = q.entries.find(x => x.branch === c.branch)
      if (!e || e.sha !== c.sha || e.state !== 'in_flight') continue
      settle(q, c.branch, c.sha, { state: 'queued', attempts: Math.max(0, (e.attempts || 1) - 1) })
    }
    return true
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

function isNonKernelBranch(repo, base, head) {
  const changed = changedPaths(repo, `${base}...${head}`)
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

export function parsePremergeReviewNote(text) {
  const out = {}
  for (const line of String(text || '').split('\n')) {
    const i = line.indexOf('=')
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  return out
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
  const n = parsePremergeReviewNote(note.out)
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

const clean = s =>
  String(s)
    .replace(/[\r\n,=]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160)
const uniq = xs => [...new Set(xs.map(clean).filter(Boolean))].slice(0, MAX_DIAG_ITEMS)
const BAD_CONCLUSIONS = new Set(['failure', 'timed_out', 'startup_failure'])
const TAP_NOT_OK_RE = /^\s*not ok \d+ - (.+?)\s*(?:#.*)?$/
const SPEC_CROSS_RE = /^\s*✖ (.+?)(?: \(\d[\d.]*m?s\))?$/
const TEST_FILE_RE = /\btests\/[\w./-]+\.test\.[cm]?[jt]s\b/g
// `gh run view --log-failed` prefixes: "<job>\t<step>\t<ISO timestamp> <text>".
const GH_LOG_PREFIX_RE = /^[^\t]*\t[^\t]*\t\d{4}-\d\d-\d\dT[\d:.]+Z ?/

/** Failing test names / files from a failed-job log (node:test TAP + spec reporters). */
export function failedTestsFromLog(text) {
  const names = []
  const files = []
  for (const raw of String(text || '').split('\n')) {
    const line = raw.replace(GH_LOG_PREFIX_RE, '')
    const m = TAP_NOT_OK_RE.exec(line) || SPEC_CROSS_RE.exec(line)
    if (m) names.push(m[1])
    for (const f of line.match(TEST_FILE_RE) || []) files.push(f)
  }
  return uniq([...files, ...names])
}

/** `{ failedJobs, failedTests, error }` for a GitHub Actions run (each gh call bounded by GH_TIMEOUT_MS). */
export function diagnoseCiRun({ runId, ghBin = 'gh', run = spawnSync }) {
  if (!/^\d+$/.test(String(runId || '')))
    return { failedJobs: [], failedTests: [], error: 'no numeric run id' }
  const call = args =>
    run(ghBin, args, { encoding: 'utf8', timeout: GH_TIMEOUT_MS, maxBuffer: 32 << 20 })
  const jobsR = call(['run', 'view', String(runId), '--json', 'jobs'])
  if (jobsR.status !== 0)
    return {
      failedJobs: [],
      failedTests: [],
      error: `gh run view --json jobs rc=${jobsR.status ?? 'timeout'}`,
    }
  let jobs = []
  try {
    jobs = JSON.parse(jobsR.stdout || '{}').jobs || []
  } catch (err) {
    return { failedJobs: [], failedTests: [], error: `gh jobs json unparsable: ${err.message}` }
  }
  const failed = jobs.filter(j => BAD_CONCLUSIONS.has(j && j.conclusion))
  const steps = j =>
    (j.steps || []).filter(s => BAD_CONCLUSIONS.has(s && s.conclusion)).map(s => s.name)
  const failedJobs = uniq(
    failed.map(j => (steps(j).length ? `${j.name} > ${steps(j)[0]}` : j.name)),
  )
  const logR = call(['run', 'view', String(runId), '--log-failed'])
  const failedTests = logR.status === 0 ? failedTestsFromLog(logR.stdout) : []
  return {
    failedJobs,
    failedTests,
    error: logR.status === 0 ? '' : `gh run view --log-failed rc=${logR.status ?? 'timeout'}`,
  }
}

/** `key=value` lines appended to `main-red.lock` (values comma-joined; `none` when the list is empty). */
export function redLockFields(diag) {
  const lines = [
    `failed_jobs=${diag.failedJobs.length ? diag.failedJobs.join(',') : 'none'}`,
    `failed_tests=${diag.failedTests.length ? diag.failedTests.join(',') : 'none'}`,
  ]
  if (diag.error) lines.push(`diagnostics_error=${clean(diag.error)}`)
  return `${lines.join('\n')}\n`
}

export function parseRedLock(text) {
  const out = parsePremergeReviewNote(text)
  const list = v =>
    v && v !== 'none'
      ? v
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
      : []
  return { ...out, failedJobs: list(out.failed_jobs), failedTests: list(out.failed_tests) }
}

/** One-line human summary of `main-red.lock` (reason + structured failing jobs/tests). */
export function describeRedLock(lockFile) {
  let text = ''
  try {
    text = readFileSync(lockFile, 'utf8')
  } catch (err) {
    return err.code === 'ENOENT' ? 'lock vanished' : `lock unreadable: ${err.code || err.message}`
  }
  const l = parseRedLock(text)
  const parts = [l.reason || text.trim().split('\n')[0] || 'no reason recorded']
  if (l.failedJobs.length) parts.push(`failed_jobs=${l.failedJobs.join(',')}`)
  if (l.failedTests.length) parts.push(`failed_tests=${l.failedTests.join(',')}`)
  return parts.join('; ').slice(0, 600)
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
 * Stops with CODE_STALE when merge-train code changed since load (lib/merge-train-code-freshness.mts).
 */
export async function drainRollingTrain(opts, deps) {
  const cycles = []
  for (;;) {
    if (deps.stopped()) return { status: 'STOPPED', cycles }
    if (existsSync(deps.redLock))
      return { status: 'BLOCKED_RED_LOCK', redLock: describeRedLock(deps.redLock), cycles }
    // Cycle boundary (flock released, claims settled): never claim with merge-train code that is now stale.
    const code = (deps.codeFreshness ?? processCodeFreshness).check()
    if (code.stale)
      return { status: 'CODE_STALE', codeStale: { old: code.old, new: code.new }, cycles }
    if (deps.sweepOrphans) await deps.sweepOrphans() // failed + unowned -> one repair dispatch per sha
    const lock = (deps.acquireLock || acquireQueueLock)(deps.lockPath, 0)
    if (!lock) return { status: 'LOCK_BUSY', cycles }
    let r
    let coalesce
    try {
      coalesce = await (
        deps.coalesce ?? (() => coalesceSingleTicket({ file: deps.file, stopped: deps.stopped }))
      )()
      r = await deps.runCycle(opts)
    } finally {
      lock.release()
    }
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
  const coalesce = () => coalesceSingleTicket({ file, windowMs, stopped })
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

/** Share a daemon invocation across concurrently completing DAG nodes and wait for their exact tickets. */
export function createDagMergeTrain({ repo, env, say, lockTimeoutMs, lockPollMs }) {
  const file = queuePath(env)
  /** branch -> { sha, opts } of its last enqueue (run-scoped: dropped with the train). */
  const tickets = new Map()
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
        let output
        try {
          output = await runFile(process.execPath, args, { cwd: repo, env })
        } catch (err) {
          if (!err.stdout)
            return { status: 'CYCLE_FAILED', error: err.stderr?.trim() || err.message }
          output = err
        }
        if (output.stderr) say(output.stderr.trimEnd())
        try {
          return JSON.parse(output.stdout)
        } catch (err) {
          return { status: 'CYCLE_FAILED', error: `unparseable sweep summary: ${err.message}` }
        }
      })
      .finally(() => {
        tick = undefined
      })
    return tick
  }
  const outcome = (branch, status, exit, note = '', logPath = null) => {
    const line = `merge-train: ${status} ${branch}${note ? ` — ${note}` : ''}`
    say(`[kovo-dispatch] ${line}`)
    return {
      exit,
      status,
      line,
      ...(logPath ? { logPath } : {}),
      ...(exit ? { summary: line } : {}),
    }
  }
  // Same path merge-queue-daemon.mjs checks (its child inherits `env`); never kick a sweep while present.
  const gateDir = resolveKovoStatePath('gate', env)
  const redLockFile = join(gateDir, 'main-red.lock')
  // A live `--daemon` consumer wakes on our enqueue and drains: waiters then only re-read their ticket.
  const standingFile = standingConsumerPath(gateDir)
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
  const enqueueTip = (
    branch,
    { stream, preflightVerified, priority, lease, allowLedgers, landing },
  ) => {
    const { out: sha } = gitOut(repo, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
    if (!sha) return outcome(branch, 'MISSING', 1, 'finished branch tip does not resolve')
    const prior = tickets.get(branch)
    // A preflight attestation covers only the tree it reviewed: a rebased / repaired tip re-earns it.
    const verified = preflightVerified && (!prior || prior.sha === sha)
    const skipPreflightReview = !verified && isNonKernelBranch(repo, 'main', sha)
    if (prior && prior.sha !== sha)
      say(
        `[kovo-dispatch] MERGE_REMERGE_TIP job=${stream} pinned=${prior.sha.slice(0, 12)} ` +
          `tip=${sha.slice(0, 12)} (stale pin dropped; enqueueing the current tip)`,
      )
    const opts = { stream, preflightVerified: verified, priority, lease, allowLedgers, landing }
    tickets.set(branch, { sha, opts })
    const ticket = enqueueBranch(
      { branch, sha, ...opts, skipPreflightReview, mainSha: mainHead(repo) },
      { file },
    )
    say(
      `[kovo-dispatch] MERGE_ENQUEUED job=${stream} sha=${sha.slice(0, 12)} state=${ticket.state}`,
    )
    return wait(branch, sha)
  }
  return {
    enqueue: async (branch, opts) => enqueueTip(branch, opts),
    /**
     * Re-merge after an auto-repair / red-main wait: re-enqueue at the branch's CURRENT tip with the first
     * enqueue's ticket facts (stream, lease; priority kept by the queue). A same-SHA re-enqueue only re-queues a
     * failed ticket once main moved, so an unchanged tip returns its honest verdict.
     */
    remerge: async branch => enqueueTip(branch, tickets.get(branch)?.opts ?? { stream: branch }),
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
    else if (a.startsWith('--')) o[a.slice(2)] = argv[++i]
    else o._.push(a)
  }
  return o
}

export async function cli(argv) {
  const o = cliArgs(argv)
  const cmd = o._[0]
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
    process.stdout.write(`${JSON.stringify(queue)}\n`)
    return 0
  }
  if (cmd === 'hold' || cmd === 'release') {
    if (!o.branch || (cmd === 'hold' && !o['until-landed'])) {
      process.stderr.write(
        'merge-train-queue: hold needs --branch <b> --until-landed <b2>; release needs --branch <b>\n',
      )
      return 2
    }
    const hold = setHold(o.branch, cmd === 'hold' ? o['until-landed'] : null, o.reason ?? '')
    log(
      cmd === 'hold'
        ? `HOLD ${o.branch} until-landed=${hold.untilLanded}`
        : `HOLD_RELEASED ${o.branch}`,
    )
    return 0
  }
  if (cmd === 'enqueue') {
    const repo = resolve(o.repo || process.cwd())
    const sha =
      o.sha ||
      gitOut(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${o.branch}^{commit}`]).out
    const current = readQueue().entries.find(e => e.branch === o.branch) ?? null // same-SHA bump: no re-check
    const check = {
      repoRoot: repo,
      branch: o.branch,
      sha,
      skip: o.skipCheck === true,
      stream: o.stream || o.branch,
      ticket: current,
    }
    if (!preEnqueueCheckCli(check, log)) return 1
    const ticket = {
      branch: o.branch,
      sha,
      stream: o.stream,
      preflightVerified: o.preflightVerified,
      skipPreflightReview: o.skipPreflightReview,
      opusReviewSha: o['opus-review-sha'],
      priority: o.priority,
      mainSha: mainHead(repo),
      landing: DEFAULT_LANDING,
    }
    const r = enqueueBranch(ticket)
    process.stdout.write(`${JSON.stringify(r)}\n`)
    return 0
  }
  process.stderr.write(
    'usage: merge-train-queue.mjs enqueue --branch <b> [--sha s] [--skip-preflight-review]' +
      ' [--priority critical|high|normal|low|p0..p3] [--skip-check]' +
      ' | status | red-lock-fields --run <id> [--gh bin]\n',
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
