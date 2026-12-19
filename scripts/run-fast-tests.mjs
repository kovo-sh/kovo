#!/usr/bin/env node
/**
 * Fast-test runner helpers (`scripts/run-fast-tests.sh`):
 *
 *   - load-aware default concurrency (`computeAdaptiveConcurrency`; CLI `--print-adaptive-concurrency`);
 *   - contention-flake isolated retry (CI-FLAKE-RESILIENCE): `runIsolatedFlakeRetries` re-runs each file
 *     that failed while it overlapped another in-flight unit (`concurrency > 1`) exactly once, serially,
 *     after the parallel pool drains (zero concurrent neighbours). A second failure stays a hard FAIL; an
 *     isolated pass is reported as `FLAKY_PASS` and appended to `flake-ledger.jsonl` (never silent).
 *     Opt out with `run-fast-tests.sh --no-flake-retry` / `KOVO_NO_FLAKE_RETRY=1`.
 *   - host-wide test-child slots (FLEET-CPU-OPTIMIZE b2, `createHostTestSlotPool`): every test child of every
 *     concurrent runner on one host holds `testSlotWeight` (its CPU/wall history, 1..4 cores) of the
 *     `floor(0.8 * cores)` pid-claim slot files under `${KOVO_CACHE_DIR:-~/.cache/kovo}/test-slots`, claimed
 *     all-or-none, so simultaneous gates share one budget for estimated CPU demand;
 *   - rejected-batch salvage (FLEET-CPU-OPTIMIZE c2, `planBatchSalvage`): TAP-verified completed files of a
 *     rejected shared batch are kept; only the incomplete / failing remainder re-runs isolated.
 *   - live unit-pool slots (GATE-SLOTS-6 a, GATE-LIVE-CLAMP a, `createLiveSlotSizer`): auto-sized runs re-size the
 *     pool from this node's current CPU use at every unit start; explicit operator budgets stay constant.
 */

import { spawnSync } from 'node:child_process'
import { mkdirSync, readdirSync, watch } from 'node:fs'
import { availableParallelism, cpus, homedir, loadavg, totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createLiveSlotGovernor, hostCpuProbe } from './lib/dynamic-test-slots.mts'
import { acquirePidLock, pidAlive, readPidLockHolder, releasePidLock } from './lib/pid-claim.mts'
import { readFlakeRowHost, writeFlakeRows } from './lib/flake-ledger-sink.mts'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
const normFile = f =>
  String(f ?? '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')

/**
 * Load-aware default test concurrency for a shared host. `envConcurrency` (KOVO_TEST_CONCURRENCY) wins
 * unchanged. Otherwise the base is 55% of cores clamped to [4, 16] (never 24/32 jobs on a shared box),
 * and when load1 already exceeds half the cores the default shrinks to 60% of the cores still free
 * (min 4), so two concurrent gates on a 32-core host cannot spike load1 into timing flakes. CI runners
 * are dedicated (their own load is the suite), so `isCi` keeps the base default. `totalMemBytes`
 * bounds the result at ~1.5 GiB RAM per job (floor 4), so small-RAM hosts never OOM.
 */
export const MEM_BYTES_PER_JOB = 1.5 * 1024 ** 3

export function computeAdaptiveConcurrency({
  nproc,
  load1 = 0,
  envConcurrency,
  isCi = false,
  totalMemBytes,
} = {}) {
  const explicit = typeof envConcurrency === 'string' ? envConcurrency.trim() : envConcurrency
  if (explicit !== undefined && explicit !== null && explicit !== '') {
    const n = Number(explicit)
    if (Number.isInteger(n) && n >= 1) return n
  }
  const cores = Number.isFinite(nproc) && nproc > 0 ? Math.floor(nproc) : 4
  const base = Math.min(16, Math.max(4, Math.floor(cores * 0.55)))
  const load = Number.isFinite(load1) && load1 > 0 ? load1 : 0
  const cpuJobs =
    isCi || load <= cores * 0.5
      ? base
      : Math.min(base, Math.max(4, Math.floor(Math.max(4, cores - load) * 0.6)))
  if (!Number.isFinite(totalMemBytes) || totalMemBytes <= 0) return cpuJobs
  return Math.max(4, Math.min(cpuJobs, Math.floor(totalMemBytes / MEM_BYTES_PER_JOB)))
}

/**
 * Live unit-pool slot count (GATE-SLOTS-6 a, GATE-LIVE-CLAMP a), read by `runUnitPool` before every unit start and
 * lookahead pull. `live` (auto-sized jobs: no `--jobs` / `KOVO_TEST_CONCURRENCY`, and `KOVO_FAST_TEST_JOBS` unset or
 * marked `KOVO_FAST_TEST_JOBS_AUTO=1`) clamps `ceiling` to the cores free right now: `createLiveSlotGovernor` over
 * `probe` (default: this host's /proc/stat busy-delta windows, EWMA + hysteresis), counting the pool's own `inflight`
 * units as busy only once. Without `live` the operator's budget is returned unchanged. Throws on bad input.
 */
export function createLiveSlotSizer({ ceiling, live, probe = hostCpuProbe() }) {
  if (!Number.isInteger(ceiling) || ceiling < 1)
    throw new RangeError(`ceiling must be >= 1, got ${ceiling}`)
  if (!live) return () => ceiling
  const governor = createLiveSlotGovernor(ceiling, probe)
  return inflight => governor(inflight).slots
}

/** computeAdaptiveConcurrency for this host and environment. */
export function hostAdaptiveConcurrency(env = process.env) {
  return computeAdaptiveConcurrency({
    nproc: typeof availableParallelism === 'function' ? availableParallelism() : cpus().length,
    load1: loadavg()[0],
    envConcurrency: env.KOVO_TEST_CONCURRENCY,
    isCi: /^(1|true)$/i.test(String(env.CI ?? '')),
    totalMemBytes: totalmem(),
  })
}

/** True when contention-flake retries are disabled (`--no-flake-retry` or `KOVO_NO_FLAKE_RETRY=1`). Pure. */
export function flakeRetryDisabled({ argv = [], env = process.env } = {}) {
  if (Array.isArray(argv) && argv.includes('--no-flake-retry')) return true
  return /^(1|true|yes)$/i.test(String(env?.KOVO_NO_FLAKE_RETRY ?? '').trim())
}

/**
 * Which failing results get one isolated retry. Only files that failed while overlapping another
 * in-flight unit (`overlapped === true`) under `concurrency > 1` qualify: a serial-run failure had no
 * neighbours to blame. More overlapped failures than worker slots is a real break, not contention, so
 * nothing is retried (`skipped: 'mass_failure'`) and the run fails fast. Pure.
 */
export function planFlakeRetries(results, { concurrency, enabled = true } = {}) {
  const failed = (Array.isArray(results) ? results : []).filter(r => r && r.ok === false)
  if (failed.length === 0) return { candidates: [], skipped: null }
  if (!enabled) return { candidates: [], skipped: 'disabled' }
  if (!(Number.isInteger(concurrency) && concurrency > 1))
    return { candidates: [], skipped: 'serial_run' }
  const candidates = failed.filter(r => r.overlapped === true)
  if (candidates.length === 0) return { candidates: [], skipped: 'no_overlap' }
  if (candidates.length > concurrency) return { candidates: [], skipped: 'mass_failure' }
  return { candidates, skipped: null }
}

/**
 * Re-run every planned candidate once via `rerun(file)`, strictly one at a time (the caller invokes
 * this only after its parallel pool has drained). Returns `flaky` (isolated retry passed) and
 * `failedAgain` (still failing: the caller keeps the hard FAIL). A rerun that throws counts as a
 * failure. Never mutates `results`.
 */
export async function runIsolatedFlakeRetries(
  results,
  { concurrency, enabled = true, rerun } = {},
) {
  const plan = planFlakeRetries(results, { concurrency, enabled })
  const flaky = []
  const failedAgain = []
  for (const first of plan.candidates) {
    let retry = null
    let retryError = null
    try {
      retry = await rerun(first.file)
    } catch (err) {
      retryError = String(err?.message ?? err)
    }
    const entry = { file: first.file, reason: String(first.reason ?? ''), first, retry, retryError }
    if (retry && retry.ok === true) flaky.push(entry)
    else failedAgain.push(entry)
  }
  return {
    concurrency,
    skipped: plan.skipped,
    candidates: plan.candidates.length,
    flaky,
    failedAgain,
  }
}

/** The one flake-ledger path / sink resolver (lib/flake-ledger-sink.mts): `$KOVO_FLAKE_LEDGER`, else
 * `<merge-train queue dir>/flake-ledger.jsonl`; a sharded-gate shard child writes its rows into its gate log. */
export {
  FLAKE_LEDGER_FILE,
  flakeLedgerPath,
  flakeLedgerSink,
  sampleFlakeRowHost,
} from './lib/flake-ledger-sink.mts'

/** Commit under test: `git rev-parse HEAD`, else `GITHUB_SHA`, else `'unknown'`. */
export function resolveHeadSha({ root = REPO_ROOT, env = process.env, exec = spawnSync } = {}) {
  const r = exec('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' })
  const sha = (r.status ?? 1) === 0 ? String(r.stdout ?? '').trim() : ''
  if (/^[0-9a-f]{7,64}$/i.test(sha)) return sha
  const gh = String(env?.GITHUB_SHA ?? '').trim()
  return /^[0-9a-f]{7,64}$/i.test(gh) ? gh : 'unknown'
}

/** Reason prefix of every isolated-retry ledger row (`flakeLedgerEntries`); the first run's failure text follows. */
export const FLAKE_PASS_REASON_PREFIX = 'contention_fail_isolated_pass: '
/** First-run failure texts of a timed-out file: the runner's wall-cap kill (run-fast-tests.sh `<timeout>` case,
 *  `TIMEOUT (>Ns)`) and a node:test case timeout (`test timed out after Nms`). */
export const FLAKE_TIMEOUT_REASON_TOKENS = Object.freeze(['TIMEOUT (>', 'test timed out after'])

/** True when a flake-ledger row is an isolated-retry pass whose first run timed out (the perf digest reads it). */
export function isTimeoutFlakeRow(row) {
  const reason = row?.reason
  return (
    typeof reason === 'string' &&
    reason.startsWith(FLAKE_PASS_REASON_PREFIX) &&
    FLAKE_TIMEOUT_REASON_TOKENS.some(t => reason.includes(t))
  )
}

/**
 * Structured `{ ts, sha, file, reason, host }` ledger rows for isolated-retry passes; `host` is the failing first
 * run's block (`f.first.host`, runTestChild's lib/flake-ledger-sink.mts `sampleFlakeRowHost`). A first run without
 * one throws (the block is required). Pure.
 */
export function flakeLedgerEntries(flaky, { sha, now = () => new Date() } = {}) {
  const ts = now().toISOString()
  return (Array.isArray(flaky) ? flaky : []).map(f => ({
    ts,
    sha: String(sha ?? 'unknown'),
    file: normFile(f.file),
    reason: clip(
      `${FLAKE_PASS_REASON_PREFIX}${String(f.reason ?? '')
        .replace(/\s+/g, ' ')
        .trim()}`,
      240,
    ),
    host: firstRunHost(f),
  }))
}

function firstRunHost(f) {
  const host = readFlakeRowHost(f?.first)
  if (host === null)
    throw new Error(`flake row for ${normFile(f?.file)}: first run carries no host block`)
  return host
}

/**
 * Write ledger rows to `sink` (lib/flake-ledger-sink.mts `flakeLedgerSink`): JSONL append, or one shard-log line each
 * (`emit`). An unwritable state dir never fails the run: the outcome is returned (`error` set, `written: 0`) so the
 * caller prints a visible WARN instead.
 */
export function appendFlakeLedger(entries, { sink, emit = line => console.error(line) }) {
  const w = writeFlakeRows(sink, Array.isArray(entries) ? entries : [], emit)
  return { path: w.where, written: w.written, error: w.error }
}

/** Human summary lines for the isolated-retry pass (`FLAKY_PASS` / `FLAKE_RETRY_FAIL` / skip / ledger). Pure. */
export function formatFlakeRetrySummary(outcome, ledger = null) {
  if (!outcome) return []
  const lines = []
  const n = outcome.concurrency
  for (const f of outcome.flaky)
    lines.push(
      `FLAKY_PASS: ${f.file} — failed under concurrency=${n}, passed its isolated retry (first run: ${clip(f.reason, 160)})`,
    )
  for (const f of outcome.failedAgain)
    lines.push(`FLAKE_RETRY_FAIL: ${f.file} — failed again in isolation (hard FAIL)`)
  if (outcome.skipped === 'mass_failure')
    lines.push(
      `FLAKE_RETRY_SKIPPED: more overlapped failures than concurrency=${n} (a real break, not contention); no retries`,
    )
  if (ledger?.written > 0)
    lines.push(`flake-ledger: appended ${ledger.written} row(s) to ${ledger.path}`)
  if (ledger?.error) lines.push(`WARN: flake-ledger not written (${ledger.error}): ${ledger.path}`)
  return lines
}

/** Share of host cores that concurrent test children of ALL runners on one host may occupy. */
export const TEST_SLOT_CORE_SHARE = 0.8
/**
 * Slot-wait wake ceiling: a waiting runner re-scans on every `fs.watch` event of the slot dir (a release unlinks a
 * slot file) and at least this often (dead-holder reclaim and missed watch events).
 */
export const TEST_SLOT_WAKE_CEILING_MS = 10
/** Stale-slot reclaim scan interval while every slot file exists (dead-holder detection). */
export const TEST_SLOT_RECLAIM_SCAN_MS = 1000

/**
 * Host-wide concurrent test-child slots: `KOVO_TEST_SLOTS` (integer >= 1) wins, else `floor(0.8 * cores)`
 * (min 1). Pure.
 */
export function hostTestSlotCount({ nproc, envSlots } = {}) {
  const explicit = Number(String(envSlots ?? '').trim() || Number.NaN)
  if (Number.isInteger(explicit) && explicit >= 1) return explicit
  const cores = Number.isFinite(nproc) && nproc > 0 ? Math.floor(nproc) : 1
  return Math.max(1, Math.floor(cores * TEST_SLOT_CORE_SHARE))
}

/**
 * `${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/test-slots`. Hermetic suites get a sandboxed `KOVO_CACHE_DIR`, so a runner
 * nested inside a test never waits on (or deadlocks against) the slots its own parent runner holds. Pure given env.
 */
export function testSlotDir(env = process.env) {
  const cache =
    String(env?.KOVO_CACHE_DIR ?? '').trim() ||
    join(String(env?.HOME ?? '').trim() || homedir(), '.cache', 'kovo')
  return join(cache, 'test-slots')
}

/** Cores charged to the heaviest test child: `testSlotWeight` clamps the measured CPU/wall ratio to `1..4`. */
export const TEST_SLOT_HEAVY_CORES = 4

/**
 * Host slots one isolated test child holds: its last isolated run's CPU-to-wall ratio (`GATE_FILE_CPU_MS` over
 * `GATE_FILE_MS`, persisted in the host timing history) rounded to the nearest integer and clamped to
 * `1..TEST_SLOT_HEAVY_CORES`.
 * Missing or unusable history costs one slot. The pool further clamps the weight to its capacity.
 */
export function testSlotWeight({ cpuMs, wallMs } = {}) {
  if (!(Number.isFinite(cpuMs) && cpuMs > 0 && Number.isFinite(wallMs) && wallMs > 0)) return 1
  return Math.min(TEST_SLOT_HEAVY_CORES, Math.max(1, Math.round(cpuMs / wallMs)))
}

const SLOT_FILE_RE = /^slot-(\d+)$/

/**
 * Default slot-dir watcher: `onChange` on every dir event (unref'd, never keeps the runner alive); returns its close
 * function. A watcher that cannot start or errors is counted via `onError` and closed: the wake ceiling still bounds
 * the wait.
 */
function watchSlotDir(dir, onChange, onError) {
  let w
  try {
    w = watch(dir, { persistent: false }, () => onChange())
  } catch {
    onError()
    return () => {}
  }
  w.on('error', () => {
    onError()
    w.close()
  })
  return () => w.close()
}

/**
 * Host-wide weighted test-child slot pool over `slots` pid-claim files (`slot-<i>`, scripts/lib/pid-claim.mts) in
 * `dir`. A claim is held by this process's pid, so a crashed runner's slots are reclaimed by the next waiter
 * (dead-pid liveness). `acquire(weight)` resolves `{ index, indices, weight, slotWaitMs, slotsHeld, slotsTotal, release }`
 * (`slotsHeld`: slot files of every runner present right after the claim) once `weight` slots
 * (clamped to `1..slots`, so a heavy child always fits an idle pool) are claimed all-or-none: a partial claim is
 * rolled back, so a waiter never holds slots (no hold-and-wait, no deadlock). In-process waiters are served FIFO
 * (head-of-line), so a heavy child is never starved by lighter ones queued behind it. Across processes the same
 * head-of-line rule holds through the `head` pid-claim file: a waiter that found the pool short claims it, and while
 * another live process holds it every other runner's acquire defers (even onto free slots) until the head is served,
 * so another runner's stream of light children cannot keep a heavy waiter from ever seeing `weight` free slots
 * (no new cap: the head holds no slots, and a dead head is reclaimed by liveness). `release()` frees exactly the
 * lease's slots once and returns how many it freed. A waiter wakes on the slot dir's `fs.watch` events (another
 * runner's release) or in-process releases, and at least every TEST_SLOT_WAKE_CEILING_MS. `stats()` is the wait
 * telemetry the runner prints (`watchErrors`: watcher failures, the ceiling alone wakes those waits).
 * `releaseAll()` (sync) frees every held slot on runner exit.
 */
export function createTestSlotPool({
  dir,
  slots,
  pid = process.pid,
  isAlive = pidAlive,
  now = () => Date.now(),
  sleep = ms => new Promise(res => setTimeout(res, ms)),
  watchDir = watchSlotDir,
} = {}) {
  const held = new Set()
  const queue = []
  let wake = null
  const stats = {
    slots,
    dir,
    acquisitions: 0,
    waited: 0,
    waitedMs: 0,
    maxWaitMs: 0,
    heavy: 0,
    maxWeight: 0,
    watchErrors: 0,
  }
  let unwatch = null
  let lastReclaimScan = Number.NEGATIVE_INFINITY
  const paths = i => ({ stateDir: dir, pidFile: join(dir, `slot-${i}`) })
  const headPaths = { stateDir: dir, pidFile: join(dir, 'head') }
  let holdsHead = false
  const releaseHead = () => {
    if (!holdsHead) return
    holdsHead = false
    releasePidLock(headPaths, { pid })
  }
  /** Another live runner's waiter is the host-wide head: defer to it, never take the slots it is waiting for. */
  const headHeldByOther = () => {
    if (holdsHead) return false
    const holder = readPidLockHolder(headPaths.pidFile)
    return Number.isInteger(holder) && holder > 0 && holder !== pid && isAlive(holder)
  }
  // The slot dir as this pool's last attempt left it: a watch event only wakes a waiter when ANOTHER runner changed
  // it (a release or claim), never for this pool's own all-or-none claim + rollback writes (a self-wake storm).
  const listing = () => readdirSync(dir).sort().join('\0')
  let lastListing = ''
  const onDirChange = () => {
    let now
    try {
      now = listing()
    } catch {
      now = null // dir gone or unreadable: wake, so the next attempt recreates it or surfaces the error
    }
    if (now !== lastListing) kick()
  }
  // One attempt by this process's queue head: served -> drop the head claim; short -> claim the host-wide head.
  const attempt = weight => {
    if (headHeldByOther()) return null
    const got = tryAcquire(weight)
    if (got) releaseHead()
    else if (!holdsHead) holdsHead = acquirePidLock(headPaths, { pid, isAlive })
    if (!got) lastListing = listing()
    return got
  }
  const releaseIndex = index => {
    if (!held.delete(index)) return 0
    releasePidLock(paths(index), { pid })
    return 1
  }
  const kick = () => {
    const w = wake
    wake = null
    w?.resolve()
  }
  const claim = i => {
    if (held.has(i) || !acquirePidLock(paths(i), { pid, isAlive })) return false
    held.add(i)
    return true
  }
  // All-or-none: `weight` slot indices, or null with every slot claimed on the way released (also on a throw).
  function tryAcquire(weight) {
    const got = []
    const take = i => got.length < weight && claim(i) && got.push(i)
    let ok = false
    try {
      mkdirSync(dir, { recursive: true })
      const present = new Set()
      for (const name of readdirSync(dir)) {
        const m = SLOT_FILE_RE.exec(name)
        if (m) present.add(Number(m[1]))
      }
      for (let i = 0; i < slots && got.length < weight; i += 1) if (!present.has(i)) take(i)
      // Every free slot file is taken: a dead holder's claim is reclaimed by acquirePidLock (rate-limited scan).
      if (got.length < weight && now() - lastReclaimScan >= TEST_SLOT_RECLAIM_SCAN_MS) {
        lastReclaimScan = now()
        for (let i = 0; i < slots && got.length < weight; i += 1) if (present.has(i)) take(i)
      }
      ok = got.length === weight
      return ok ? got : null
    } finally {
      if (!ok) for (const i of got) releaseIndex(i)
    }
  }
  const slotFilesPresent = () => readdirSync(dir).filter(n => SLOT_FILE_RE.test(n)).length
  const lease = (indices, weight, slotWaitMs) => {
    let live = true
    return {
      index: indices[0],
      indices,
      weight,
      slotWaitMs,
      slotsHeld: slotFilesPresent(),
      slotsTotal: slots,
      release: () => {
        if (!live) return 0
        live = false
        let freed = 0
        for (const i of indices) freed += releaseIndex(i)
        kick()
        return freed
      },
    }
  }
  return {
    async acquire(weight = 1) {
      const w = Math.min(slots, Number.isInteger(weight) && weight > 1 ? weight : 1)
      const t0 = now()
      const ticket = {}
      queue.push(ticket)
      try {
        let indices = queue[0] === ticket ? attempt(w) : null
        const contended = indices === null
        while (indices === null) {
          wake ??= Promise.withResolvers()
          unwatch ??= watchDir(dir, onDirChange, () => (stats.watchErrors += 1))
          await Promise.race([sleep(TEST_SLOT_WAKE_CEILING_MS), wake.promise])
          if (queue[0] === ticket) indices = attempt(w)
        }
        // Only an acquisition that found the pool full (or queued behind one that did) counts as a wait.
        const waitedMs = contended ? now() - t0 : 0
        stats.acquisitions += 1
        if (w > 1) stats.heavy += 1
        stats.maxWeight = Math.max(stats.maxWeight, w)
        if (contended) {
          stats.waited += 1
          stats.waitedMs += waitedMs
          stats.maxWaitMs = Math.max(stats.maxWaitMs, waitedMs)
        }
        return lease(indices, w, waitedMs)
      } finally {
        queue.splice(queue.indexOf(ticket), 1)
        if (queue.length === 0) {
          releaseHead() // a throwing head never strands the host-wide claim
          unwatch?.()
          unwatch = null
        }
        kick() // the next queued waiter (now head) retries at once
      }
    },
    releaseAll() {
      for (const index of [...held]) releaseIndex(index)
      releaseHead()
    },
    stats: () => ({ ...stats }),
  }
}

/**
 * The runner's host pool: `hostTestSlotCount` slots in `testSlotDir(env)`, every held slot released on process
 * exit (a SIGKILLed runner's slots are reclaimed by dead-pid liveness instead).
 */
export function createHostTestSlotPool(env = process.env) {
  const pool = createTestSlotPool({
    dir: testSlotDir(env),
    slots: hostTestSlotCount({
      nproc: typeof availableParallelism === 'function' ? availableParallelism() : cpus().length,
      envSlots: env.KOVO_TEST_SLOTS,
    }),
  })
  process.on('exit', () => pool.releaseAll())
  return pool
}

/** One-line slot-wait telemetry (`null` when no acquisition ever waited). Pure. */
export function formatTestSlotStats(stats) {
  if (!stats || stats.waited === 0) return null
  return (
    `test-slots: ${stats.waited}/${stats.acquisitions} child spawn(s) waited for a host slot ` +
    `(total ${(stats.waitedMs / 1000).toFixed(1)}s, max ${(stats.maxWaitMs / 1000).toFixed(1)}s; ` +
    `${stats.slots} slot(s) in ${stats.dir}` +
    `${stats.heavy > 0 ? `; ${stats.heavy} weighted spawn(s), max weight ${stats.maxWeight}` : ''}` +
    `${stats.watchErrors > 0 ? `; ${stats.watchErrors} slot-dir watch error(s), woken by the ${TEST_SLOT_WAKE_CEILING_MS}ms ceiling` : ''})`
  )
}

/**
 * Which files of a REJECTED shared batch keep their TAP-verified batch results (FLEET-CPU-OPTIMIZE c2). Returns
 * `{ mode, why, segments }`: `segments` maps each salvage-candidate file to its own TAP segment (the caller still
 * evaluates each one and re-runs isolated anything that is not a clean pass). Pure.
 *
 *   - `timeout` -> `partial`: the stream was cut mid-run, so the longest event prefix that splits cleanly
 *     (`splitTap` over the TAP plus a synthetic `1..n` plan) is used, and only files followed by a different
 *     file's result (and reported contiguously) are complete; the last reported file may still have been running.
 *   - `case-failure:*`, `no-results:*`, or `exit 1` with >= 1 attributed failing file (`culprits`) -> `complete`:
 *     the stream must split exactly (plan == results == events).
 *   - anything else (`exit` with no attributed failure, e.g. a root `after` hook or an unhandled error after the
 *     last test; crashes; `attribution-mismatch`) -> `none`: file attribution is unreliable, re-run everything.
 */
export function planBatchSalvage({ files, reason, culprits = [], events, tapText, splitTap } = {}) {
  const none = why => ({ mode: 'none', why, segments: new Map() })
  if (!Array.isArray(events) || events.length === 0 || events.some(e => !e?.file))
    return none('unattributed')
  const inBatch = new Set(Array.isArray(files) ? files : [])
  const keepBatchFiles = segments => {
    for (const f of [...segments.keys()]) if (!inBatch.has(f)) segments.delete(f)
    return segments
  }
  const why = String(reason ?? '')
  if (why === 'timeout') {
    const text = String(tapText ?? '').replace(/\n?$/, '\n')
    for (let n = events.length; n >= 2; n -= 1) {
      const prefix = events.slice(0, n)
      const segments = splitTap(`${text}1..${n}\n`, prefix)
      if (!segments) continue
      const runs = new Map()
      prefix.forEach((e, i) => {
        if (i === 0 || prefix[i - 1].file !== e.file) runs.set(e.file, (runs.get(e.file) ?? 0) + 1)
      })
      for (const f of [...segments.keys()])
        if (f === prefix[n - 1].file || runs.get(f) !== 1) segments.delete(f)
      return { mode: 'partial', why, segments: keepBatchFiles(segments) }
    }
    return none('truncated_unsplittable')
  }
  const attributable =
    why.startsWith('case-failure:') ||
    why.startsWith('no-results:') ||
    (why === 'exit 1' && Array.isArray(culprits) && culprits.length > 0)
  if (!attributable) return none('unattributable_exit')
  const segments = splitTap(String(tapText ?? ''), events)
  return segments
    ? { mode: 'complete', why, segments: keepBatchFiles(segments) }
    : none('attribution-mismatch')
}

export const USAGE = `Usage: node scripts/run-fast-tests.mjs --print-adaptive-concurrency
`

export function main(
  argv = process.argv.slice(2),
  {
    env = process.env,
    stdout = s => process.stdout.write(s),
    stderr = s => process.stderr.write(s),
  } = {},
) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    stdout(USAGE)
    return 0
  }
  if (argv.length === 1 && argv[0] === '--print-adaptive-concurrency') {
    stdout(`${hostAdaptiveConcurrency(env)}\n`)
    return 0
  }
  stderr(`unknown arguments: ${argv.join(' ') || '(none)'}\n${USAGE}`)
  return 64
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
