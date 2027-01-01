#!/usr/bin/env node
/**
 * Fast-test runner helpers (`scripts/run-fast-tests.sh`):
 *
 *   - core-based ceiling of auto-sized live runs (`liveSlotCeiling`; CLI `--print-live-ceiling`), and the load-aware
 *     width of consumers without a live sizer (`computeAdaptiveConcurrency`; CLI `--print-adaptive-concurrency`);
 *   - contention-flake isolated retry (CI-FLAKE-RESILIENCE): `runIsolatedFlakeRetries` re-runs each file
 *     that failed while it overlapped another in-flight unit (`concurrency > 1`) exactly once, serially,
 *     after the parallel pool drains (zero concurrent neighbours). A second failure stays a hard FAIL; an
 *     isolated pass is reported as `FLAKY_PASS` and appended to `flake-ledger.jsonl` (never silent). A file that timed
 *     out on an overloaded shard of a split merge gate is not re-run here: another node's run decides it
 *     (lib/contended-timeout-retry.mts `overloadedHandOff`).
 *     Opt out with `run-fast-tests.sh --no-flake-retry` / `KOVO_NO_FLAKE_RETRY=1`.
 *   - host-wide test-child slots (FLEET-CPU-OPTIMIZE b2, `createHostTestSlotPool`): every test child of every
 *     concurrent runner on one host holds `testSlotWeight` (its CPU/wall history, 1..4 cores) of the pid-claim slot
 *     files under `${KOVO_CACHE_DIR:-~/.cache/kovo}/test-slots`, claimed all-or-none. The pool offers
 *     `floor(0.8 * cores)` slots minus the cores busy outside test children right now (lib/dynamic-test-slots.mts
 *     `hostTestSlots`; for a merge gate, only the busy cores it does not outrank); a runner keeps its released
 *     slots in custody (lib/test-slot-custody.mts) for its next file, so it claims host slots O(lanes), not O(files),
 *     and hands back the ones above a shrunken capacity;
 *   - live unit-pool slots (GATE-SLOTS-6 a, GATE-LIVE-CLAMP a, `createLiveSlotSizer`): auto-sized runs re-size the
 *     pool from this node's current CPU use at every unit start; explicit operator budgets stay constant.
 */

import { spawnSync } from 'node:child_process'
import { mkdirSync, readdirSync, watch } from 'node:fs'
import { availableParallelism, cpus, loadavg, totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  createLiveSlotGovernor,
  hostCpuProbe,
  hostTestSlotCount,
  hostTestSlots,
  isNestedInPlainTest,
  TEST_SLOT_HEAVY_CORES,
} from './lib/dynamic-test-slots.mts'
import { ownerAlive } from './lib/boot-safe-lock.mts'
import { acquirePidLock, readLivePidLockHolder, releasePidLock } from './lib/pid-claim.mts'
import { createTestSlotCustody } from './lib/test-slot-custody.mts'
import {
  CANCELLED_BY_PARENT_RE,
  failingRunCause,
  foldFlakeCauses,
  readFlakeRowHost,
  writeFlakeRows,
} from './lib/flake-ledger-sink.mts'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
const normFile = f =>
  String(f ?? '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')

/** RAM one test job may use; `memoryJobs` bounds every auto-sized job count by it (floor 4). */
export const MEM_BYTES_PER_JOB = 1.5 * 1024 ** 3
const memoryJobs = totalMemBytes =>
  Number.isFinite(totalMemBytes) && totalMemBytes > 0
    ? Math.max(4, Math.floor(totalMemBytes / MEM_BYTES_PER_JOB))
    : Number.POSITIVE_INFINITY

/**
 * Ceiling of an auto-sized live run: the host slot pool's own size (`hostTestSlotCount`), at most one job per
 * ~1.5 GiB RAM. No load reading: a load spike at start must not limit the whole run. `createLiveSlotSizer` and the
 * host slot pool's live capacity set the slots really used. Pure.
 */
export function liveSlotCeiling({ nproc, envSlots, totalMemBytes }) {
  return Math.min(hostTestSlotCount({ nproc, envSlots }), memoryJobs(totalMemBytes))
}

/**
 * Load-aware fixed width for consumers that cannot re-size while they run (the preflight selection estimate, the
 * oracle gate, repo-guard derivation); live fast-test runs use `liveSlotCeiling`. `envConcurrency` (KOVO_TEST_CONCURRENCY) wins
 * unchanged. Otherwise the base is 55% of cores clamped to [4, 16] (never 24/32 jobs on a shared box),
 * and when load1 already exceeds half the cores the default shrinks to 60% of the cores still free
 * (min 4), so two concurrent gates on a 32-core host cannot spike load1 into timing flakes. CI runners
 * are dedicated (their own load is the suite), so `isCi` keeps the base default. `totalMemBytes`
 * bounds the result at ~1.5 GiB RAM per job (floor 4), so small-RAM hosts never OOM.
 */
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
  return Math.min(cpuJobs, memoryJobs(totalMemBytes))
}

/**
 * Live unit-pool slot count (GATE-SLOTS-6 a, GATE-LIVE-CLAMP a), read by `runUnitPool` before every unit start and
 * lookahead pull. `live` (auto-sized jobs: no `--jobs` / `KOVO_TEST_CONCURRENCY`, and `KOVO_FAST_TEST_JOBS` unset or
 * marked `KOVO_FAST_TEST_JOBS_AUTO=1`) clamps `ceiling` to the cores free right now: `createLiveSlotGovernor` over
 * `probe` (default: this host's /proc/stat busy-delta windows, EWMA + hysteresis), counting the pool's own `inflight`
 * units as busy only once. The first window opens at creation, so create the sizer before the run's setup work: a pool
 * that starts after it closed never sizes from the load1 seed. Without `live` the operator's budget is returned
 * unchanged. Throws on bad input.
 */
export function createLiveSlotSizer({ ceiling, live, probe = hostCpuProbe() }) {
  if (!Number.isInteger(ceiling) || ceiling < 1)
    throw new RangeError(`ceiling must be >= 1, got ${ceiling}`)
  if (!live) return () => ceiling
  const governor = createLiveSlotGovernor(ceiling, probe)
  governor(0)
  return inflight => governor(inflight).slots
}

const hostCores = () =>
  typeof availableParallelism === 'function' ? availableParallelism() : cpus().length

/** computeAdaptiveConcurrency for this host and environment. */
export function hostAdaptiveConcurrency(env = process.env) {
  return computeAdaptiveConcurrency({
    nproc: hostCores(),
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
 * nothing is retried (`skipped: 'mass_failure'`) and the run fails fast. A result that `handedOff` names is left to
 * another node. Pure.
 */
export function planFlakeRetries(results, { concurrency, enabled = true, handedOff }) {
  const failed = (Array.isArray(results) ? results : []).filter(r => r && r.ok === false)
  if (failed.length === 0) return { candidates: [], skipped: null }
  if (!enabled) return { candidates: [], skipped: 'disabled' }
  if (!(Number.isInteger(concurrency) && concurrency > 1))
    return { candidates: [], skipped: 'serial_run' }
  const candidates = failed.filter(r => r.overlapped === true)
  if (candidates.length === 0) return { candidates: [], skipped: 'no_overlap' }
  if (candidates.length > concurrency) return { candidates: [], skipped: 'mass_failure' }
  return { candidates: candidates.filter(r => !handedOff(r)), skipped: null }
}

/**
 * Re-run every planned candidate once via `rerun(file)`, strictly one at a time (the caller invokes
 * this only after its parallel pool has drained). Returns `flaky` (isolated retry passed) and
 * `failedAgain` (still failing: the caller keeps the hard FAIL). A rerun that throws counts as a
 * failure. Never mutates `results`.
 */
export async function runIsolatedFlakeRetries(
  results,
  { concurrency, enabled = true, handedOff, rerun },
) {
  const plan = planFlakeRetries(results, { concurrency, enabled, handedOff })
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

/**
 * True when a flake-ledger row is an isolated-retry pass whose first run timed out (the perf digest reads it).
 *
 * A cancelled-by-parent reason counts on its own, unlike in kovo-dispatch-unrelated-flake.mts `failBlocks`, which
 * needs a timeout case beside it: that rule reads a FAIL that may be a real break, while a ledger row already passed
 * alone, so a parent that always throws never gets here. The row cannot name the parent's own timeout: it keeps one
 * leaf's text, and node:test's TAP reports a timed-out hook only as `failed running before hook`. A parent that threw
 * only under load is therefore counted too (measurement only: no gate reads this).
 */
export function isTimeoutFlakeRow(row) {
  const reason = row?.reason
  return (
    typeof reason === 'string' &&
    reason.startsWith(FLAKE_PASS_REASON_PREFIX) &&
    (FLAKE_TIMEOUT_REASON_TOKENS.some(t => reason.includes(t)) ||
      CANCELLED_BY_PARENT_RE.test(reason))
  )
}

/**
 * Structured `{ ts, sha, file, reason, cause, host }` ledger rows for isolated-retry passes; `host` is the failing first
 * run's block (`f.first.host`, runTestChild's lib/flake-ledger-sink.mts `sampleFlakeRowHost`). A first run without
 * one throws (the block is required). `cause` (lib/flake-ledger-sink.mts `FlakeCause`) covers every failing run of the
 * file: the first run and, when that one re-ran a failed warm run, the warm run (`first.warmFailures`). Pure.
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
    cause: foldFlakeCauses(
      [f.first?.unlistedFailures, ...(f.first?.warmFailures ? [f.first.warmFailures] : [])].map(
        failingRunCause,
      ),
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

/**
 * Slot-wait wake ceiling: a waiting runner re-scans on every `fs.watch` event of the slot dir (a release unlinks a
 * slot file) and at least this often (dead-holder reclaim and missed watch events).
 */
export const TEST_SLOT_WAKE_CEILING_MS = 10
/** Stale-slot reclaim scan interval while every slot file exists (dead-holder detection). */
export const TEST_SLOT_RECLAIM_SCAN_MS = 1000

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

/**
 * Env one test child carries so the parallel work nested inside it (a nested `run-fast-tests.sh`, or
 * `resolveFastTestJobs` in `lib/preflight-test-select.ts`) sizes itself to the `weight` host slots the child holds,
 * never to the whole host: `KOVO_FAST_TEST_JOBS` and `KOVO_TEST_CONCURRENCY` both = `weight` (an integer >= 1, else 1).
 * A test asserting the adaptive default clears both. Pure.
 */
export function testChildJobsEnv(weight) {
  const jobs = String(Number.isInteger(weight) && weight >= 1 ? weight : 1)
  return { KOVO_FAST_TEST_JOBS: jobs, KOVO_TEST_CONCURRENCY: jobs }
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
 * (no new cap: the head holds no slots, and a dead head is reclaimed by liveness).
 *
 * `capacity()` (<= `slots`) is how many slots the host offers right now: a claim only takes indices below it, a held
 * slot is never revoked, and `surplus(parked)` names the idle slots a runner should hand back after it shrank. A runner
 * with a placement reservation (`reservedSlots`, a merge gate) claims up to that many slots at any index, whatever the
 * live capacity, and such a claim defers only to another reserved waiter (`head-reserved`), never to a `head` waiting
 * for shared capacity; shared claims defer to both. So a gate can always reach its reservation.
 *
 * `sharedCapacity()` (a merge gate only, else null): the capacity the runners it outranks see, at most `capacity()`
 * (dynamic-test-slots.mts `gateCpuRank`). The gate queues like every other runner, with one addition: while another
 * runner waits as the `head`, it still takes the slots from `sharedCapacity()` up, which that runner cannot use. Once
 * it holds as many slots as the others see, it also takes those first, to leave the others theirs for longest.
 *
 * `lane` ('landing' | 'speculative', else null): a landing gate that waits for shared slots also claims `head-landing`.
 * While another runner holds that, a speculative gate takes nothing beyond its reservation and gives up the `head`, so
 * every slot it frees goes to the landing gate; its reserved claims then start with the indices above `capacity()`,
 * which the landing gate cannot use. Held slots are never revoked, and no other runner looks at `head-landing`.
 *
 * `release()` frees exactly the lease's slots once and returns how many it freed. A waiter wakes on the slot dir's `fs.watch` events (another
 * runner's release) or in-process releases, and at least every TEST_SLOT_WAKE_CEILING_MS. `stats()` is the wait
 * telemetry the runner prints (`watchErrors`: watcher failures, the ceiling alone wakes those waits).
 * `releaseAll()` (sync) frees every held slot on runner exit.
 */
export function createTestSlotPool({
  dir,
  slots,
  capacity = () => slots,
  sharedCapacity = null,
  lane = null,
  reservedSlots = 0,
  pid = process.pid,
  isAlive = ownerAlive,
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
    capacity: slots,
    minCapacity: slots,
  }
  const capacityNow = () => {
    stats.capacity = capacity()
    stats.minCapacity = Math.min(stats.minCapacity, stats.capacity)
    return stats.capacity
  }
  let unwatch = null
  let lastReclaimScan = Number.NEGATIVE_INFINITY
  const paths = i => ({ stateDir: dir, pidFile: join(dir, `slot-${i}`) })
  const headPaths = {
    shared: { stateDir: dir, pidFile: join(dir, 'head') },
    reserved: { stateDir: dir, pidFile: join(dir, 'head-reserved') },
    landing: { stateDir: dir, pidFile: join(dir, 'head-landing') },
  }
  let headHeld = null // the head class this pool holds: 'shared' | 'reserved' | null
  let landingHead = false // this landing gate waits for shared slots: it holds `head-landing`
  const releaseHead = () => {
    if (landingHead) releasePidLock(headPaths.landing, { pid })
    landingHead = false
    if (headHeld === null) return
    const claimed = headPaths[headHeld]
    headHeld = null
    releasePidLock(claimed, { pid })
  }
  /**
   * Another live runner's waiter is the host-wide head of `kind`: defer to it, never take the slots it is waiting for.
   * Judged by the head claim's boot-safe owner, so a dead head whose pid was reused is reclaimed by `acquirePidLock`.
   */
  const otherHeads = kind => {
    const holder = readLivePidLockHolder(headPaths[kind].pidFile, isAlive)
    return holder !== null && holder !== pid
  }
  /** Another runner's reserved waiter comes before every claim of this pool. */
  const reservedElsewhere = () => headHeld !== 'reserved' && otherHeads('reserved')
  /** Another runner's shared waiter comes before this pool's shared claims. */
  const sharedElsewhere = () => headHeld === null && otherHeads('shared')
  /** A waiting landing gate comes before a speculative one's claims beyond its reservation. */
  const landingElsewhere = () => lane === 'speculative' && otherHeads('landing')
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
  /**
   * Slot indices a claim may take, in order: a shared claim those below the live capacity, a reserved one every index.
   * While another runner waits for shared capacity, a reserved claim takes the indices that waiter cannot use first,
   * else a gate would retake each slot it just yielded. So does a merge gate's claim beyond its share, `common`.
   */
  const claimOrder = (kind, { offered, common, beyondShare, landingWaits }) => {
    const all = Array.from({ length: kind === 'shared' ? offered : slots }, (_, i) => i)
    if (landingWaits)
      return [...all.slice(offered), ...all.slice(common, offered), ...all.slice(0, common)]
    const aboveFirst = beyondShare || (kind === 'reserved' && otherHeads('shared'))
    return aboveFirst ? [...all.slice(common), ...all.slice(0, common)] : all
  }
  // One attempt by this process's queue head: served -> drop the head claim; short -> claim the host-wide head.
  const attempt = weight => {
    const kind = held.size + weight <= reservedSlots ? 'reserved' : 'shared'
    if (headHeld !== null ? headHeld !== kind : landingHead && kind !== 'shared') releaseHead()
    if (reservedElsewhere()) return null
    const landingWaits = landingElsewhere()
    if (landingWaits && kind === 'shared') {
      releaseHead()
      return null
    }
    const waiter = kind === 'shared' && sharedElsewhere()
    if (waiter && sharedCapacity === null) return null
    const offered = capacityNow()
    const common = sharedCapacity === null ? offered : Math.min(offered, sharedCapacity())
    const beyondShare = sharedCapacity !== null && held.size + weight > common
    const order = claimOrder(kind, { offered, common, beyondShare, landingWaits })
    const got = tryAcquire(weight, waiter ? order.filter(i => i >= common) : order)
    if (got) releaseHead()
    else {
      if (lane === 'landing' && kind === 'shared' && !landingHead)
        landingHead = acquirePidLock(headPaths.landing, { pid, isAlive })
      if (headHeld === null && acquirePidLock(headPaths[kind], { pid, isAlive })) headHeld = kind
      lastListing = listing()
    }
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
  // All-or-none: `weight` of the `order` slot indices, or null with every slot claimed on the way released (even on a
  // throw).
  function tryAcquire(weight, order) {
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
      for (const i of order) if (!present.has(i)) take(i)
      // Every slot in `order` is taken: acquirePidLock reclaims a dead holder's claim (rate-limited scan).
      if (got.length < weight && now() - lastReclaimScan >= TEST_SLOT_RECLAIM_SCAN_MS) {
        lastReclaimScan = now()
        for (const i of order) if (present.has(i)) take(i)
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
    slots,
    wakeCeilingMs: TEST_SLOT_WAKE_CEILING_MS,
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
    /** Release exactly `indices` (test-slot-custody.mts hands back parked slots one by one); returns how many. */
    releaseIndices(indices) {
      let freed = 0
      for (const i of indices) freed += releaseIndex(i)
      if (freed > 0) kick()
      return freed
    },
    /** The `parked` (idle) slots above the live capacity, highest first, never cutting into the reservation. */
    surplus(parked) {
      const limit = capacityNow()
      return parked
        .filter(i => i >= limit)
        .sort((a, b) => b - a)
        .slice(0, Math.max(0, held.size - reservedSlots))
    },
    contendedByOther: () => reservedElsewhere() || sharedElsewhere() || landingElsewhere(),
    slotFilesHeld: slotFilesPresent,
    releaseAll() {
      for (const index of [...held]) releaseIndex(index)
      releaseHead()
    },
    stats: () => ({ ...stats }),
  }
}

/**
 * The runner's host slots: this host's shared pool (lib/dynamic-test-slots.mts `hostTestSlots`: live capacity, or the
 * operator's fixed `KOVO_TEST_SLOTS`) under runner-local custody
 * (lib/test-slot-custody.mts: a released lease parks with the runner and serves its next unit without touching the slot
 * dir, so a run claims host slots O(lanes), not O(files)). Every held slot is released on process exit (a SIGKILLed
 * runner's slots are reclaimed by dead-pid liveness instead). `null`: a runner nested in a plain `node --test` suite is
 * not metered (`isNestedInPlainTest`). `stats().rank`: how a merge gate counted lower-priority load (else null).
 */
export function createHostTestSlotPool(env = process.env) {
  if (isNestedInPlainTest(env)) return null
  const { dir, slots, read, reservedSlots, sharedCapacity, lane, rankStats } = hostTestSlots(env)
  const capacity = () => read().slots
  const pool = createTestSlotPool({ dir, slots, capacity, sharedCapacity, lane, reservedSlots })
  process.on('exit', () => pool.releaseAll())
  const custody = createTestSlotCustody(pool)
  return { ...custody, stats: () => ({ ...custody.stats(), rank: rankStats() }) }
}

/** `; ...` on how a merge gate's capacity counted lower-priority load ('' for every other run). */
function rankNote(rank) {
  if (!rank) return ''
  if (rank.rule === 'all-load-counts') return `; no merge-gate capacity: ${rank.why}`
  return (
    `; ${rank.rule} gate: ${rank.discountedCores} core(s) of lower-priority work not counted ` +
    `(max ${rank.maxDiscountedCores}), capacity ${rank.sharedCapacity} (min ${rank.minSharedCapacity}) with them`
  )
}

/** One-line slot telemetry: waits and the live capacity (`null` when nothing was ever acquired). Pure. */
export function formatTestSlotStats(stats) {
  if (!stats || stats.acquisitions === 0) return null
  return (
    `test-slots: ${stats.waited}/${stats.acquisitions} child spawn(s) waited for a host slot ` +
    `(total ${(stats.waitedMs / 1000).toFixed(1)}s, max ${(stats.maxWaitMs / 1000).toFixed(1)}s; ` +
    `${stats.slots} slot(s) in ${stats.dir}` +
    `; live capacity ${stats.capacity} (min ${stats.minCapacity})${rankNote(stats.rank)}` +
    `; ${stats.hostClaims} host slot claim(s)` +
    `${stats.heavy > 0 ? `; ${stats.heavy} weighted spawn(s), max weight ${stats.maxWeight}` : ''}` +
    `${stats.watchErrors > 0 ? `; ${stats.watchErrors} slot-dir watch error(s), woken by the ${TEST_SLOT_WAKE_CEILING_MS}ms ceiling` : ''})`
  )
}

export const USAGE = `Usage: node scripts/run-fast-tests.mjs (--print-live-ceiling | --print-adaptive-concurrency)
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
  if (argv.length === 1 && argv[0] === '--print-live-ceiling') {
    const envSlots = env.KOVO_TEST_SLOTS
    stdout(`${liveSlotCeiling({ nproc: hostCores(), envSlots, totalMemBytes: totalmem() })}\n`)
    return 0
  }
  stderr(`unknown arguments: ${argv.join(' ') || '(none)'}\n${USAGE}`)
  return 64
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
