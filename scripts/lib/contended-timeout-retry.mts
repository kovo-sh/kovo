/**
 * Contended-timeout retry (KILL-TIMING-FLAKES-STRUCTURAL pillar c), wired into scripts/run-fast-tests.sh.
 *
 * The overlap flake retry (scripts/run-fast-tests.mjs `runIsolatedFlakeRetries`) only re-runs files that failed
 * beside another unit of the SAME pool. A file that ran alone yet timed out because OTHER gates saturated the host
 * (load from outside this runner) was a hard FAIL, which halved the merge train's adaptive batch and fanned the
 * batch out solo. This pass covers exactly that residue, and nothing else:
 *
 *   - every failing file is a timeout (killed as stuck or at the wall cap -- `timeout`, whatever case failed before the
 *     kill -- or node:test `testTimeoutFailure` leaves with only `cancelledByParent` cascades beside them) -- one
 *     genuine assertion/process failure of a file that finished retries nothing;
 *   - none of them already had an isolated retry (a second failure at concurrency=1 is final);
 *   - at most CONTENDED_RETRY_MAX_FILES files (more is a real break, not contention);
 *   - the host was contended: loadavg1m >= share x cores (default 0.75, `KOVO_CONTENDED_LOAD_SHARE`) or a test
 *     child waited >= CONTENDED_SLOT_WAIT_MS for a host test slot.
 *
 * Candidates re-run ONE at a time, once each. All pass -> `cleared` (one `CONTENTION_FLAKE_CLEARED` line and one
 * `kind: 'contention_flake'` flake-ledger row per file, carrying the timed-out first run's host block, through the
 * run's flake-ledger-sink.mts sink: a shard child's rows ride its gate log to the coordinator's ledger); the first
 * retry that fails or times out stops the pass and fails closed (`failed_again`). Never waives: a cleared file is
 * the retry's own passing result.
 *
 * An OVERLOADED host (the pool scheduler's dual-horizon CPU load per core above OVERLOAD_LOAD_PER_CORE, the same
 * signal merge-gate-load-placement.mts places gates by) still gets exactly one real re-run per file, and who runs it
 * depends on the run:
 *   - a merge-batch shard child (`KOVO_GATE_SHARD_CHILD=1` from remote-sharded-gate.mts shardGateCmd): no same-node
 *     retry (the node would starve it again), from this pass or any other: the overlap flake retry and the isolated
 *     re-run of a timed-out warm file ask the same rule (`overloadedHandOff`). The files stay FAILs here (`cross_host`,
 *     one `CONTENDED_RETRY_CROSS_HOST` line each) and the coordinator re-runs them on another pool node, whose result
 *     decides: they pass and the gate goes on without this shard's failure, or its FAIL stands
 *     (sharded-gate-cross-host-retry.mts `host_cleared` / `fail_stands`). They only time out there too: the coordinator
 *     runs them once more, alone, with every retry of the runner off (`KOVO_NO_FLAKE_RETRY=1`);
 *   - any other run (worker gate, pre-enqueue checks, a local run): one `CONTENDED_RETRY_OVERLOADED_RERUN`
 *     line each, then the same one-at-a-time concurrency=1 re-run on this node as a contended host.
 * A shard host that is not overloaded keeps its same-node retries: they clear a timeout in one file's time, while a
 * hand-off ends the shard's queue, and with no other node free it would fail the gate.
 */
import {
  type FlakeLedgerSink,
  type FlakeRowHost,
  failingRunCause,
  foldFlakeCauses,
  isShardChild,
  writeFlakeRows,
} from './flake-ledger-sink.mts'

/** The run's flake-ledger sink, for run-fast-tests.sh's `ledger` dep (its .mjs helper may be absent). */
export { flakeLedgerSink, formatFailCause, poolNodeOf } from './flake-ledger-sink.mts'
import { loadPerCore, OVERLOAD_LOAD_PER_CORE } from './merge-gate-load-placement.mts'

const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  dualHorizonCpuLoad(node: { readonly load1: number; readonly nproc: number }): number
}

/** More timed-out files than this in one run is a real break, never contention. */
const CONTENDED_RETRY_MAX_FILES = 3 // kovo-cap: physical:CONTENDED_TIMEOUT_RETRY_FILES_3
/** loadavg1m at or above this share of the cores counts as a contended host. */
const CONTENDED_LOAD_SHARE_DEFAULT = 0.75
/** A host test-slot wait at least this long counts as a contended host. */
const CONTENDED_SLOT_WAIT_MS = 5000

/** One unlisted failing case of a per-file result (run-fast-tests evaluateFileExecution). */
export interface FailingCase {
  readonly failureType: string
}
/** The per-file result fields this pass reads. */
export interface FileRunResult {
  readonly file: string
  readonly ok: boolean
  readonly ms: number
  readonly unlistedFailures: readonly FailingCase[]
  /** The run's child host block (run-fast-tests.sh runTestChild); a cleared file's ledger row carries the first's. */
  readonly host: FlakeRowHost
}
/** Host contention sampled when the pass is planned. */
export interface HostLoad {
  readonly host: string
  /** The host's pool node (flake-ledger-sink `poolNodeOf`). */
  readonly node: string
  readonly loadavg1m: number
  readonly cores: number
  /** Longest host test-slot wait of this run (0 when no spawn ever waited). */
  readonly slotWaitMs: number
  readonly loadShare: number
}

export type SkipReason =
  | 'no_failures'
  | 'disabled'
  | 'already_isolated'
  | 'non_timeout'
  | 'too_many'
  | 'host_idle'
export type ContendedPlan<R extends FileRunResult> =
  | { readonly kind: 'retry'; readonly candidates: readonly R[] }
  | {
      readonly kind: 'overloaded_rerun'
      readonly candidates: readonly R[]
      readonly loadPerCore: number
    }
  | { readonly kind: 'cross_host'; readonly candidates: readonly R[]; readonly loadPerCore: number }
  | { readonly kind: 'skip'; readonly reason: SkipReason }

export interface ClearedFile<R extends FileRunResult> {
  readonly first: R
  readonly retry: R
  readonly retryMs: number
}
export type ContendedOutcome<R extends FileRunResult> =
  | { readonly kind: 'skipped'; readonly reason: SkipReason; readonly ok: boolean }
  | { readonly kind: 'cleared'; readonly ok: true; readonly cleared: readonly ClearedFile<R>[] }
  | {
      readonly kind: 'failed_again'
      readonly ok: false
      readonly file: string
      readonly detail: string
    }
  /** Overloaded shard host: no same-node retry; the sharded gate's cross-host retry decides these files. */
  | {
      readonly kind: 'cross_host'
      readonly ok: false
      readonly files: readonly string[]
      readonly loadPerCore: number
    }

export interface ContendedRetryDeps<R extends FileRunResult> {
  readonly enabled: boolean
  /** Results that already had an isolated (concurrency=1) retry. */
  readonly isolated: ReadonlySet<R>
  readonly load: HostLoad
  readonly rerun: (file: string) => Promise<R>
  readonly nowMs: () => number
  readonly nowIso: () => string
  /** The run's flake-ledger sink (flake-ledger-sink.mts `flakeLedgerSink`). */
  readonly ledger: FlakeLedgerSink
  readonly write: (line: string) => void
}

function assertNever(x: never): never {
  throw new Error(`unexpected contended-retry state: ${JSON.stringify(x)}`)
}

/** True when `r` was killed as stuck or at the wall cap (`timeout`: a TEST_TIMEOUT whatever case failed before the kill),
 *  or every unlisted failure is a case timeout (cancelled-by-parent cascades allowed beside one). */
function isTimeoutOnlyFailure(r: FileRunResult): boolean {
  const types = r.unlistedFailures.map(f => f.failureType)
  if (types.includes('timeout')) return true
  const timeout = (t: string) => t === 'testTimeoutFailure'
  return types.some(timeout) && types.every(t => timeout(t) || t === 'cancelledByParent')
}

function hostContended(load: HostLoad): boolean {
  return load.loadavg1m >= load.loadShare * load.cores || load.slotWaitMs >= CONTENDED_SLOT_WAIT_MS
}

/** Dual-horizon CPU load per core when it is above OVERLOAD_LOAD_PER_CORE, else null (no or unusable sample: not
 *  overloaded, the same-node path keeps its own contention test). */
function overloadPerCore(load: HostLoad): number | null {
  const cpu = headroom.dualHorizonCpuLoad({ load1: load.loadavg1m, nproc: load.cores })
  const lpc = loadPerCore(cpu, load.cores)
  return lpc !== null && lpc > OVERLOAD_LOAD_PER_CORE ? lpc : null
}

/** The failing cases of a file's runs so far: its own and, when that one re-ran a failed warm run, the warm run's. */
export interface FailedRuns {
  readonly unlistedFailures: readonly FailingCase[]
  readonly warmFailures?: readonly FailingCase[]
}
/**
 * Whether this node must not run a failed file again, because it is an overloaded shard of a split gate and the file only
 * timed out: another node's run decides it. Timed out by the typed cause the coordinator reads (`GATE_FILE_FAIL_CAUSE`),
 * so a file it could not clear (a case failed before the kill) is not handed off and keeps its retry here.
 */
export function overloadedHandOff(
  failed: FailedRuns,
  load: HostLoad,
  env: Readonly<Record<string, string | undefined>>,
): boolean {
  if (!isShardChild(env) || overloadPerCore(load) === null) return false
  const runs = [failed.unlistedFailures, ...(failed.warmFailures ? [failed.warmFailures] : [])]
  return foldFlakeCauses(runs.map(failingRunCause)) === 'timeout'
}

/** `KOVO_CONTENDED_LOAD_SHARE` (a finite share >= 0), else the default. Malformed values throw (fail closed). */
export function contendedLoadShare(env: Readonly<Record<string, string | undefined>>): number {
  const raw = String(env.KOVO_CONTENDED_LOAD_SHARE ?? '').trim()
  if (raw === '') return CONTENDED_LOAD_SHARE_DEFAULT
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0) throw new Error(`illegal KOVO_CONTENDED_LOAD_SHARE '${raw}'`)
  return n
}

/** Which failing results get the contended retry (see the header). Pure. */
function planContendedTimeoutRetry<R extends FileRunResult>(
  results: readonly R[],
  { enabled, isolated, load }: Pick<ContendedRetryDeps<R>, 'enabled' | 'isolated' | 'load'>,
  shardChild: boolean,
): ContendedPlan<R> {
  const failed = results.filter(r => !r.ok)
  if (failed.length === 0) return { kind: 'skip', reason: 'no_failures' }
  if (!enabled) return { kind: 'skip', reason: 'disabled' }
  if (failed.some(r => isolated.has(r))) return { kind: 'skip', reason: 'already_isolated' }
  if (!failed.every(isTimeoutOnlyFailure)) return { kind: 'skip', reason: 'non_timeout' }
  if (failed.length > CONTENDED_RETRY_MAX_FILES) return { kind: 'skip', reason: 'too_many' }
  const overloaded = overloadPerCore(load)
  if (overloaded !== null) {
    const kind = shardChild ? 'cross_host' : 'overloaded_rerun'
    return { kind, candidates: failed, loadPerCore: overloaded }
  }
  if (!hostContended(load)) return { kind: 'skip', reason: 'host_idle' }
  return { kind: 'retry', candidates: failed }
}

/** Plan, then re-run each candidate once, strictly sequentially; the first failed retry fails closed. A shard child
 *  (this process's own `KOVO_GATE_SHARD_CHILD`) hands an overloaded node's files off instead. */
export async function retryContendedTimeouts<R extends FileRunResult>(
  results: readonly R[],
  deps: ContendedRetryDeps<R>,
): Promise<ContendedOutcome<R>> {
  const plan = planContendedTimeoutRetry(results, deps, isShardChild(process.env))
  switch (plan.kind) {
    case 'skip':
      return { kind: 'skipped', reason: plan.reason, ok: plan.reason === 'no_failures' }
    case 'cross_host': {
      const lpc = plan.loadPerCore.toFixed(2)
      for (const r of plan.candidates)
        deps.write(
          `CONTENDED_RETRY_CROSS_HOST file=${r.file} host=${deps.load.host} node=${deps.load.node} load_per_core=${lpc} ` +
            `overload_per_core=${OVERLOAD_LOAD_PER_CORE} (no same-node retry; a sharded gate re-runs it on another node)`,
        )
      const files = plan.candidates.map(r => r.file)
      return { kind: 'cross_host', ok: false, files, loadPerCore: plan.loadPerCore }
    }
    case 'overloaded_rerun': {
      const lpc = plan.loadPerCore.toFixed(2)
      for (const r of plan.candidates)
        deps.write(
          `CONTENDED_RETRY_OVERLOADED_RERUN file=${r.file} host=${deps.load.host} node=${deps.load.node} load_per_core=${lpc} ` +
            `overload_per_core=${OVERLOAD_LOAD_PER_CORE} (no cross-host runner; re-running once on this node at concurrency=1)`,
        )
      break
    }
    case 'retry':
      break
    default:
      return assertNever(plan)
  }
  const cleared: ClearedFile<R>[] = []
  for (const first of plan.candidates) {
    const t0 = deps.nowMs()
    let retry: R
    try {
      retry = await deps.rerun(first.file)
    } catch (err) {
      const detail = `retry threw: ${err instanceof Error ? err.message : String(err)}`
      deps.write(`CONTENTION_FLAKE_RETRY_FAIL file=${first.file} ${detail}`)
      return { kind: 'failed_again', ok: false, file: first.file, detail }
    }
    const retryMs = deps.nowMs() - t0
    if (!retry.ok) {
      const how = isTimeoutOnlyFailure(retry) ? 'timed out again' : 'failed'
      deps.write(
        `CONTENTION_FLAKE_RETRY_FAIL file=${first.file} ${how} at concurrency=1 retryMs=${retryMs}`,
      )
      return {
        kind: 'failed_again',
        ok: false,
        file: first.file,
        detail: `${how} at concurrency=1`,
      }
    }
    cleared.push({ first, retry, retryMs })
  }
  const rows = cleared.map(c => ({
    timestamp: deps.nowIso(),
    file: c.first.file,
    initialDurationMs: Math.round(c.first.ms),
    retryDurationMs: Math.round(c.retryMs),
    host: c.first.host,
    kind: 'contention_flake' as const,
  }))
  // The retry genuinely passed; an unwritable ledger is reported, never turned into a pass/fail signal.
  const w = writeFlakeRows(deps.ledger, rows, deps.write)
  if (w.error) deps.write(`WARN: flake-ledger not written (${w.error}): ${w.where}`)
  for (const c of cleared)
    deps.write(`CONTENTION_FLAKE_CLEARED file=${c.first.file} retryMs=${Math.round(c.retryMs)}`)
  return { kind: 'cleared', ok: true, cleared }
}
