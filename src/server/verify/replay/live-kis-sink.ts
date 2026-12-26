/**
 * C3-P1 Kernel-Input Snapshot sink for live v11 claim adjudication, so live scans fill `kernel_input_snapshots` in
 * `kovo.sqlite` for offline `scripts/kovo-why.ts` counterfactual diffing. The per-run monotone `attemptIndex` is
 * allocated atomically by the store's SQL insert (no process-memory counter: restart/resume/concurrency safe).
 * Persistence is best-effort, and failures surface as a secret-free `v11.kis.persist_failed` event. Every persisted
 * capsule is written through the generic `KernelCallRecorder` codec as content-addressed `kis-cas/v3` (bodies once per
 * run in `kis_exchanges`, c111 W0-B) and counted as `kis.generic_record.written`.
 */
import type { V11KisPersistResult, V11KisSink } from '../adjudicator/v11-claim-adjudicator.ts'
import type { KisReadBackStore } from './kis-live-parity.ts'

/** Run-event kind + counter for each capsule persisted through the generic `KernelCallRecorder`. */
const KIS_TELEMETRY_COUNTER_KIND = 'v11.kis.telemetry_counter'
const KIS_GENERIC_RECORD_WRITTEN = 'kis.generic_record.written'

/** Minimal storage surface: structured run events (+ optional KIS table insert). */
export interface LiveKisEventSink {
  event(runId: string, kind: string, message: string, detail?: Record<string, unknown>): unknown
}

const hasKisStore = (store: unknown): store is KisReadBackStore & Partial<LiveKisEventSink> =>
  typeof store === 'object' &&
  store !== null &&
  typeof (store as Partial<KisReadBackStore>).insertKernelInputSnapshot === 'function' &&
  typeof (store as Partial<KisReadBackStore>).readKisExchange === 'function'

/** KIS sink for one live adjudication attempt; `undefined` when the run store cannot persist and read back snapshots. */
export function liveKisSink(
  store: unknown,
  runId: string,
  opId?: string | null,
): V11KisSink | undefined {
  if (!hasKisStore(store)) return undefined
  const countRecord = liveTelemetryCounterSink(store, runId, KIS_TELEMETRY_COUNTER_KIND)
  const onResult = (r: V11KisPersistResult): void => {
    if (r.saved) return countRecord(KIS_GENERIC_RECORD_WRITTEN)
    if (typeof store.event !== 'function') return
    try {
      store.event(
        runId,
        'v11.kis.persist_failed',
        `KIS ${r.oracle} snapshot not persisted: ${r.reason}`,
        {
          oracle: r.oracle,
          reason: r.reason,
          ...(r.bytes !== undefined ? { bytes: r.bytes } : {}),
          ...(r.errorName ? { errorName: r.errorName } : {}),
        },
      )
    } catch (err) {
      process.emitWarning(
        `KIS persist event failed (${err instanceof Error ? err.name : typeof err})`,
        { code: 'KOVO_KIS_PERSIST' },
      )
    }
  }
  return {
    store,
    runId,
    ...(opId ? { opId } : {}),
    onResult,
  }
}

/**
 * Structured telemetry-counter sink for live adjudication scan budgets (e.g. secondary-FK truncation): one secret-free
 * `kind` run event per hit carrying only the enum counter. Best-effort: a closed store surfaces a process warning.
 */
export function liveTelemetryCounterSink(
  store: unknown,
  runId: string,
  kind: string,
): (counter: string) => void {
  const sink = store as Partial<LiveKisEventSink> | null
  return counter => {
    if (typeof sink?.event !== 'function') return
    try {
      sink.event(runId, kind, `telemetry counter: ${counter}`, { counter })
    } catch (err) {
      process.emitWarning(
        `telemetry counter event failed (${err instanceof Error ? err.name : typeof err})`,
        { code: 'KOVO_TELEMETRY_COUNTER' },
      )
    }
  }
}
