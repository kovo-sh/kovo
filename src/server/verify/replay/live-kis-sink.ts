/**
 * C3-P1 Kernel-Input Snapshot sink for live v11 claim adjudication, so live scans fill `kernel_input_snapshots` in
 * `kovo.sqlite` for offline `scripts/kovo-why.ts` counterfactual diffing. The per-run monotone `attemptIndex` is
 * allocated atomically by the store's SQL insert (no process-memory counter: restart/resume/concurrency safe).
 * Persistence is best-effort, and failures surface as a secret-free `v11.kis.persist_failed` event. Every persisted
 * capsule is written through the generic `KernelCallRecorder` codec as content-addressed `kis-cas/v3` (bodies once per
 * run in `kis_exchanges`, c111 W0-B) and counted as `kis.generic_record.written`.
 */
import type { V11KisPersistResult, V11KisSink } from '../adjudicator/v11-claim-adjudicator.ts'
import { operationKeyOf } from '../policy-corroboration/wire-facts.ts'
import { sanitizedProbeFactOf, type KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'
import type { KisReadBackStore } from './kis-live-parity.ts'
import { DIRECT_TEXT_WORK, kisTextMemo, type KisTextWork } from './kis-text-work.ts'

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

/**
 * The operation of a capsule's decisive probe (`GET /api/reports/:id`, `POST /graphql#gql:query:report`): the one its
 * kernel named, else the one the probe's recorded request decodes to. It is read off the sanitized probe, so a share
 * token that is a path segment is already a fingerprint there and folds to `:id`: the key never spells a credential.
 * Only the probe is redacted for that: the store redacts the whole capsule once, under the operation resolved here.
 * `null`: the capsule names no recorded probe, or it cannot be captured (warned here; persisting it reports the loss).
 */
export function resolvedOpIdOf(
  capture: () => KernelInputSnapshotV1,
  texts: KisTextWork = DIRECT_TEXT_WORK,
): string | null {
  try {
    const live = capture()
    if (live.opId !== null) return live.opId
    const probe = sanitizedProbeFactOf(live, texts)
    return probe === null ? null : operationKeyOf(probe, null)
  } catch (err) {
    process.emitWarning(
      `KIS operation id unresolved (${err instanceof Error ? err.name : typeof err})`,
      { code: 'KOVO_KIS_PERSIST' },
    )
    return null
  }
}

/**
 * KIS sink for one live adjudication attempt; `undefined` when the run store cannot persist and read back snapshots.
 * `texts`: the run's capsule-independent work memo, shared by the sinks of one run and never by two runs.
 */
export function liveKisSink(
  store: unknown,
  runId: string,
  opId?: string | null,
  texts: KisTextWork = kisTextMemo(),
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
    texts,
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
