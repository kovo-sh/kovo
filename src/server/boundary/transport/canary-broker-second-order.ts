/**
 * Canary stage-degradation counters and the shared bounded SQLITE_BUSY retry for canary persistence.
 * (The `gn2o_` second-order marker scan that used to live here had no producer and was deleted.)
 */
import { reportDegradedStages, stageFailureTelemetry } from '../../core/result/stage-result.ts'
import type { StageResult } from '../../core/result/stage-result.ts'
import type { CanaryStore, SecondOrderStore } from './canary-broker-types.ts'

/** Bounded SQLITE_BUSY retry for every canary persistence step (replaces `catch { return [] }`). */
export const CANARY_BUSY_RETRY = { maxAttempts: 3, backoffMs: 5 } as const
/** Process-wide, secret-free degradation counters for canary promotion stages. */
export const canaryDegradation = {
  faults: 0,
  outboxUnavailable: 0,
  byCode: new Map<string, number>(),
}

/** Count a canary stage failure and emit a structured `canary.stage_degraded` event. Never silent. */
export function reportCanaryStageFailure(
  storage: CanaryStore | SecondOrderStore | undefined,
  runId: string | null,
  result: StageResult<unknown>,
): void {
  canaryDegradation.faults += 1
  for (const f of stageFailureTelemetry(result).failures)
    canaryDegradation.byCode.set(f.code, (canaryDegradation.byCode.get(f.code) ?? 0) + 1)
  reportDegradedStages([result], (message, detail) => {
    if (!storage?.event) throw new Error('no canary event sink')
    return storage.event(runId, 'canary.stage_degraded', message, { ...detail })
  })
}

export function toCorruptPayloadError(): Error & { stageCode: string } {
  return Object.assign(new Error('Canary outbox payload is malformed.'), {
    stageCode: 'corrupt_reference',
  })
}
