/**
 * Canary stage-degradation reporting and the shared bounded SQLITE_BUSY retry for canary persistence.
 * (The `gn2o_` second-order marker scan that used to live here had no producer and was deleted.)
 */
import { reportDegradedStages } from '../../core/result/stage-result.ts'
import type { StageResult } from '../../core/result/stage-result.ts'
import type { CanaryStore, SecondOrderStore } from './canary-broker-types.ts'

/** Bounded SQLITE_BUSY retry for every canary persistence step (replaces `catch { return [] }`). */
export const CANARY_BUSY_RETRY = { maxAttempts: 3, backoffMs: 5 } as const

/** Emit a structured `canary.stage_degraded` event for a canary stage failure. Never silent. */
export function reportCanaryStageFailure(
  storage: CanaryStore | SecondOrderStore | undefined,
  runId: string | null,
  result: StageResult<unknown>,
): void {
  reportDegradedStages([result], (message, detail) => {
    if (!storage?.event) throw new Error('no canary event sink')
    return storage.event(runId, 'canary.stage_degraded', message, { ...detail })
  })
}

export function toCorruptPayloadError(): Error & { stageCode: string } {
  return Object.assign(new Error('Canary OOB payload is malformed.'), {
    stageCode: 'corrupt_reference',
  })
}
