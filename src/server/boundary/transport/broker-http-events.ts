/**
 * Best-effort structured events of the broker's HTTP layer (split from `broker-http.ts`). Neither function ever throws:
 * the run scope is resolved by the caller's `scopeOf` inside the same `try` as the store write.
 */
import type { WireRequestBody } from '../../core/http/wire-contracts.ts'
import type { SecondOrderStore } from './canary-broker.ts'

/** Where one event is recorded: the run key it is attributed to and the store that takes it. */
export interface BrokerEventScope {
  readonly runKey: string
  readonly store: SecondOrderStore | undefined
}

/** Best-effort structured event for one binary body (multipart or raw) sealed for the wire (never throws). */
export function emitBinaryBodyEvent(
  method: string,
  body: WireRequestBody,
  scopeOf: () => BrokerEventScope,
): void {
  if (body.kind !== 'bytes') return
  const { wireBytes, contentType, partCount, binaryPartCount } = body
  try {
    const { runKey, store } = scopeOf()
    store?.event(
      runKey === 'default' ? null : runKey,
      'verify.transport.binary_multipart_sent',
      'Binary multipart body staged for the brokered wire (raw bytes preserved).',
      {
        ...{ runId: runKey, method, contentType, partCount, binaryPartCount },
        bodyKind: partCount > 0 ? 'multipart' : 'raw',
        binaryBytes: wireBytes.byteLength,
      },
    )
  } catch {
    /* telemetry is best-effort and must never alter the exchange */
  }
}

/** R2-08: degradation event when a mutating floor-recipe state restore fails or is denied (never throws). */
export function emitRestoreDegradationEvent(
  input: { readonly detail: Record<string, unknown>; readonly message: string },
  scopeOf: () => BrokerEventScope,
): void {
  try {
    const { runKey, store } = scopeOf()
    store?.event(
      runKey === 'default' ? null : runKey,
      'floor_recipe.restore_degraded',
      input.message,
      {
        runId: runKey,
        degradation: 'floor_recipe_restore_failed',
        ...input.detail,
      },
    )
  } catch {
    // Telemetry is best-effort and must never mask primary execution results.
  }
}
