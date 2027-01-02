/**
 * Phase-0 backfill of the live role-denial ledger's same-origin transcript (`layer: verify`; plain data + one injected
 * ledger sink, zero `engine/` imports).
 *
 * The run's ledger opens after Phase 0 seals, so the exchanges Phase 0 already captured never reached it.
 * {@link backfillVetoTranscriptFromPhase0} records each whole one veto-only (`recordVetoOnly`), whoever sent it: it reads
 * `backfilled`, never pairs, and never orders two personas, for Phase 0 attests neither a session generation nor a
 * dispatch order.
 *
 * A frame that cannot be recorded whole (a cut path or body, or no host exchange id to name it by) marks its origin
 * `truncated`, so no reader takes the transcript for complete. One `rbac.live_denial_ledger.phase0_backfilled` event
 * reports the outcome (codes and counts only).
 */
import type { CapturedWireFrame } from '../../core/ports/run-graph.ts'

const PHASE0_ROLE_DENIAL_BACKFILLED = 'rbac.live_denial_ledger.phase0_backfilled'

/** The Phase-0 frame fields the backfill reads (a `CapturedWireFrame` projection). */
type Phase0CapturedFrame = Pick<
  CapturedWireFrame,
  | 'persona'
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'pathTruncated'
  | 'requestHeaders'
  | 'rawRequestBody'
  | 'requestBodyTruncated'
  | 'status'
  | 'responseHeaders'
  | 'rawResponseBody'
  | 'responseBodyTruncated'
  | 'hostExchangeId'
>

/** A whole Phase-0 hop, recorded into the same-origin transcript only (structurally a `VetoTranscriptExchange`). */
interface Phase0VetoOnlyExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly credKey: string
  /** Always `null`: the transcript reads no tenant, and a hop without one can never pair. */
  readonly tenant: null
  readonly dispatchedAfter: 0
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
}

/** The run's live role-denial ledger surface the backfill writes to. */
interface Phase0LedgerSink {
  recordVetoOnly(ex: Phase0VetoOnlyExchange): void
  markOriginTruncated(origin: string): void
}

type Phase0BackfillDropReason = 'truncated' | 'no_host_exchange'

type Phase0BackfillOutcome = {
  /** Frames recorded veto-only into the same-origin transcript. */
  readonly vetoOnly: number
  readonly dropped: Readonly<Record<Phase0BackfillDropReason, number>>
  /** Distinct origins a dropped frame marked `truncated`. */
  readonly originsTruncated: number
}

/** The transcript hop of a whole frame, or why it cannot be recorded whole. */
function vetoOnlyOf(frame: Phase0CapturedFrame): Phase0VetoOnlyExchange | Phase0BackfillDropReason {
  if (frame.pathTruncated || frame.requestBodyTruncated || frame.responseBodyTruncated)
    return 'truncated'
  const exchangeId = frame.hostExchangeId?.trim() ?? ''
  if (!exchangeId) return 'no_host_exchange'
  return {
    exchangeId,
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: frame.pathAndQuery,
    status: frame.status,
    credKey: frame.persona.trim(),
    tenant: null,
    dispatchedAfter: 0,
    requestHeaders: frame.requestHeaders,
    requestBody: frame.rawRequestBody,
    responseHeaders: frame.responseHeaders,
    responseBody: frame.rawResponseBody,
  }
}

/** Record the Phase-0 captures into the run ledger's same-origin transcript and emit one outcome event (module doc). */
export function backfillVetoTranscriptFromPhase0(input: {
  readonly ledger: Phase0LedgerSink
  readonly frames: readonly Phase0CapturedFrame[]
  readonly emit: (
    kind: typeof PHASE0_ROLE_DENIAL_BACKFILLED,
    outcome: Phase0BackfillOutcome,
  ) => void
}): void {
  const { ledger, frames } = input
  const dropped: Record<Phase0BackfillDropReason, number> = { truncated: 0, no_host_exchange: 0 }
  const cutOrigins = new Set<string>()
  let vetoOnly = 0
  for (const frame of frames) {
    const hop = vetoOnlyOf(frame)
    if (typeof hop === 'string') {
      dropped[hop] += 1
      cutOrigins.add(frame.origin)
      continue
    }
    ledger.recordVetoOnly(hop)
    vetoOnly += 1
  }
  for (const origin of cutOrigins) ledger.markOriginTruncated(origin)
  input.emit(PHASE0_ROLE_DENIAL_BACKFILLED, {
    vetoOnly,
    dropped,
    originsTruncated: cutOrigins.size,
  })
}
