/**
 * C91 M2 broker projection of one bounded `text/event-stream` capture (`egress/gateway-sse.ts`): the dispatched
 * events, the stream horizon, and their host ticks ride on `BrokerExchangeResult.sseCapture` with every event field
 * scrubbed by the exchange's own effective secrets (the same set its body projection was redacted with), and the
 * capture is reported once through the required {@link SseTelemetryPort}.
 */
import { type NamedSecret, redact } from '../../redact.ts'
import {
  emitSseCaptureEvent,
  type SseCaptureSummary,
  type SseTelemetryPort,
} from '../egress/gateway-sse.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

function sseTelemetryPortOf(store: SecondOrderStore | undefined): SseTelemetryPort {
  if (!store?.event) return { kind: 'no_run_storage', reason: 'broker_without_storage' }
  return { kind: 'run_event_sink', emit: store.event.bind(store) }
}

/**
 * Report the capture and return the spreadable redacted `sseCapture` field (`{}` for non-SSE exchanges). Horizon and
 * ticks are host facts and pass through unchanged; only the server-chosen event text is redacted.
 */
export function projectBrokerSseCapture(
  store: SecondOrderStore | undefined,
  runKey: string,
  capture: SseCaptureSummary | undefined,
  secrets: readonly NamedSecret[],
): { sseCapture?: SseCaptureSummary } {
  emitSseCaptureEvent(sseTelemetryPortOf(store), runKey, capture)
  if (!capture) return {}
  const events = capture.events.map(e => ({
    type: redact(e.type, secrets),
    data: redact(e.data, secrets),
    lastEventId: redact(e.lastEventId, secrets),
    tick: e.tick,
  }))
  return {
    sseCapture: { horizon: capture.horizon, events: Object.freeze(events), bytes: capture.bytes },
  }
}
