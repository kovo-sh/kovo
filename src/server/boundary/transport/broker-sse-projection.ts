/**
 * C91 M2 broker projection of one bounded `text/event-stream` capture (`egress/gateway-sse.ts`): the dispatched
 * events, the stream horizon, and their host ticks ride on `BrokerExchangeResult.sseCapture` with every event field
 * scrubbed by the exchange's own effective secrets (the same set its body projection was redacted with), and the
 * capture is reported once through the required {@link SseTelemetryPort}.
 *
 * WC-W1-A: the capture also lands on the run's ONE sealed wire-event axis (`HostWireEventLog.recordSseEvent`): one
 * `sse_open` (keyed by the exchange's `http_exchange` id), one `sse_event` per dispatched event (redacted type / id,
 * digest of the redacted data, the capture's own dispatch tick), then one `sse_close` carrying the unified horizon.
 */
import type { HostWireEventLog } from '../../host-wire-event-log.ts'
import { wireDigest } from '../../host-wire-event-log.ts'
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

/** The exchange that opened the stream, as already recorded on the run's wire-event log. */
export interface SseStreamOpen {
  readonly log: HostWireEventLog
  /** The `http_exchange` record's id (the stream id of every `sse_*` record). */
  readonly exchangeId: string
  /** Redacted origin + path (the `http_exchange` record's url). */
  readonly url: string
  readonly status: number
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
  stream: SseStreamOpen,
): { sseCapture?: SseCaptureSummary } {
  emitSseCaptureEvent(sseTelemetryPortOf(store), runKey, capture)
  if (!capture) return {}
  const events = capture.events.map(e => ({
    type: redact(e.type, secrets),
    data: redact(e.data, secrets),
    lastEventId: redact(e.lastEventId, secrets),
    tick: e.tick,
  }))
  const { log, exchangeId: streamId } = stream
  log.recordSseEvent({ kind: 'sse_open', streamId, url: stream.url, status: stream.status })
  for (const e of events)
    log.recordSseEvent({
      kind: 'sse_event',
      streamId,
      streamTick: e.tick,
      eventType: e.type,
      eventId: e.lastEventId === '' ? null : e.lastEventId,
      dataSha256: wireDigest(e.data),
    })
  const { horizon } = capture
  log.recordSseEvent({
    kind: 'sse_close',
    streamId,
    horizon: horizon.kind,
    trailingFragment: horizon.trailingFragment,
  })
  return {
    sseCapture: { horizon: capture.horizon, events: Object.freeze(events), bytes: capture.bytes },
  }
}
