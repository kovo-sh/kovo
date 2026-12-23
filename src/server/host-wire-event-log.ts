/**
 * C91 M1: `HostWireEventLog` — one run's wire events on ONE host order axis.
 *
 * Every wire observation the host makes for a run (HTTP exchange, WS open / frame, SSE open / event / close, OOB
 * callback, browser sink, async poll) is recorded as a frozen, sealed {@link WireEvent}. The log is the sole minter of
 * its `HostTick`s: each record takes the next tick, so ticks are strictly increasing in true host record order across
 * every transport, all under the log's single timeline epoch (ticks of two epochs are never ordered).
 *
 * Custody: each event is sealed with HMAC-SHA256 under the run's signing key over its canonical body. The key is
 * required and non-empty at construction — there is no unsigned fallback; a log that cannot sign does not exist.
 * Payloads are structural and secret-free (digests, sizes, ids, statuses), never raw bodies or credential bytes.
 *
 * Live counters (`counters()`): `wire_event_log.recorded.http_exchange`, `wire_event_log.recorded.oob_callback`,
 * `wire_event_log.recorded.browser_sink`, `egress.ws.wire_frames_recorded`. `dispose()` releases all run state.
 */
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import type { WsCredentialAttestation } from './boundary/transport/broker-ws-plane1-custody.ts'
import type { HostTick, StreamHorizon } from './core/http/stream-horizon.ts'
import {
  mintWireEventSigningKey,
  requireWireEventSigningKey,
  type WireEventSigningKey,
} from './host-fact-hmac.ts'

/** Hex HMAC-SHA256 seal of one wire event under the run's signing key. */
export type WireEventSeal = string & { readonly __brand: 'WireEventSeal' }

/** The log's timeline custody epoch (structurally a kernel `TimelineEpoch`). */
export interface WireEventEpoch {
  readonly id: string
}

export type WsFrameDirection = 'c2s' | 's2c'

export type WireEventPayload =
  | {
      readonly kind: 'http_exchange'
      readonly exchangeId: string
      readonly method: string
      readonly url: string
      readonly status: number
      readonly personaHandle: string | null
      readonly credentialFingerprint: string | null
    }
  | {
      readonly kind: 'ws_open'
      readonly connectionId: string
      readonly url: string
      readonly status: number
      readonly attestation: WsCredentialAttestation
    }
  | {
      readonly kind: 'ws_frame'
      readonly connectionId: string
      readonly frameSeq: number
      readonly direction: WsFrameDirection
      readonly opcode: 'text' | 'binary'
      readonly byteLength: number
      readonly sha256: string
    }
  | {
      readonly kind: 'sse_open'
      readonly streamId: string
      readonly url: string
      readonly status: number
    }
  | {
      readonly kind: 'sse_event'
      readonly streamId: string
      /** The capture's own dispatch tick (gateway axis), kept for cross-reference; order uses the log tick. */
      readonly streamTick: HostTick
      readonly eventType: string
      readonly eventId: string | null
      readonly dataSha256: string
    }
  | {
      readonly kind: 'sse_close'
      readonly streamId: string
      readonly horizon: StreamHorizon['kind']
      readonly trailingFragment: boolean
    }
  | {
      readonly kind: 'oob_callback'
      readonly callbackId: string
      readonly channel: string
      readonly sourceAddress: string
    }
  | {
      readonly kind: 'browser_sink'
      readonly traceId: string
      readonly sink: string
      readonly pageUrl: string
    }
  | {
      readonly kind: 'async_poll'
      readonly pollId: string
      readonly url: string
      readonly status: number
      readonly attempt: number
    }

export type WireEventKind = WireEventPayload['kind']

/** One sealed wire event: the payload stamped with run, epoch, and host tick. */
export type WireEvent = WireEventPayload & {
  readonly runId: string
  readonly epoch: WireEventEpoch
  readonly tick: HostTick
  readonly seal: WireEventSeal
}

type PayloadOf<K extends WireEventKind> = Omit<Extract<WireEventPayload, { kind: K }>, 'kind'>

export type SseWireEventInput =
  | ({ readonly kind: 'sse_open' } & PayloadOf<'sse_open'>)
  | ({ readonly kind: 'sse_event' } & PayloadOf<'sse_event'>)
  | ({ readonly kind: 'sse_close' } & PayloadOf<'sse_close'>)

const WIRE_EVENT_COUNTER_NAMES = [
  'wire_event_log.recorded.http_exchange',
  'wire_event_log.recorded.oob_callback',
  'wire_event_log.recorded.browser_sink',
  'egress.ws.wire_frames_recorded',
] as const
export type WireEventCounterName = (typeof WIRE_EVENT_COUNTER_NAMES)[number]

const COUNTER_OF: Partial<Record<WireEventKind, WireEventCounterName>> = {
  http_exchange: 'wire_event_log.recorded.http_exchange',
  oob_callback: 'wire_event_log.recorded.oob_callback',
  browser_sink: 'wire_event_log.recorded.browser_sink',
  ws_frame: 'egress.ws.wire_frames_recorded',
}

const SEAL_DOMAIN = 'kovo-wire-event:v1\0'

export interface HostWireEventLogInit {
  readonly runId: string
  /** Run timeline epoch id (one log = one epoch). */
  readonly epochId: string
  /** Per-run HMAC signing key: required, exactly 32 bytes, never all zero (`host-fact-hmac.ts`). */
  readonly signingKey: WireEventSigningKey
}

/** Canonical JSON with sorted object keys (seal input). */
function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`
}

/** SHA-256 hex of wire bytes (frame / event payload digests). */
export function wireDigest(bytes: Uint8Array | string): string {
  return createHash('sha256').update(bytes).digest('hex')
}

/** Run-scoped, HMAC-sealed, single-axis wire event log (module doc). */
/** The canonical HMAC-SHA256 seal spelling `createHmac(...).digest('hex')` emits (64 lowercase hex digits). */
const CANONICAL_SEAL_HEX_RE = /^[0-9a-f]{64}$/

export class HostWireEventLog {
  readonly runId: string
  readonly epoch: WireEventEpoch
  #key: Buffer
  #lastTick = 0
  #events: WireEvent[] = []
  readonly #counters = new Map<WireEventCounterName, number>(
    WIRE_EVENT_COUNTER_NAMES.map(n => [n, 0]),
  )

  constructor(init: HostWireEventLogInit) {
    // Runtime check too: an untyped caller passing a missing / empty / short / zeroed key throws here.
    const key = requireWireEventSigningKey(init.signingKey)
    if (init.runId.trim() === '' || init.epochId.trim() === '')
      throw new TypeError('HostWireEventLog requires a run id and a timeline epoch id')
    this.runId = init.runId
    this.epoch = Object.freeze({ id: init.epochId })
    this.#key = Buffer.from(key)
  }

  #sealOf(body: Omit<WireEvent, 'seal'>): WireEventSeal {
    if (this.#key.byteLength === 0) throw new Error('HostWireEventLog is disposed')
    return createHmac('sha256', this.#key)
      .update(SEAL_DOMAIN)
      .update(canonical(body))
      .digest('hex') as WireEventSeal
  }

  #record(payload: WireEventPayload): WireEvent {
    this.#lastTick += 1
    const body = {
      ...payload,
      runId: this.runId,
      epoch: this.epoch,
      tick: this.#lastTick as HostTick,
    }
    const event = Object.freeze({ ...body, seal: this.#sealOf(body) }) as WireEvent
    this.#events.push(event)
    const counter = COUNTER_OF[payload.kind]
    if (counter) this.#counters.set(counter, (this.#counters.get(counter) ?? 0) + 1)
    return event
  }

  recordHttpExchangeEvent(input: PayloadOf<'http_exchange'>): WireEvent {
    return this.#record({ kind: 'http_exchange', ...input })
  }

  recordWsOpenEvent(input: PayloadOf<'ws_open'>): WireEvent {
    return this.#record({ kind: 'ws_open', ...input })
  }

  recordWsFrameEvent(input: PayloadOf<'ws_frame'>): WireEvent {
    return this.#record({ kind: 'ws_frame', ...input })
  }

  recordSseEvent(input: SseWireEventInput): WireEvent {
    return this.#record(input)
  }

  recordOobCallbackEvent(input: PayloadOf<'oob_callback'>): WireEvent {
    return this.#record({ kind: 'oob_callback', ...input })
  }

  recordBrowserSinkEvent(input: PayloadOf<'browser_sink'>): WireEvent {
    return this.#record({ kind: 'browser_sink', ...input })
  }

  recordAsyncPollEvent(input: PayloadOf<'async_poll'>): WireEvent {
    return this.#record({ kind: 'async_poll', ...input })
  }

  /** Every recorded event in host tick order (frozen copies of the sealed records). */
  snapshotEvents(): readonly WireEvent[] {
    return Object.freeze([...this.#events])
  }

  /** Whether `event` carries this log's seal over its exact body (fails closed on any field change or foreign run). */
  verifyEventSeal(event: WireEvent): boolean {
    const { seal, ...body } = event
    // Audit 16 D8: `Buffer.from(hex)` stops at the first non-hex pair, so only the canonical spelling decodes.
    if (typeof seal !== 'string' || !CANONICAL_SEAL_HEX_RE.test(seal)) return false
    const expected = Buffer.from(this.#sealOf(body), 'hex')
    const actual = Buffer.from(seal, 'hex')
    return actual.length === expected.length && timingSafeEqual(actual, expected)
  }

  counters(): Readonly<Record<WireEventCounterName, number>> {
    return Object.freeze(Object.fromEntries(this.#counters)) as Record<WireEventCounterName, number>
  }

  /** Release run state; the key is zeroed so a disposed log can neither record nor verify. */
  dispose(): void {
    this.#key.fill(0)
    this.#key = Buffer.alloc(0)
    this.#events = []
  }
}

/** Storage event: a run's wire-event log was released (its final per-transport counters). */
const WIRE_EVENT_LOG_RUN_SETTLED_EVENT = 'wire_event_log.run_settled'

/** Event sink a settled run's counters are reported to (the broker's run storage). */
export interface WireEventLogSettleSink {
  event(
    runId: string | null,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): unknown
}

/**
 * C100 M2 (edges E1 / E3): the broker's run-keyed wire-event logs. HTTP exchanges and WS conversations of one run record
 * on ONE {@link HostWireEventLog} (one host tick axis, one epoch), signed under a per-run CSPRNG key minted here: the
 * only place a live log is constructed (`scripts/check-live-custody.mts`). `disposeRun` reports the run's counters and
 * zeroes its key.
 */
export class RunWireEventLogs {
  readonly #logs = new Map<string, HostWireEventLog>()

  logFor(runKey: string): HostWireEventLog {
    let log = this.#logs.get(runKey)
    if (!log) {
      log = new HostWireEventLog({
        runId: runKey,
        epochId: randomUUID(),
        signingKey: mintWireEventSigningKey(),
      })
      this.#logs.set(runKey, log)
    }
    return log
  }

  disposeRun(runKey: string, sink: WireEventLogSettleSink | undefined): void {
    const log = this.#logs.get(runKey)
    if (!log) return
    this.#logs.delete(runKey)
    const counters = log.counters()
    log.dispose()
    if (sink === undefined) return
    try {
      sink.event(
        runKey === 'default' ? null : runKey,
        WIRE_EVENT_LOG_RUN_SETTLED_EVENT,
        'Run wire-event log settled.',
        { runId: runKey, epoch: log.epoch.id, counters },
      )
    } catch {
      /* telemetry sink failures never abort run disposal (the log is already released) */
    }
  }
}
