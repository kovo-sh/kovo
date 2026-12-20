/**
 * C107 W0: Playwright `browser_observed` WebSocket frame relay tap.
 *
 * An admitted page socket is connected to its server through Playwright's `WebSocketRoute` and relayed by the host
 * frame by frame in both directions: every page->server (`c2s`) and server->page (`s2c`) message is recorded on the
 * host tap as a structural, secret-free {@link BrowserObservedWsFrame} (opcode, byte length, SHA-256 — never the
 * payload) and then forwarded unchanged (text stays text, binary stays binary). Every close is forwarded to the other
 * side with its code and reason (the first one is recorded), so connectivity and disconnect semantics match
 * Playwright's default auto-forwarding.
 *
 * {@link BrowserWsVisitLedger} is the per-visit host tap: it folds frames per connection and hands one
 * {@link BrowserWsConnectionObservation} per connection to its sink on close, or on visit teardown for sockets
 * still open (`end.kind === 'visit_teardown'`). Retained frame digests are bounded per visit; the surplus is counted
 * (`framesOmitted`) and never kept.
 */
import { createHash, randomUUID } from 'node:crypto'
import { principalLineage } from '../transport/broker-jar-types.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'

export type BrowserWsFrameDirection = 'c2s' | 's2c'

/** One relayed frame as the host observed it on the Playwright route (structural, payload-free). */
export interface BrowserObservedWsFrame {
  readonly provenance: 'browser_observed'
  readonly connectionId: string
  /** Per-connection relay order (both directions on one axis), starting at 0. */
  readonly seq: number
  readonly direction: BrowserWsFrameDirection
  readonly opcode: 'text' | 'binary'
  readonly byteLength: number
  readonly sha256: string
}

/** The first close the relay saw on a connection (forwarded to the other side). */
export interface BrowserObservedWsClose {
  readonly provenance: 'browser_observed'
  readonly connectionId: string
  readonly closedBy: 'page' | 'server'
  readonly code: number | null
  readonly reason: string | null
}

/** Host tap receiving every relayed socket's open, frames, and close. */
export interface BrowserWsFrameTap {
  /** `url` is the socket's `origin + pathname` (query and fragment never leave the relay). */
  open(connection: { readonly connectionId: string; readonly url: string }): void
  frame(frame: BrowserObservedWsFrame): void
  close(close: BrowserObservedWsClose): void
}

/**
 * How an admitted socket is connected: relayed through a host frame tap, or handed to Playwright's own
 * auto-forwarding (frames unobserved) for contexts that own no run-scoped sink, with the reason stated.
 */
export type BrowserWsFrameMode =
  | { readonly kind: 'relay_tap'; readonly tap: BrowserWsFrameTap }
  | { readonly kind: 'auto_forward'; readonly reason: string }

/** Structural subset of a Playwright `WebSocketRoute` side (page-side route or its server-side peer). */
export interface TappableWebSocketRoute {
  url(): string
  send(message: string | Buffer): void
  onMessage(handler: (message: string | Buffer) => unknown): void
  onClose(handler: (code: number | undefined, reason: string | undefined) => unknown): void
  close(options?: { code?: number; reason?: string }): Promise<void> | void
}

/** Page-side Playwright `WebSocketRoute`: the only side that can `connectToServer()`. */
export interface TappablePageWebSocketRoute extends TappableWebSocketRoute {
  connectToServer(): TappableWebSocketRoute
}

/** Whether a routed socket exposes the full relay surface (`onMessage` / `onClose` / `send` / `connectToServer`). */
export function isTappablePageWebSocketRoute(ws: object): ws is TappablePageWebSocketRoute {
  const route = ws as Partial<Record<keyof TappablePageWebSocketRoute, unknown>>
  return (
    typeof route.url === 'function' &&
    typeof route.send === 'function' &&
    typeof route.onMessage === 'function' &&
    typeof route.onClose === 'function' &&
    typeof route.close === 'function' &&
    typeof route.connectToServer === 'function'
  )
}

function socketDisplayUrl(raw: string): string {
  const url = new URL(raw)
  return `${url.origin}${url.pathname}`
}

/**
 * Connect `page` to its server and relay both directions through `tap`. Each message is recorded BEFORE it is
 * forwarded; a tap failure is reported and never drops or reorders the relayed frame.
 */
export function relayTappedWebSocket(
  page: TappablePageWebSocketRoute,
  tap: BrowserWsFrameTap,
): void {
  const connectionId = randomUUID()
  const url = socketDisplayUrl(page.url())
  const observe = (record: () => void): void => {
    try {
      record()
    } catch (err) {
      console.warn(
        `WARNING: browser WebSocket tap failed on ${url}: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
  observe(() => tap.open({ connectionId, url }))
  let seq = 0
  let closed = false
  const server = page.connectToServer()
  const relay =
    (direction: BrowserWsFrameDirection, to: TappableWebSocketRoute) =>
    (message: string | Buffer) => {
      const bytes = typeof message === 'string' ? Buffer.from(message, 'utf8') : message
      const frame: BrowserObservedWsFrame = {
        provenance: 'browser_observed',
        connectionId,
        seq: seq++,
        direction,
        opcode: typeof message === 'string' ? 'text' : 'binary',
        byteLength: bytes.byteLength,
        sha256: createHash('sha256').update(bytes).digest('hex'),
      }
      observe(() => tap.frame(frame))
      to.send(message)
    }
  // Close is forwarded on EVERY side's close, exactly like Playwright's default: a page-initiated close completes only
  // when the server's answering close is forwarded back to the page. Only the first close is recorded on the tap.
  const relayClose =
    (closedBy: BrowserObservedWsClose['closedBy'], to: TappableWebSocketRoute) =>
    (code: number | undefined, reason: string | undefined): Promise<void> | void => {
      if (!closed) {
        closed = true
        const close = {
          provenance: 'browser_observed',
          connectionId,
          closedBy,
          code: code ?? null,
          reason: reason ?? null,
        } as const
        observe(() => tap.close(close))
      }
      return to.close({
        ...(code === undefined ? {} : { code }),
        ...(reason === undefined ? {} : { reason }),
      })
    }
  page.onMessage(relay('c2s', server))
  server.onMessage(relay('s2c', page))
  page.onClose(relayClose('page', server))
  server.onClose(relayClose('server', page))
}

/** One connection's observation as handed to the visit sink. */
export interface BrowserWsConnectionObservation {
  readonly provenance: 'browser_observed'
  readonly connectionId: string
  readonly url: string
  /** Every frame relayed on the connection (retained or omitted). */
  readonly frameCount: number
  readonly frames: readonly BrowserObservedWsFrame[]
  /** Frames relayed but not retained because the per-visit digest ceiling was reached. */
  readonly framesOmitted: number
  readonly end:
    | {
        readonly kind: 'closed'
        readonly closedBy: BrowserObservedWsClose['closedBy']
        readonly code: number | null
        readonly reason: string | null
      }
    | { readonly kind: 'visit_teardown' }
}

/**
 * DJ-RCP S2 (CE-16): whose principal a visit's page sockets ride. A persona page socket bypasses the broker's HTTP hops,
 * so each one is a principal lineage channel: opened with the connection, closed when it settles, and bumping the
 * persona's `principalEpoch` when the page sent any client frame.
 */
export type BrowserWsPrincipal =
  | {
      readonly kind: 'persona'
      readonly openChannel: () => { close(sentClientActivity: boolean): void }
    }
  | { readonly kind: 'anonymous' }

/** The page-socket principal of a visit: its persona's channel on the shared lineage registry (run key as a broker hop's). */
export function browserWsPrincipalOf(
  runId: string | null | undefined,
  grant: { readonly scopePolicy?: { readonly runId?: string | null | undefined } | undefined },
  persona: string | null | undefined,
): BrowserWsPrincipal {
  if (!persona) return { kind: 'anonymous' }
  const runKey = normalizeRunKey(runId ?? grant.scopePolicy?.runId)
  return { kind: 'persona', openChannel: () => principalLineage.beginExternalChannel(runKey, persona) }
}

// kovo-cap: physical:BROWSER_WS_TAP_FRAME_DIGESTS — per-visit retained frame digests (surplus counted, never kept).
const BROWSER_WS_TAP_FRAME_DIGESTS = 2_048

interface OpenConnection {
  readonly url: string
  readonly frames: BrowserObservedWsFrame[]
  frameCount: number
  framesOmitted: number
  readonly channel: { close(sentClientActivity: boolean): void } | null
  clientFrames: boolean
}

/** Per-visit host tap: folds relayed frames per connection and emits one observation per connection. */
export class BrowserWsVisitLedger implements BrowserWsFrameTap {
  readonly #open = new Map<string, OpenConnection>()
  readonly #sink: (observation: BrowserWsConnectionObservation) => void
  readonly #principal: BrowserWsPrincipal
  #retained = 0

  constructor(
    sink: (observation: BrowserWsConnectionObservation) => void,
    principal: BrowserWsPrincipal,
  ) {
    this.#sink = sink
    this.#principal = principal
  }

  open(connection: { readonly connectionId: string; readonly url: string }): void {
    this.#open.set(connection.connectionId, {
      url: connection.url,
      frames: [],
      frameCount: 0,
      framesOmitted: 0,
      channel: this.#principal.kind === 'persona' ? this.#principal.openChannel() : null,
      clientFrames: false,
    })
  }

  frame(frame: BrowserObservedWsFrame): void {
    const conn = this.#open.get(frame.connectionId)
    if (!conn)
      throw new Error(
        `browser WebSocket frame for unknown or settled connection ${frame.connectionId}`,
      )
    conn.frameCount += 1
    if (frame.direction === 'c2s') conn.clientFrames = true
    if (this.#retained >= BROWSER_WS_TAP_FRAME_DIGESTS) {
      conn.framesOmitted += 1
      return
    }
    this.#retained += 1
    conn.frames.push(frame)
  }

  close(close: BrowserObservedWsClose): void {
    const { closedBy, code, reason } = close
    this.#settle(close.connectionId, { kind: 'closed', closedBy, code, reason })
  }

  /** Settle every still-open connection as `visit_teardown` (call before the context is torn down). */
  flush(): void {
    for (const connectionId of [...this.#open.keys()])
      this.#settle(connectionId, { kind: 'visit_teardown' })
  }

  #settle(connectionId: string, end: BrowserWsConnectionObservation['end']): void {
    const conn = this.#open.get(connectionId)
    if (!conn) return
    this.#open.delete(connectionId)
    conn.channel?.close(conn.clientFrames)
    this.#sink({
      provenance: 'browser_observed',
      connectionId,
      url: conn.url,
      frameCount: conn.frameCount,
      frames: conn.frames,
      framesOmitted: conn.framesOmitted,
      end,
    })
  }
}
