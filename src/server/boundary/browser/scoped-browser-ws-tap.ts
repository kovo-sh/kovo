/**
 * C107 W0: Playwright `browser_observed` WebSocket frame relay tap, and the judge of what a page's socket sends.
 *
 * An admitted page socket is connected to its server through Playwright's `WebSocketRoute` and relayed by the host
 * frame by frame in both directions: every page->server (`c2s`) and server->page (`s2c`) message is recorded on the
 * host tap as a structural, secret-free {@link BrowserObservedWsFrame} (opcode, byte length, SHA-256 — never the
 * payload) and then forwarded unchanged (text stays text, binary stays binary). A c2s message is first judged by the
 * context's own admission, one at a time in the order the page sent them; the first refusal closes both sides `1008`
 * with nothing more forwarded. Every close is recorded and forwarded to the other side with its code and reason, so
 * connectivity and disconnect semantics match Playwright's default auto-forwarding.
 *
 * {@link BrowserWsVisitLedger} is the per-visit host tap: it folds frames per connection and hands one
 * {@link BrowserWsConnectionObservation} per connection to its sink once the socket settles (`browser-ws-witness.ts`):
 * on the answering close or a host refusal, else on visit teardown. A half-closed socket stays open, so the frames its
 * server still sends are recorded and its principal channel is held. Retained frame digests are bounded per visit; the
 * surplus is counted (`framesOmitted`) and never kept.
 */
import { createHash, randomUUID } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { assuredSubprotocolOf } from '../../protocol/ws-client-message-proof.ts'
import { principalLineage } from '../transport/broker-jar-types.ts'
import {
  BrowserWsCloseLedger,
  isWsSettled,
  type WsPeer,
  type WsSettledEnd,
} from './browser-ws-witness.ts'
import type { PageClientMessage } from './wire-tap-request-guard.ts'
import type { WsConnectPermits } from './ws-connect-permits.ts'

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

/** One side's close as the relay saw it (forwarded to the other side), or the relay's own refusal of both. */
export interface BrowserObservedWsClose {
  readonly provenance: 'browser_observed'
  readonly connectionId: string
  /** `host`: the relay refused a client message. */
  readonly closedBy: WsPeer | 'host'
  readonly code: number | null
  readonly reason: string | null
}

/** Host tap receiving every relayed socket's open, frames, and closes (each side's own). */
export interface BrowserWsFrameTap {
  /** `url` is the socket's `origin + pathname` (query and fragment never leave the relay). */
  open(connection: { readonly connectionId: string; readonly url: string }): void
  /** `text`: the message of a text frame (`null`: binary), for a host that records it; it rides no observation. */
  frame(frame: BrowserObservedWsFrame, text: string | null): void
  close(close: BrowserObservedWsClose): void
}

/**
 * How a context's proxy treats the tunnel of a `wss:` socket. `permitted`: it admits only a tunnel the relay holds a
 * permit for, so nothing else in the context may dial one. `refused`: no `wss:` socket is connected at all, because the
 * proxy cannot tell its tunnel from a page load's. Under both, the context's pages lose their Workers, whose sockets no
 * route sees. `open`: the proxy judges tunnels by itself, for the stated reason. `unjudged`: a visit that judges no
 * request; a `wss:` socket takes no permit, but leaves without the host's marker cookies, as under `permitted`.
 */
export type BrowserWsDialCustody =
  | { readonly kind: 'permitted'; readonly permits: WsConnectPermits }
  | { readonly kind: 'unjudged'; readonly permits: WsConnectPermits }
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'open'; readonly reason: string }

/** How every admitted socket of a context is connected: relayed by the host, each client message judged first. */
export interface BrowserWsRelay {
  readonly tap: BrowserWsFrameTap
  /** Rejects a client message that must not reach the server. */
  readonly admitClientMessage: (message: PageClientMessage) => Promise<void>
  readonly dial: BrowserWsDialCustody
}

/** The tap of a context that owns no run-scoped sink (sign-in, lab seeding). */
export const UNRECORDED_WS_TAP: BrowserWsFrameTap = Object.freeze({
  open: () => undefined,
  frame: () => undefined,
  close: () => undefined,
})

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
  /** The subprotocols the page offers (`new WebSocket(url, protocols)`). */
  protocols(): string[]
  connectToServer(): TappableWebSocketRoute
}

/** Whether a routed socket exposes the full relay surface (`protocols` / `onMessage` / `onClose` / `send` / `connectToServer`). */
export function isTappablePageWebSocketRoute(ws: object): ws is TappablePageWebSocketRoute {
  const route = ws as Partial<Record<keyof TappablePageWebSocketRoute, unknown>>
  return (
    typeof route.url === 'function' &&
    typeof route.protocols === 'function' &&
    typeof route.send === 'function' &&
    typeof route.onMessage === 'function' &&
    typeof route.onClose === 'function' &&
    typeof route.close === 'function' &&
    typeof route.connectToServer === 'function'
  )
}

/** Close code for a policy-blocked WebSocket (RFC 6455 "policy violation"). */
export const WS_POLICY_VIOLATION = 1008

/** The `http(s):` URL of a `ws(s):` one. */
export function httpEquivalentOf(socketUrl: URL): URL {
  const http = new URL(socketUrl.href)
  http.protocol = socketUrl.protocol === 'wss:' ? 'https:' : 'http:'
  return http
}

function socketDisplayUrl(raw: string): string {
  const url = new URL(raw)
  return `${url.origin}${url.pathname}`
}

/** Whether a routed page socket has ended: its page closed it, or the socket's frame or page went away. */
export interface PageSocketEnd {
  readonly ended: boolean
}

/**
 * Watch `page` for its end. Playwright reports it once and to nobody who asks later, so whoever is handed a socket calls
 * this before it waits for anything; {@link relayTappedWebSocket} takes over from here.
 */
export function watchPageSocketEnd(page: TappableWebSocketRoute): PageSocketEnd {
  const watched = { ended: false }
  page.onClose(() => void (watched.ended = true))
  return watched
}

/** Take what the socket's dial needs: the result spends it, however the socket ends. Rejects when it may not dial. */
async function dialCustodyOf(dial: BrowserWsDialCustody, upgradeUrl: URL): Promise<() => void> {
  // The proxy reads a plaintext socket's tunnel itself: it needs no permit, and the proxy takes the markers out of it.
  if (upgradeUrl.protocol !== 'https:') return () => undefined
  switch (dial.kind) {
    case 'open':
      return () => undefined
    case 'refused':
      throw new Error(`wss: socket refused: ${dial.reason}`)
    case 'unjudged':
      return dial.permits.markers.putAway(upgradeUrl)
    case 'permitted': {
      const putBack = await dial.permits.markers.putAway(upgradeUrl)
      const spend = await dial.permits.take(upgradeUrl)
      return () => {
        putBack()
        spend()
      }
    }
    default:
      return assertNever(dial, 'BrowserWsDialCustody')
  }
}

/**
 * Connect `page` to its server and relay both directions through `relay`. Each message is recorded BEFORE it is
 * forwarded; a tap failure is reported and never drops or reorders the relayed frame. `refusedReason` closes the socket
 * of a refused message. A socket that `end` saw end before it could dial is never connected.
 */
export async function relayTappedWebSocket(
  page: TappablePageWebSocketRoute,
  relay: BrowserWsRelay,
  refusedReason: string,
  end: PageSocketEnd = watchPageSocketEnd(page),
): Promise<void> {
  const { tap, dial } = relay
  const upgradeUrl = httpEquivalentOf(new URL(page.url()))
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
  const socket = { upgradeUrl, negotiatedSubprotocol: assuredSubprotocolOf(page.protocols()) }
  const spendPermit = await dialCustodyOf(dial, upgradeUrl)
  if (end.ended) {
    spendPermit()
    // RFC 6455 §7.1.5: how a page that is still there sees the socket it closed before it was open.
    return void (await page.close({ code: 1006 }))
  }
  observe(() => tap.open({ connectionId, url }))
  let seq = 0
  let refused = false
  const send = (
    direction: BrowserWsFrameDirection,
    to: TappableWebSocketRoute,
    message: string | Buffer,
  ): void => {
    const bytes = bytesOf(message)
    const frame: BrowserObservedWsFrame = {
      provenance: 'browser_observed',
      connectionId,
      seq: seq++,
      direction,
      opcode: opcodeOf(message),
      byteLength: bytes.byteLength,
      sha256: createHash('sha256').update(bytes).digest('hex'),
    }
    observe(() => tap.frame(frame, typeof message === 'string' ? message : null))
    to.send(message)
  }
  const recordClose = (
    closedBy: BrowserObservedWsClose['closedBy'],
    code: number | undefined,
    reason: string | undefined,
  ): void => {
    const close = { provenance: 'browser_observed', connectionId, closedBy } as const
    observe(() => tap.close({ ...close, code: code ?? null, reason: reason ?? null }))
  }
  let server: TappableWebSocketRoute
  try {
    server = page.connectToServer()
  } catch (err) {
    spendPermit()
    recordClose('host', undefined, undefined)
    throw err
  }
  // Close is forwarded on EVERY side's close, exactly like Playwright's default: a page-initiated close completes only
  // when the server's answering close is forwarded back to the page.
  const relayClose = (
    closedBy: WsPeer,
    to: TappableWebSocketRoute,
    code: number | undefined,
    reason: string | undefined,
  ): Promise<void> | void => {
    recordClose(closedBy, code, reason)
    return to.close({
      ...(code === undefined ? {} : { code }),
      ...(reason === undefined ? {} : { reason }),
    })
  }
  const refuse = async (): Promise<void> => {
    refused = true
    spendPermit()
    const close = { code: WS_POLICY_VIOLATION, reason: refusedReason }
    recordClose('host', close.code, close.reason)
    // The page may already be gone, which closes both sides by itself.
    await Promise.allSettled([server.close(close), page.close(close)])
  }
  const judge = async (message: string | Buffer): Promise<void> => {
    if (refused) return
    try {
      const facts = { opcode: opcodeOf(message), payload: bytesOf(message) }
      await relay.admitClientMessage({ ...socket, ...facts })
    } catch {
      return refuse() // the admission's owner keeps the reason
    }
    send('c2s', server, message)
  }
  /** The page's own events, one at a time: its close never overtakes a message still being judged. */
  let pageEvents = Promise.resolve()
  let judging = 0
  page.onMessage(message => {
    judging += 1
    pageEvents = pageEvents.then(() => judge(message)).finally(() => (judging -= 1))
    return pageEvents
  })
  server.onMessage(message => {
    spendPermit()
    if (!refused) send('s2c', page, message)
  })
  page.onClose((code, reason) => {
    spendPermit()
    if (refused) return
    if (judging === 0) return relayClose('page', server, code, reason)
    pageEvents = pageEvents.then(() =>
      refused ? undefined : relayClose('page', server, code, reason),
    )
    return pageEvents
  })
  server.onClose((code, reason) => {
    spendPermit()
    if (!refused) return relayClose('server', page, code, reason)
  })
}

const bytesOf = (message: string | Buffer): Buffer =>
  typeof message === 'string' ? Buffer.from(message, 'utf8') : message

const opcodeOf = (message: string | Buffer): 'text' | 'binary' =>
  typeof message === 'string' ? 'text' : 'binary'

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
  readonly end: WsSettledEnd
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

/** The page-socket principal of a visit: its persona's channel on the shared lineage registry (`runKey` as its hops'). */
export function browserWsPrincipalOf(
  runKey: string,
  persona: string | null | undefined,
): BrowserWsPrincipal {
  if (!persona) return { kind: 'anonymous' }
  return {
    kind: 'persona',
    openChannel: () => principalLineage.beginExternalChannel(runKey, persona),
  }
}

// kovo-cap: physical:BROWSER_WS_TAP_FRAME_DIGESTS — per-visit retained frame digests (surplus counted, never kept).
const BROWSER_WS_TAP_FRAME_DIGESTS = 2_048

interface OpenConnection {
  readonly url: string
  readonly ledger: BrowserWsCloseLedger<BrowserObservedWsFrame>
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
      ledger: new BrowserWsCloseLedger(),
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
    if (frame.direction === 'c2s') conn.clientFrames = true
    if (this.#retained >= BROWSER_WS_TAP_FRAME_DIGESTS) return conn.ledger.omit()
    this.#retained += 1
    conn.ledger.retain(frame)
  }

  close(close: BrowserObservedWsClose): void {
    const { connectionId, closedBy, code, reason } = close
    const conn = this.#open.get(connectionId)
    // A page confirms the close it was handed once more after its socket settled.
    if (!conn) return
    if (closedBy === 'host') conn.ledger.closeBoth(closedBy, code, reason)
    else conn.ledger.closeSide(closedBy, code, reason)
    this.#emitSettled(connectionId, conn)
  }

  /** Settle every still-open or half-closed connection as `visit_teardown` (call before the context is torn down). */
  flush(): void {
    for (const [connectionId, conn] of [...this.#open]) {
      conn.ledger.teardown()
      this.#emitSettled(connectionId, conn)
    }
  }

  #emitSettled(connectionId: string, conn: OpenConnection): void {
    const { end, frames, omitted } = conn.ledger
    if (!isWsSettled(end)) return
    this.#open.delete(connectionId)
    conn.channel?.close(conn.clientFrames)
    this.#sink({
      provenance: 'browser_observed',
      connectionId,
      url: conn.url,
      frameCount: frames.length + omitted,
      frames,
      framesOmitted: omitted,
      end,
    })
  }
}
