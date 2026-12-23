/**
 * Per-request WireTap guard of one browser visit (`layer: boundary`).
 *
 * A `guarded` visit consults its caller BEFORE every subrequest (document, script, XHR, asset) is handed to the broker,
 * and again after a response that rotates the persona jar (`Set-Cookie`, incl. a followed redirect hop) before that
 * response is mirrored into the page or fulfilled. An `abort` decision fails the request closed (`blockedbyclient`): a
 * refused request never reaches the target, a refused response never reaches Chromium. The caller owns the visit-level
 * abort (it cancels the visit signal); the WireTap only refuses the request it was asked about.
 *
 * An `admitted` visit awaits its caller's host admission before every request, and keeps the persona's broker jar: its
 * responses are the page's own.
 *
 * {@link admitVisitHop} is the same guard for every other way out of the page: the visit's proxy (Chromium follows a
 * redirect past the WireTap), a WebSocket's upgrade and each message its client sends, whoever opened it, and a 307 / 308
 * the broker follows for a fetch / XHR. A tunnel nobody can read passes only with the permit of a relayed socket
 * (`ws-connect-permits.ts`) or by the `admitted` guard's own word.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { LoopbackForwardHop } from '../egress/gateway-types.ts'
import {
  isProvenReadOnlyClientMessage,
  type WsClientMessage,
} from '../../protocol/ws-client-message-proof.ts'
import type { WsConnectPermits } from './ws-connect-permits.ts'

/** One request a guarded visit issued (pre-send: `setCookie: false`), or its jar-rotating response (`setCookie: true`). */
export interface BrowserWireGuardEvent {
  readonly method: string
  readonly url: string
  readonly setCookie: boolean
}

export type BrowserWireGuardDecision = 'proceed' | 'abort'

/**
 * `unguarded`: every policy-admitted request proceeds; `guarded`: `consult` decides each request first; `admitted`: a
 * request (a WebSocket upgrade is a `GET`) proceeds only once `admit` resolves, a CONNECT tunnel the host cannot read only
 * once `admitTunnel` resolves for its host and port, and a page's WebSocket message only once `admitClientMessage` does.
 */
export type BrowserRequestGuard =
  | { readonly kind: 'unguarded' }
  | {
      readonly kind: 'guarded'
      readonly consult: (event: BrowserWireGuardEvent) => BrowserWireGuardDecision
    }
  | {
      readonly kind: 'admitted'
      readonly admit: (hop: Pick<BrowserWireGuardEvent, 'method' | 'url'>) => Promise<void>
      readonly admitTunnel: (url: URL) => Promise<void>
      readonly admitClientMessage: (message: PageClientMessage) => Promise<void>
    }

/** One whole message a page sent on the WebSocket opened at `upgradeUrl` (an `http(s):` URL). */
export interface PageClientMessage extends WsClientMessage {
  readonly upgradeUrl: URL
}

/** The method a `guarded` visit's `consult` sees for a WebSocket message: no read, so its caller records a refusal. */
const WS_MESSAGE_METHOD = 'WS'

/** The guard of a visit no caller fenced (every non-sweep visit). */
export const UNGUARDED_REQUESTS: BrowserRequestGuard = Object.freeze({ kind: 'unguarded' })

/** `true` when the guard refuses the request (or its jar-rotating response); a throwing guard refuses too. */
export async function wireGuardRefuses(
  guard: BrowserRequestGuard,
  event: BrowserWireGuardEvent,
): Promise<boolean> {
  switch (guard.kind) {
    case 'unguarded':
      return false
    case 'guarded':
      try {
        return guard.consult(event) !== 'proceed'
      } catch {
        // Fail closed: an unreadable decision is a refusal (the caller's abort records the reason).
        return true
      }
    case 'admitted':
      // The request was admitted before it was sent; its response is the page's.
      if (event.setCookie) return false
      return guard.admit(event).then(
        () => false,
        () => true, // the admission's owner keeps the reason
      )
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

const refuse = (what: string): never => {
  throw new Error(`request_guard_refused: the visit guard refused ${what}`)
}

/** Resolves once `guard` admits a tunnel no permit covers. */
async function admitUnreadTunnel(guard: BrowserRequestGuard, url: URL): Promise<void> {
  switch (guard.kind) {
    case 'unguarded':
      return
    case 'guarded':
      return refuse('an unreadable tunnel')
    case 'admitted':
      return guard.admitTunnel(url)
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/** Resolves once `guard` admits one client message; a `guarded` visit is read-only, so its message must be proven so. */
async function admitClientMessage(
  guard: BrowserRequestGuard,
  message: PageClientMessage,
): Promise<void> {
  switch (guard.kind) {
    case 'unguarded':
      return
    case 'guarded':
      if (isProvenReadOnlyClientMessage(message)) return
      // Told to the caller, whose answer cannot admit it.
      await wireGuardRefuses(guard, {
        method: WS_MESSAGE_METHOD,
        url: message.upgradeUrl.href,
        setCookie: false,
      })
      return refuse('a WebSocket message it cannot prove read-only')
    case 'admitted':
      return guard.admitClientMessage(message)
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/** Resolves once the visit's guard admits `hop`; rejects, with nothing sent, when it refuses. */
export async function admitVisitHop(
  guard: BrowserRequestGuard,
  permits: WsConnectPermits,
  hop: LoopbackForwardHop,
): Promise<void> {
  switch (hop.kind) {
    case 'request':
    case 'ws_upgrade': {
      const method = hop.kind === 'request' ? hop.method : 'GET'
      if (await wireGuardRefuses(guard, { method, url: hop.url.href, setCookie: false }))
        refuse('a request')
      return
    }
    case 'tunnel':
      if (permits.redeem(hop.url) === null) await admitUnreadTunnel(guard, hop.url)
      return
    case 'ws_c2s_frame':
      return admitClientMessage(guard, hop)
    default:
      return assertNever(hop, 'LoopbackForwardHop')
  }
}

/**
 * Whether the visit's guard refuses the redirect Chromium is about to follow. A 307 / 308 repeats the write at its
 * target, and on an https target that hop leaves inside a tunnel no proxy can read, so it is judged here by name.
 */
export async function redirectedWriteRefused(
  guard: BrowserRequestGuard,
  method: string,
  status: number,
  target: URL | null | undefined,
): Promise<boolean> {
  if (!target || (status !== 307 && status !== 308)) return false
  return wireGuardRefuses(guard, { method, url: target.href, setCookie: false })
}
