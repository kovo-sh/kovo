/**
 * Per-request WireTap guard of one browser visit (`layer: boundary`).
 *
 * A `guarded` visit consults its caller BEFORE every subrequest (document, script, XHR, asset) is handed to the broker.
 * An `abort` decision fails the request closed (`blockedbyclient`): a refused request never reaches the target. The
 * caller owns the visit-level abort (it cancels the visit signal); the WireTap only refuses the request it was asked
 * about. A response is never judged: a guarded visit binds no session jar (`brokerScopeOf`), so its `Set-Cookie`
 * rotates nothing.
 *
 * An `admitted` visit awaits its caller's host admission before every request, and keeps the persona's broker jar: its
 * responses are the page's own. The same guard judges every other way out of the page: the visit's proxy
 * ({@link admitProxiedHop}, since Chromium follows a redirect past the WireTap), a WebSocket upgrade
 * ({@link tunnelGuardRefuses}) and a 307 / 308 the broker follows for a fetch / XHR ({@link redirectAdmissionOf}).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { LoopbackForwardHop } from '../egress/gateway-types.ts'
import type { BrokerHttpRequest } from '../transport/broker-types.ts'

/** One request a guarded visit issued, before it is sent. */
export interface BrowserWireGuardEvent {
  readonly method: string
  readonly url: string
}

export type BrowserWireGuardDecision = 'proceed' | 'abort'

/**
 * `unguarded`: every policy-admitted request proceeds; `guarded`: `consult` decides each request first; `admitted`: a
 * request proceeds only once `admit` resolves, and a flow whose requests the host cannot read (a WebSocket, a CONNECT
 * tunnel) only once `admitTunnel` resolves for its host and port (a rejection refuses it).
 */
export type BrowserRequestGuard =
  | { readonly kind: 'unguarded' }
  | {
      readonly kind: 'guarded'
      readonly consult: (event: BrowserWireGuardEvent) => BrowserWireGuardDecision
    }
  | {
      readonly kind: 'admitted'
      readonly admit: (hop: BrowserWireGuardEvent) => Promise<void>
      readonly admitTunnel: (url: URL) => Promise<void>
    }

/** The guard of a visit no caller fenced (every non-sweep visit). */
export const UNGUARDED_REQUESTS: BrowserRequestGuard = Object.freeze({ kind: 'unguarded' })

/** `true` when the guard refuses the request; a throwing guard refuses too. */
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
      return guard.admit(event).then(
        () => false,
        () => true, // the admission's owner keeps the reason
      )
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/**
 * `true` when the guard refuses a flow to `url`'s host and port that the host cannot read. A `guarded` visit's `consult`
 * judges readable requests alone, so it never decides one.
 */
export async function tunnelGuardRefuses(guard: BrowserRequestGuard, url: URL): Promise<boolean> {
  switch (guard.kind) {
    case 'unguarded':
    case 'guarded':
      return false
    case 'admitted':
      return guard.admitTunnel(url).then(
        () => false,
        () => true, // the admission's owner keeps the reason
      )
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/**
 * The broker hook of an `admitted` visit's fetch / XHR: the broker follows its redirects itself, so each 307 / 308 that
 * would repeat the write is judged at its target before a byte is sent there.
 */
export function redirectAdmissionOf(
  guard: BrowserRequestGuard,
): Pick<BrokerHttpRequest, 'admitRepeatedWrite'> {
  if (guard.kind !== 'admitted') return {}
  return { admitRepeatedWrite: hop => guard.admit(hop) }
}

/**
 * Whether an `admitted` visit's guard refuses the redirect Chromium is about to follow. A 307 / 308 repeats the write at
 * its target, and on an https target that hop leaves inside a tunnel no proxy can read, so it is judged here by name.
 */
export async function redirectedWriteRefused(
  guard: BrowserRequestGuard,
  method: string,
  status: number,
  target: URL | null | undefined,
): Promise<boolean> {
  if (guard.kind !== 'admitted' || !target || (status !== 307 && status !== 308)) return false
  return wireGuardRefuses(guard, { method, url: target.href })
}

/**
 * The visit proxy's `admitForward`: every hop passes the visit's own guard. A CONNECT tunnel carries what the WireTap
 * cannot route (a WebSocket upgrade, an https redirect hop) and the proxy cannot read, so it is judged as a whole.
 */
export async function admitProxiedHop(
  guard: BrowserRequestGuard,
  hop: LoopbackForwardHop,
): Promise<void> {
  switch (hop.kind) {
    case 'request':
      if (await wireGuardRefuses(guard, { method: hop.method, url: hop.url.href }))
        throw new Error('request_guard_refused: the visit guard refused a proxied request')
      return
    case 'tunnel':
      if (await tunnelGuardRefuses(guard, hop.url))
        throw new Error('request_guard_refused: the visit guard refused an unreadable tunnel')
      return
    default:
      return assertNever(hop, 'LoopbackForwardHop')
  }
}
