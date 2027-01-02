/**
 * The loopback proxy every auth browser dials through, and how its WebSockets are relayed (`layer: boundary`). The policy
 * it enforces is `auth-origin-policy.ts`'s, read live from a cell the interactive capture swaps operator grants into.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { CANONICAL_TARGET_DIAL } from '../../core/ports/universe-dial.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { UNRECORDED_WS_TAP, type BrowserWsRelay } from '../browser/scoped-browser-ws-tap.ts'
import { isLoopbackLiteral } from '../egress/gateway.ts'
import type { EgressLoopbackProxy, EgressPolicy } from '../egress/gateway.ts'
import type { LoopbackForwardHop } from '../egress/gateway-types.ts'
import type { WsSocketMessage } from '../../protocol/ws-client-message-proof.ts'
import { isProvenReadOnlyClientMessage } from '../../protocol/ws-client-message-proof.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import { isLabCredentialOrigin, type AuthOriginPolicy } from './auth-origin-policy.ts'
import { keepLabSecureCookies, loadLabPagesOverHttp } from './lab-secure-cookie.ts'

/** A policy slot the proxy and context guards read per request; `interactive_capture` swaps in operator grants. */
export interface AuthPolicyCell {
  current: AuthOriginPolicy
}

/** Whose kill switch halts an auth browser's traffic; `tenantId: null` = only a process-wide trip does. */
export interface AuthContainment {
  readonly killSwitch: GlobalKillSwitch
  readonly tenantId: string | null
}

/**
 * What a person signing in by hand sends on a socket is their own sign-in on the origins their policy admits, which must
 * reach the app whatever it writes: each client message is relayed, and none is recorded (a frame may hold a credential).
 * Only the profile {@link isOperatorDriven} names uses it; it is the one admit-all relay `egress-admit-forward-required`
 * allows here.
 */
export const SIGN_IN_WS_RELAY: BrowserWsRelay = Object.freeze({
  tap: UNRECORDED_WS_TAP,
  admitClientMessage: async () => undefined,
  dial: { kind: 'open', reason: 'a tunnel was admitted by the auth policy' },
} as const)

/** Whether a person drives the profile's browser. A `form_login` is a script: a run signs in again with it mid-run. */
function isOperatorDriven({ profile }: AuthOriginPolicy): boolean {
  switch (profile) {
    case 'interactive_capture':
      return true
    case 'form_login':
    case 'headless_refresh':
    case 'credential_fetch':
      return false
    default:
      return assertNever(profile)
  }
}

/**
 * An unattended browser writes on a socket only what its policy names. A client message proven read-only is a read of the
 * path its socket opened on; any other one is a `WS` write there, which a refresh passes only by an exact custody-manifest
 * tuple and a form login never does.
 */
function admitAuthClientMessage({ current }: AuthPolicyCell, message: WsSocketMessage): void {
  if (isOperatorDriven(current)) return
  const { upgradeUrl: url } = message
  const method = isProvenReadOnlyClientMessage(message) ? 'GET' : 'WS'
  const verdict = current.evaluateEgress({ origin: url.origin, method, url })
  if (!verdict.allowed) throw new Error(verdict.reason)
}

/**
 * How the browser of `cell`'s profile relays its sockets. An unattended one connects no `wss:` socket: its proxy must let
 * the `https:` tunnels of its page loads through, and cannot tell a socket's tunnel from one of them.
 */
export function authWsRelayOf(cell: AuthPolicyCell): BrowserWsRelay {
  if (isOperatorDriven(cell.current)) return SIGN_IN_WS_RELAY
  return Object.freeze({
    tap: UNRECORDED_WS_TAP,
    admitClientMessage: async (message: WsSocketMessage) => admitAuthClientMessage(cell, message),
    dial: {
      kind: 'refused',
      reason: 'an unattended sign-in browser opens no socket its proxy cannot read',
    },
  } as const)
}

/**
 * Every hop must still pass the live policy right before it leaves, and a scripted sign-in's plaintext write a moment in
 * which its page may write at all (`form-login-write-guard.ts`): the CDP gate judged the write itself. A tunnel names only
 * a host and port; its own sockets are the relay's to refuse ({@link authWsRelayOf}).
 */
async function admitAuthForward(cell: AuthPolicyCell, hop: LoopbackForwardHop): Promise<void> {
  switch (hop.kind) {
    case 'request':
    case 'ws_upgrade': {
      const { url } = hop
      const method = hop.kind === 'request' ? hop.method : 'GET'
      const verdict = cell.current.evaluateEgress({ origin: url.origin, method, url })
      if (!verdict.allowed) throw new Error(verdict.reason)
      const { signInWrites } = cell.current
      if (!isReplaySafeReadMethod(method) && signInWrites?.allowsPlaintextWriteNow() === false)
        throw new Error(`Form-login proxy denied a ${method} that is not the sign-in's own.`)
      return
    }
    case 'tunnel': {
      const { hostname, port, protocol } = hop.url
      const dialed = Number(port || (protocol === 'https:' ? 443 : 80))
      if (!cell.current.connectAllowed(hostname, dialed))
        throw new Error(`auth policy refused a tunnel to "${hop.url.host}"`)
      return
    }
    case 'ws_c2s_frame':
      return admitAuthClientMessage(cell, hop)
    default:
      return assertNever(hop, 'LoopbackForwardHop')
  }
}

/**
 * The ONE auth loopback proxy (`EgressGateway.createLoopbackProxy`): every HTTP request and CONNECT tunnel is
 * admitted by `cell.current`. `credential_fetch` dials through `egressFetch` and never opens a browser proxy.
 */
export async function createAuthLoopbackProxy(
  cell: AuthPolicyCell,
  opts: AuthContainment & {
    readonly egress: EgressBoundary
    readonly timeoutMs: number
    readonly resolveHost: ((hostname: string) => Promise<string[]>) | undefined
    /** The lab vendor relay's upstreams (`browser/lab-vendor-relay.ts`): empty outside a lab sign-in. */
    readonly labVendorUpstreams: VirtualUpstreamMap
    /** Every request or tunnel the proxy refused; `undefined` = the caller does not report them. */
    readonly onDenied: EgressPolicy['onDenied']
  },
): Promise<EgressLoopbackProxy> {
  const policy = cell.current
  const isLabOrigin = whenCanonicalOrigin(origin => isLabCredentialOrigin(cell.current, origin))
  const keepCookies = keepLabSecureCookies(isLabOrigin)
  const loadOverHttp = loadLabPagesOverHttp(isLabOrigin)
  const shared = {
    // A login inside a lab fork re-dials it there (`forkLoginEgress`).
    targetDial: CANONICAL_TARGET_DIAL,
    killSwitch: opts.killSwitch,
    tenantId: opts.tenantId,
    allowConnectPort: (port: number, hostname: string) =>
      cell.current.connectAllowed(hostname, port),
    allowOrigin: (origin: string, method: string, url: URL) =>
      cell.current.evaluateEgress({ origin, method, url }),
    // Asked again right before the dial: the policy cell may have changed while the host resolved.
    admitForward: (hop: LoopbackForwardHop) => admitAuthForward(cell, hop),
    // A lab origin whose name leads to a public address is refused: a session or typed password never leaves the lab.
    labTargetOrigin: isLabOrigin,
    ...(opts.resolveHost ? { resolveHost: opts.resolveHost } : {}),
    // A lab origin's `Secure` session cookie and its pages' scripts survive plain HTTP in every auth browser
    // (`lab-secure-cookie.ts`).
    transformResponseHeaders: (url: URL, headers: IncomingHttpHeaders) =>
      loadOverHttp(url, keepCookies(url, headers)),
    timeoutMs: opts.timeoutMs,
    ...(opts.onDenied ? { onDenied: opts.onDenied } : {}),
  }
  const lab = policy.allowLocalLab
  switch (policy.profile) {
    case 'interactive_capture':
      return await opts.egress.createLoopbackProxy({
        ...shared,
        allowLocalLab: lab,
        ...(lab ? { allowHttp: true } : {}),
        allowLocalLabOrigin: origin => cell.current.isExactAllowlisted(origin),
      })
    case 'headless_refresh':
      return await opts.egress.createLoopbackProxy({
        ...shared,
        allowLocalLab: lab,
        ...(lab ? { allowHttp: true } : {}),
        allowedOrigins: [...policy.personaOrigins, ...policy.idpOrigins],
      })
    case 'form_login': {
      const loopbackHosts = [...policy.personaOrigins].flatMap(origin => {
        const host = URL.canParse(origin) ? normalizeHostname(new URL(origin).hostname) : ''
        return host && isLoopbackLiteral(host) ? [host] : []
      })
      const labOrigins = new Set([...policy.personaOrigins].filter(isLabOrigin))
      return await opts.egress.createLoopbackProxy({
        ...shared,
        // No `allowHttp` override: the gateway admits plaintext only for the exact allowlisted loopback hosts
        // (the JSON-login loopback grant) and, on a local-lab project, the exact lab origins the policy's
        // `evaluateEgress` admits; every other `http:` origin stays refused.
        allowLocalLab: labOrigins.size > 0,
        allowLocalLabOrigin: origin => labOrigins.has(origin),
        ...(loopbackHosts.length > 0
          ? { allowedLoopbackOnlyHosts: [...new Set(loopbackHosts)] }
          : {}),
        // Every connection to a faked vendor host (redirect hops included) goes to the lab vendor relay, never DNS.
        virtualUpstreams: opts.labVendorUpstreams,
      })
    }
    case 'credential_fetch':
      throw new Error(
        'credential_fetch policies dial through egressFetch; they never open a loopback proxy.',
      )
    default:
      return assertNever(policy.profile)
  }
}
