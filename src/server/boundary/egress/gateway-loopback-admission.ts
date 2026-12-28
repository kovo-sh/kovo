/**
 * What the loopback proxy's plain-HTTP and `CONNECT` paths share before a dial: the per-proxy runtime, the dial of a
 * fixed loopback port, and the policy's admission of the forward.
 */
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'
import type { LoopbackBind } from '../../core/ports/universe-dial.ts'
import { writeConnectError } from './gateway-loopback-answers.ts'
import type { EgressGatewayHost, LoopbackForwardHop, PinnedAddress } from './gateway-types.ts'
import type { LoopbackProxyPolicy } from './gateway.ts'

/** Per-proxy state shared by the request handlers (owned by `startLoopbackProxy`). */
export interface LoopbackProxyRuntime {
  readonly host: EgressGatewayHost
  readonly defaultState: LoopbackProxyPolicy
  authenticate(req: IncomingMessage): LoopbackProxyPolicy | null
  /**
   * Track a live socket for proxy `close()`; when `binding` (the authenticated policy state) is
   * given, also for that binding's `severAll()` / `unregister()`.
   */
  trackSocket(socket: Duplex, binding?: LoopbackProxyPolicy): void
}

export type ValidatedDial = { url: URL; hostname: string; addresses: PinnedAddress[] }

/** The fixed loopback dial of a virtual upstream or a fork's forwarder (no DNS, no caller-chosen port). */
export function fixedDialTarget(
  url: URL,
  { host }: { readonly host: LoopbackBind },
): ValidatedDial {
  const family = host === '::1' ? 6 : 4
  return { url, hostname: url.hostname, addresses: [{ address: host, family }] }
}

/**
 * Whether `hop` may dial now: the policy admitted it and its client is still there. A refused tunnel is answered `403`,
 * as every other denied CONNECT is; a refused request severs the client, so no status reads as the target's.
 */
export async function forwardAdmitted(
  state: LoopbackProxyPolicy,
  hop: LoopbackForwardHop,
  dial: ValidatedDial,
  client: Duplex,
): Promise<boolean> {
  try {
    await state.admitForward(hop)
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err)
    const { href: url, origin } = dial.url
    if (hop.kind === 'tunnel') writeConnectError(client, 403, 'Forbidden', 'scope_denied')
    else client.destroy()
    state.onDenied?.({ url, origin, code: 'scope_denied', reason })
    return false
  }
  return !client.destroyed
}
