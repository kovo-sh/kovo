/**
 * The loopback origin a fork answers on (`layer: runtime`, `lab-fork-coordinator.ts`): the live
 * origin's own scheme and host name (a TLS certificate, a cookie or a CORS rule names them) on the fork's port.
 */

import { type LoopbackBind, loopbackBindOf } from '../../core/ports/universe-dial.ts'

export interface ForkOriginBase {
  readonly scheme: 'http' | 'https'
  /** The URL host: the live one when `bind` answers it, else `bind` itself. */
  readonly host: string
  readonly bind: LoopbackBind
}

export function forkOriginBase(liveOrigin: string): ForkOriginBase {
  const { protocol, hostname } = new URL(liveOrigin)
  const scheme = protocol === 'https:' ? 'https' : 'http'
  const bind = loopbackBindOf(hostname)
  return bind === null
    ? { scheme, host: '127.0.0.1', bind: '127.0.0.1' }
    : { scheme, host: hostname, bind }
}

export const forkOriginAt = (base: ForkOriginBase, port: number): string =>
  `${base.scheme}://${base.host}:${port}`
