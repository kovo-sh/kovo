/**
 * The loopback origin a fork answers on (`layer: runtime`, `lab-fork-router.ts` and `lab-attach-fork.ts`): the live
 * origin's own scheme and host name (a TLS certificate, a cookie or a CORS rule names them) on the fork's port.
 */

/** The loopback address a fork's port is bound on. */
export type LoopbackBind = '127.0.0.1' | '::1'

export interface ForkOriginBase {
  readonly scheme: 'http' | 'https'
  /** The URL host: the live one when `bind` answers it, else `bind` itself. */
  readonly host: string
  readonly bind: LoopbackBind
}

export function forkOriginBase(liveOrigin: string): ForkOriginBase {
  const { protocol, hostname } = new URL(liveOrigin)
  const scheme = protocol === 'https:' ? 'https' : 'http'
  if (hostname === '[::1]') return { scheme, host: hostname, bind: '::1' }
  const host = hostname === 'localhost' ? hostname : '127.0.0.1'
  return { scheme, host, bind: '127.0.0.1' }
}

export const forkOriginAt = (base: ForkOriginBase, port: number): string =>
  `${base.scheme}://${base.host}:${port}`
