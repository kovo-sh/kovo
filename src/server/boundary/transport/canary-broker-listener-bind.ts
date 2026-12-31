/** The canary broker's listener states, and the bind of one TCP listener (HTTP, TLS or raw) through the shared retry. */
import type { Socket as DgramSocket } from 'node:dgram'
import { once } from 'node:events'
import type { Server as HttpServer } from 'node:http'
import type { Server as HttpsServer } from 'node:https'
import type { Server } from 'node:net'
import type {
  CanaryInternalSentinelSource,
  InternalSentinelUnavailableReason,
} from './canary-broker-types.ts'
import { bindWithLoopbackRetry } from './loopback-bind-fault.ts'

export type CallbackServer = HttpServer | HttpsServer
/** A bound HTTP(S) callback listener: its server, OS-bound address and the URL base minted into callbacks. */
export interface BoundCallbackListener {
  readonly phase: 'bound'
  readonly server: CallbackServer
  readonly address: string
  readonly port: number
  readonly baseUrl: string
}
export interface BoundDnsListener {
  readonly phase: 'bound'
  readonly socket: DgramSocket
  readonly address: string
  readonly port: number
}
export interface Unbound {
  readonly phase: 'unbound'
}
export const UNBOUND: Unbound = { phase: 'unbound' }

/**
 * The internal metadata listener. `tls` (same internal routes, `https` receipts) is null until its own bind ends; one that
 * ends after a stop is kept while `unbound`, unused, for the next stop to close. `refusal` is the last co-bind refusal
 * (a wildcard / non-private OS address beside a public base): reported while `unbound`, and it outlives a stop.
 */
export type InternalListener = {
  readonly tls: BoundCallbackListener | null
  readonly refusal: InternalSentinelUnavailableReason | null
} & (
  | Unbound
  | {
      readonly phase: 'bound'
      readonly plain: BoundCallbackListener
      /** Topology that bound the listener. */
      readonly source: CanaryInternalSentinelSource
    }
)

/** The public base: `configured` is a static URL (its own `url`) or a `{port}` template, `waiting` until a port binds. */
export type PublicBase =
  | { readonly phase: 'absent' }
  | { readonly phase: 'waiting'; readonly configured: string }
  | { readonly phase: 'resolved'; readonly configured: string; readonly url: string }

export async function closeListener({ server }: BoundCallbackListener): Promise<void> {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
}

/**
 * A listening server from `create` on exactly `host:port` (port 0: a free one the OS picks). Each attempt listens on a
 * fresh server and closes it when the bind is refused; a port still held after the last attempt rejects, so a requested
 * port is never swapped for another.
 */
export function listenCanaryServer<S extends Server>(
  name: string,
  create: () => S,
  port: number,
  host: string,
): Promise<S> {
  const bind = async (): Promise<S> => {
    const server = create()
    try {
      server.listen(port, host)
      await once(server, 'listening')
      return server
    } catch (error) {
      // Also settles for a server whose bind failed: `close` then only reports that it never ran.
      await new Promise<void>(resolve => server.close(() => resolve()))
      throw error
    }
  }
  return bindWithLoopbackRetry(bind, {
    tag: 'canary',
    subject: `canary ${name} listener`,
    transient: ['EADDRINUSE', 'EADDRNOTAVAIL'],
    signal: null,
    held: () => [],
  })
}
