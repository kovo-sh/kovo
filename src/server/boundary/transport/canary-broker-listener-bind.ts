/** What the canary broker's listeners are, how one is closed, and the bind of one TCP listener (HTTP, TLS or raw). */
import type { Socket as DgramSocket } from 'node:dgram'
import { once } from 'node:events'
import type { Server as HttpServer } from 'node:http'
import type { Server as HttpsServer } from 'node:https'
import type { Server } from 'node:net'
import type { OobRelay } from './canary-broker-relay.ts'
import type { CanaryInternalSentinelSource } from './canary-broker-types.ts'
import { bindWithLoopbackRetry } from './loopback-bind-fault.ts'

export type CallbackServer = HttpServer | HttpsServer
/** A bound HTTP(S) callback listener: its server, OS-bound address and the URL base minted into callbacks. */
export interface BoundCallbackListener {
  readonly kind: 'callback'
  readonly server: CallbackServer
  readonly address: string
  readonly port: number
  readonly baseUrl: string
}
export interface BoundDnsListener {
  readonly kind: 'dns'
  readonly socket: DgramSocket
  readonly address: string
  readonly port: number
}
/** The plain internal metadata listener, and the topology that bound it. */
export interface BoundInternalListener extends Omit<BoundCallbackListener, 'kind'> {
  readonly kind: 'internal'
  readonly source: CanaryInternalSentinelSource
}
/** The AF_UNIX relay callback listener, and the relay's attestation of its bind. `address` is the socket path. */
export interface BoundRelayListener {
  readonly kind: 'relay'
  readonly server: HttpServer
  readonly address: string
  readonly attestation: NonNullable<ReturnType<OobRelay['attestRelayListener']>>
}
export type CanaryListener =
  | BoundCallbackListener
  | BoundDnsListener
  | BoundInternalListener
  | BoundRelayListener

/** Also settles for a server whose bind failed: `close` then only reports that it never ran. */
export const closeServer = (server: Server): Promise<void> =>
  new Promise(resolve => server.close(() => resolve()))

export async function closeCanaryListener(listener: CanaryListener): Promise<void> {
  if (listener.kind === 'dns') {
    await new Promise<void>(resolve => listener.socket.close(() => resolve()))
    return
  }
  listener.server.closeAllConnections()
  await closeServer(listener.server)
}

/** The public base: `configured` is a static URL (its own `url`) or a `{port}` template, `waiting` until a port binds. */
export type PublicBase =
  | { readonly phase: 'absent' }
  | { readonly phase: 'waiting'; readonly configured: string }
  | { readonly phase: 'resolved'; readonly configured: string; readonly url: string }

/**
 * A listening server from `create` on exactly `host:port` (port 0: a free one the OS picks). Each attempt listens on a
 * fresh server and closes it when the bind is refused; a port still held after the last attempt rejects, so a requested
 * port is never swapped for another. `stop` ends the attempts and the waits between them.
 */
export function listenCanaryServer<S extends Server>(
  name: string,
  create: () => S,
  port: number,
  host: string,
  stop: AbortSignal | null,
): Promise<S> {
  const bind = async (): Promise<S> => {
    const server = create()
    try {
      server.listen(port, host)
      await once(server, 'listening')
      return server
    } catch (error) {
      await closeServer(server)
      throw error
    }
  }
  return bindWithLoopbackRetry(bind, {
    tag: 'canary',
    subject: `canary ${name} listener`,
    transient: ['EADDRINUSE', 'EADDRNOTAVAIL'],
    signal: stop,
    held: () => [],
  })
}
