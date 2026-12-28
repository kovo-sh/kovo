/** Bind of one canary TCP listener (HTTP, TLS or raw) through the shared loopback bind retry. */
import { once } from 'node:events'
import type { Server } from 'node:net'
import { bindWithLoopbackRetry } from './loopback-bind-fault.ts'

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
