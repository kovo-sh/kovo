/**
 * Bounded close of a run's loopback forwarders. The one table of their live sockets lives here (each accepted
 * client, and the upstream a relay dialed for it), so every teardown path destroys them all.
 */
import type { Server as TcpServer, Socket } from 'node:net'

/**
 * Grace window for in-flight forwarder traffic during teardown. `server.close()` alone waits for
 * every client socket, so a lingering keep-alive / SSE / WebSocket client would stall teardown
 * before `docker rm --force`; after the grace the tracked sockets are destroyed, and after a second
 * grace teardown proceeds regardless (removing the proxy container severs any untracked relay).
 */
// kovo-cap: physical:LAB_TEARDOWN_LIVENESS_GUARD — bounded forwarder close before docker rm --force.
export const FORWARDER_CLOSE_GRACE_MS = 1_000

/** Live sockets per forwarder; an entry goes once its server closed and its last socket did. */
const FORWARDER_SOCKETS = new Map<TcpServer, Set<Socket>>()

export function trackForwarderSockets(server: TcpServer): void {
  if (FORWARDER_SOCKETS.has(server)) return
  const sockets = new Set<Socket>()
  FORWARDER_SOCKETS.set(server, sockets)
  server.on('connection', (socket: Socket) => trackForwarderSocket(server, socket))
  server.once('close', () => dropIfSettled(server, sockets))
}

/** Count `socket` (a client, or the upstream dialed for one) as `server`'s until it closes. */
export function trackForwarderSocket(server: TcpServer, socket: Socket): void {
  const sockets = FORWARDER_SOCKETS.get(server)
  if (sockets === undefined) return void socket.destroy() // its forwarder is already gone
  sockets.add(socket)
  socket.once('close', () => {
    sockets.delete(socket)
    dropIfSettled(server, sockets)
  })
}

function dropIfSettled(server: TcpServer, sockets: ReadonlySet<Socket>): void {
  if (!server.listening && sockets.size === 0) FORWARDER_SOCKETS.delete(server)
}

/** What this process's forwarders hold now: listeners still bound, and sockets still open. */
export function forwarderCensus(): { readonly listeners: number; readonly sockets: number } {
  let listeners = 0
  let sockets = 0
  for (const [server, held] of FORWARDER_SOCKETS) {
    if (server.listening) listeners += 1
    sockets += held.size
  }
  return { listeners, sockets }
}

export type ForwarderCloseOutcome = 'closed' | 'forced' | 'abandoned'

/**
 * Close a run's loopback forwarder within a bounded time: graceful close first, then destroy the
 * tracked sockets, then give up waiting. Never hangs teardown on a client-held socket. An upstream can outlive its
 * client (`server.close` waits for clients only), so the tracked sockets are destroyed after a graceful close too.
 */
export async function closeForwarderBounded(
  server: TcpServer,
  graceMs: number = FORWARDER_CLOSE_GRACE_MS,
): Promise<ForwarderCloseOutcome> {
  // The close callback also fires with ERR_SERVER_NOT_RUNNING for an already-closed server.
  const closed = new Promise<true>(res => server.close(() => res(true)))
  const waitGrace = async (): Promise<boolean> => {
    let timer: NodeJS.Timeout | undefined
    const expired = new Promise<false>(res => {
      timer = setTimeout(() => res(false), graceMs)
      timer.unref()
    })
    try {
      return await Promise.race([closed, expired])
    } finally {
      clearTimeout(timer)
    }
  }
  const graceful = await waitGrace()
  for (const socket of FORWARDER_SOCKETS.get(server) ?? []) socket.destroy()
  if (graceful) return 'closed'
  return (await waitGrace()) ? 'forced' : 'abandoned'
}
