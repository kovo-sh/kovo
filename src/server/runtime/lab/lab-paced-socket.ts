/**
 * Backpressured replies for the lab's host-side line-protocol servers (the `kovo-net-sinkhole` SMTP / DNS streams and
 * the mock SMTP inbox, `lab-external-host.ts`). A peer that pipelines commands without reading the replies used to grow
 * the socket's user-space write queue without bound; here a write the kernel buffer refuses stops reading the peer
 * until the queue drains, so the queue holds at most the replies of the one chunk already read.
 */
import type { Socket } from 'node:net'

/** Sockets whose reading is paused until their write queue drains. */
const awaitingDrain = new WeakSet<Socket>()

/** Write `chunk`; when `socket.write` signals backpressure, pause reading the peer until `drain`. */
export function writePaced(socket: Socket, chunk: string | Uint8Array): void {
  if (socket.write(chunk) || socket.destroyed || awaitingDrain.has(socket)) return
  awaitingDrain.add(socket)
  socket.pause()
  socket.once('drain', () => {
    awaitingDrain.delete(socket)
    socket.resume()
  })
}
