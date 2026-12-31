// Port 5432 of Neon's address, where every client but Neon's own driver connects (`pg`, `postgres`, `psql`, Prisma's and Drizzle's
// migrations): each connection goes on, byte by byte, to the lab's own Postgres, which alone judges user, password and database.
// Nothing else is ever dialled, whatever a client asks for.
//
// Neon's addresses carry `sslmode=require`. A client that asks for TLS gets it here, with the lab's certificate, and what is inside goes
// on: Postgres sees a connection without TLS, so `channel_binding=require` cannot work. A client that asks for none is taken as well,
// where Neon refuses it ("connection is insecure", `neondatabase/neon` `proxy/src/pglb/handshake.rs`): `kovo guide neon` says so.
import { once } from 'node:events'
import net from 'node:net'
import tls from 'node:tls'

/** Postgres' document, "Message Formats": what a client may ask before its first message. */
const ASKS_TLS = 80877103
const ASKS_GSS = 80877104
export const ENCRYPTION_REQUESTS = [ASKS_TLS, ASKS_GSS]
/** The length and the kind, with which every connection begins. */
const BEGINNING = 8

/**
 * The next bytes, exactly as many, however they arrive. What came with them stays in the stream.
 * @param {import('node:stream').Duplex} stream @param {number} count @param {AbortSignal} gone when nothing more can come
 * @returns {Promise<Buffer>}
 */
export async function take(stream, count, gone) {
  let taken = Buffer.alloc(0)
  while (taken.length < count) {
    gone.throwIfAborted()
    // All there is, for `read(count)` leaves a part in the stream, and a stream that holds bytes is `readable` at once, again and again.
    const bytes = stream.read()
    if (bytes === null) await once(stream, 'readable', { signal: gone })
    else taken = Buffer.concat([taken, bytes])
  }
  if (taken.length > count) stream.unshift(taken.subarray(count))
  return taken.subarray(0, count)
}

/**
 * @param {import('./settings.mjs').Address} database @param {{ cert: Buffer | string, key: Buffer | string }} certificate
 * @param {(line: string) => void} log
 */
export function postgresPort(database, certificate, log) {
  const secureContext = tls.createSecureContext(certificate)
  /** @type {Set<net.Socket>} */
  const open = new Set()

  /** @param {net.Socket} socket */
  async function serve(socket) {
    /** @type {net.Socket} */
    let client = socket
    /** @type {net.Socket | undefined} */
    let db
    const left = new AbortController()
    open.add(socket)
    socket.once('close', () => {
      open.delete(socket)
      left.abort()
      // Who said all it had to say has ended its side, and that reaches the database. One that broke off takes the other with it.
      if (client.readableEnded) db?.resume()
      else db?.destroy()
    })
    // Without a listener a connection that breaks would end the process.
    socket.on('error', () => {})
    try {
      let beginning = await take(client, BEGINNING, left.signal)
      while (client === socket && ENCRYPTION_REQUESTS.includes(beginning.readInt32BE(4))) {
        const isTls = beginning.readInt32BE(4) === ASKS_TLS
        socket.write(isTls ? 'S' : 'N')
        if (isTls) {
          client = new tls.TLSSocket(socket, { isServer: true, secureContext })
          client.on('error', () => {})
        }
        beginning = await take(client, BEGINNING, left.signal)
      }
      db = net.connect({ host: database.host, port: database.port, noDelay: true })
      db.on('error', () => {})
      await once(db, 'connect', { signal: left.signal })
      client.unshift(beginning)
      client.pipe(db).pipe(client)
      await once(db, 'close')
    } catch (error) {
      if (error?.name !== 'AbortError') log(`a database connection failed: ${error?.code ?? error?.name}`)
    } finally {
      db?.destroy()
      client.end()
      // Unread bytes would hide that the other side has closed too.
      client.resume()
    }
  }

  const server = net.createServer({ noDelay: true }, socket => void serve(socket))
  return {
    server,
    stop() {
      server.close()
      for (const socket of open) socket.destroy()
    },
  }
}
