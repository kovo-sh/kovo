// The WebSocket of Neon's database driver (`Pool` and `Client`, `drizzle-orm/neon-serverless`, Prisma's adapter): Postgres' own
// protocol, with one difference. The driver sends the password in clear right behind its first message, and the first query behind
// that, before anybody asked (`neondatabase/serverless` f5efb67, `src/client.ts`, `pipelineConnect`). Postgres takes no such
// password. So the front asks for it as Neon does, logs in to the lab's own Postgres with it, and from there on passes bytes on in
// both directions. A closed side closes the other. Nothing but that Postgres is ever dialled.
import { once } from 'node:events'
import net from 'node:net'
import { postgresMd5PasswordHash } from 'pg/lib/crypto/utils.js'
import sasl from 'pg/lib/crypto/sasl.js'
import { createWebSocketStream, WebSocketServer } from 'ws'
import { Refused } from './sql-over-http.mjs'

/**
 * @typedef {import('./settings.mjs').Database} Database
 * @typedef {import('node:stream').Duplex} Duplex
 * @typedef {{ type: string, body: Buffer, bytes: Buffer }} Message `bytes`: all of it, as it came
 */

// Postgres' document, "Message Formats": how a connection begins, and the kinds of an `R` message.
const PROTOCOL_3 = 3
const ENCRYPTION_REQUESTS = [80877103, 80877104]
const LOGIN = { taken: 0, clear: 3, md5: 5, sasl: 10, saslContinue: 11, saslFinal: 12 }

const int32 = (/** @type {number} */ value) => {
  const bytes = Buffer.alloc(4)
  bytes.writeInt32BE(value)
  return bytes
}
const cString = (/** @type {string} */ text) => Buffer.from(`${text}\0`)
/** @param {string} type @param {Buffer[]} parts */
function packet(type, ...parts) {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from(type), int32(body.length + 4), body])
}
/** @param {string} code of Postgres @param {string} message */
const fatal = (code, message) =>
  packet('E', ...['SFATAL', 'VFATAL', `C${code}`, `M${message}`].map(cString), Buffer.from([0]))

/** @param {Duplex} stream @param {number} count @param {AbortSignal} gone @returns {Promise<Buffer>} */
async function take(stream, count, gone) {
  if (count === 0) return Buffer.alloc(0)
  for (;;) {
    gone.throwIfAborted()
    const bytes = stream.read(count)
    if (bytes?.length === count) return bytes
    // At its end a stream gives what it has.
    if (bytes !== null) throw new Error('the connection ended within a message')
    await once(stream, 'readable', { signal: gone })
  }
}

/** @param {Duplex} stream @param {AbortSignal} gone @returns {Promise<Message>} */
async function takeMessage(stream, gone) {
  const head = await take(stream, 5, gone)
  const length = head.readInt32BE(1) - 4
  if (length < 0) throw new Refused("a message that is not of Postgres' protocol")
  const body = await take(stream, length, gone)
  return { type: String.fromCharCode(head[0]), body, bytes: Buffer.concat([head, body]) }
}

/**
 * The driver's first message, and the password.
 * @param {Duplex} client @param {Database} database @param {AbortSignal} gone
 */
async function askLogin(client, database, gone) {
  for (;;) {
    const head = await take(client, 4, gone)
    if (head.readInt32BE() < 8) throw new Refused("a first message that is not of Postgres' protocol")
    const body = await take(client, head.readInt32BE() - 4, gone)
    if (ENCRYPTION_REQUESTS.includes(body.readInt32BE())) {
      // The WebSocket is encrypted already.
      client.write('N')
      continue
    }
    if (body.readInt16BE() !== PROTOCOL_3) throw new Refused('a first message that does not start a session')
    const words = body.toString('utf8', 4).split('\0')
    const valueOf = (/** @type {string} */ name) => words.find((_, at) => at % 2 === 1 && words[at - 1] === name)
    if (valueOf('database') !== database.database)
      throw new Refused('the lab has one database, the one in `neon.database` of .kovo/lab.json')
    client.write(packet('R', int32(LOGIN.clear)))
    const answer = await takeMessage(client, gone)
    if (answer.type !== 'p') throw new Refused('a login without a password')
    const password = answer.body.toString('utf8', 0, answer.body.length - 1)
    if (password === '') throw new Refused('a login without a password')
    return { start: Buffer.concat([head, body]), user: valueOf('user') ?? '', password }
  }
}

/**
 * Logs in to the lab's Postgres. The client gets what that says from there on, a refusal too. Postgres can still refuse once it has
 * taken the password, so a login ends with its `Z`, "ready for a query".
 * @param {Duplex} client @param {net.Socket} db @param {Awaited<ReturnType<typeof askLogin>>} login @param {AbortSignal} gone
 * @returns {Promise<{ kind: 'in' } | { kind: 'refused', code: string | undefined }>} `code`: Postgres' own
 */
async function logIn(client, db, { start, user, password }, gone) {
  db.write(start)
  /** @type {any} */
  let session
  for (;;) {
    const { type, body, bytes } = await takeMessage(db, gone)
    if (type !== 'R') {
      client.write(bytes)
      if (type === 'Z') return { kind: 'in' }
      if (type === 'E') return { kind: 'refused', code: body.toString().split('\0').find(field => field.startsWith('C'))?.slice(1) }
      continue
    }
    const data = body.subarray(4)
    switch (body.readInt32BE()) {
      case LOGIN.taken:
        client.write(bytes)
        break
      case LOGIN.clear:
        db.write(packet('p', cString(password)))
        break
      case LOGIN.md5:
        db.write(packet('p', cString(await postgresMd5PasswordHash(user, password, data))))
        break
      case LOGIN.sasl:
        session = sasl.startSession(data.toString().split('\0'))
        db.write(packet('p', cString(session.mechanism), int32(Buffer.byteLength(session.response)), Buffer.from(session.response)))
        break
      case LOGIN.saslContinue:
        await sasl.continueSession(session, password, data.toString())
        db.write(packet('p', Buffer.from(session.response)))
        break
      case LOGIN.saslFinal:
        sasl.finalizeSession(session, data.toString())
        break
      default:
        throw new Refused("the lab's database asks for a login other than a password")
    }
  }
}

/** @param {Database} database @param {(line: string) => void} log @param {import('./sql-over-http.mjs').Shortage} shortage */
export function databaseSockets(database, log, shortage) {
  // `maxPayload` 0: no limit of its own, for Neon names none.
  const sockets = new WebSocketServer({ noServer: true, maxPayload: 0 })
  const stopping = new AbortController()

  /** @param {import('ws').WebSocket} socket */
  async function serve(socket) {
    const client = createWebSocketStream(socket)
    /** @type {net.Socket | undefined} */
    let db
    // A side that breaks tells no other that it has ended.
    client.on('error', () => db?.destroy())
    const either = new AbortController()
    const gone = AbortSignal.any([either.signal, stopping.signal])
    socket.once('close', () => either.abort())
    try {
      const login = await askLogin(client, database, gone)
      const began = shortage.now()
      db = net.connect({ host: database.host, port: database.port, noDelay: true })
      db.on('error', () => {})
      db.once('close', () => either.abort())
      await once(db, 'connect', { signal: gone })
      const answer = await logIn(client, db, login, gone)
      if (answer.kind === 'refused') {
        if (!shortage.refused(answer.code, began)) log(`the database refused a connection: ${answer.code}`)
        return
      }
      db.once('close', shortage.ended)
      // What one side has said before its end still reaches the other.
      client.pipe(db).pipe(client)
      if (!db.closed) await once(db, 'close', { signal: stopping.signal })
    } catch (error) {
      if (error instanceof Refused) {
        log(`refused a database connection: ${error.message}`)
        client.write(fatal('08004', `Kovo refused this connection: ${error.message}`))
      } else if (error?.name !== 'AbortError') {
        log(`a database connection failed: ${error?.code ?? error?.name}`)
        client.write(fatal('08006', "the lab's database could not be asked"))
      }
    } finally {
      db?.destroy()
      client.end()
    }
  }

  return {
    /** @param {import('node:http').IncomingMessage} req @param {Duplex} connection @param {Buffer} head */
    take: (req, connection, head) => sockets.handleUpgrade(req, connection, head, socket => void serve(socket)),
    stop() {
      stopping.abort()
      for (const socket of sockets.clients) socket.terminate()
    },
  }
}
