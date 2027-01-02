// Queries over HTTPS, as `neon()` of Neon's database driver and `drizzle-orm/neon-http` send them: one POST for one query, or for a
// list of them in one transaction. The front hands each text to the lab's own Postgres as it is, on a connection of its own, with the
// login that came with it: Postgres alone judges the password and the query. Nothing else is ever dialled.
//
// `DR` is a file of the driver (`neondatabase/serverless` f5efb67). What it never sends is refused, for no source says what Neon does
// with it. No message and no log line repeats a query, a value or a login.
import { setTimeout as sleep } from 'node:timers/promises'
import { isObject } from '../lab-sign-in/jwt.mjs'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
import { DATABASE_HOST, readAddress } from './settings.mjs'

/**
 * @typedef {import('./settings.mjs').Database} Database
 * @typedef {{ query: string, params: (string | null)[] }} Query
 * @typedef {{ kind: 'one', login: Database, query: Query } | { kind: 'transaction', login: Database, begin: string, queries: Query[] }}
 *   Call
 * @typedef {ReturnType<typeof connectionShortage>} Shortage
 */

/** What the lab does not do. Its message is for the app's developer and the log. */
export class Refused extends Error {}

/** DR `CONFIG.md`, "isolationMode". */
const ISOLATION = {
  ReadUncommitted: 'read uncommitted',
  ReadCommitted: 'read committed',
  RepeatableRead: 'repeatable read',
  Serializable: 'serializable',
}
/** DR `src/http/error.ts`: what a `NeonDbError` has beside its message. `pg` gives them the same names. */
const ERROR_FIELDS = [
  ...['severity', 'code', 'detail', 'hint', 'position', 'internalPosition', 'internalQuery', 'where', 'schema', 'table', 'column'],
  ...['dataType', 'constraint', 'file', 'line', 'routine'],
]
/** What Postgres says when every connection it has is taken. */
const NO_CONNECTION_FREE = '53300'

/**
 * Tells the log once when the database runs out of connections, however many queries that meets. It is over when a connection has
 * ended and no query waits; a login that began before that still belongs to it.
 * @param {(line: string) => void} log
 */
export function connectionShortage(log) {
  let ended = 0
  let toldAt = -1
  let waiting = 0
  return {
    /** For `refused`: when a login begins. */
    now: () => ended,
    /** Whether the database refused a login because no connection was free. @param {string | undefined} code @param {number} began */
    refused(code, began) {
      if (code !== NO_CONNECTION_FREE) return false
      if (began > toldAt) {
        toldAt = ended
        log(
          'the database has no connection free: a query over HTTPS waits for one, and a WebSocket is refused. Start Postgres with ' +
            'more: `command: postgres -c max_connections=300`',
        )
      }
      return true
    },
    waits: () => void waiting++,
    waitsNoMore: () => void waiting--,
    /** A connection that was logged in has ended. */
    ended: () => void (waiting === 0 && ended++),
  }
}
/** The driver makes numbers and dates itself, from what Postgres wrote (DR `src/http/index.ts`, `Neon-Raw-Text-Output`). */
const AS_TEXT = { getTypeParser: () => (/** @type {string} */ text) => text }

/** @param {unknown} address of the app @param {Database} database the lab's @returns {Database} the lab's, with the login of the app */
function readLogin(address, database) {
  const given = readAddress(address)
  if (given === null) throw new Refused('a connection string needs user, password, host and database')
  if (given.host.toLowerCase() !== DATABASE_HOST) throw new Refused(`the lab's database is at ${DATABASE_HOST} and nowhere else`)
  if (given.database !== database.database) throw new Refused("the lab has one database, the one in `neon.database` of .kovo/lab.json")
  return { ...database, user: given.user, password: given.password }
}

/** The driver sends every value as text (DR `src/http/index.ts`, `prepareQuery`). @param {any} value @returns {value is Query} */
const isQuery = value =>
  isObject(value) && typeof value.query === 'string' && Array.isArray(value.params) &&
  value.params.every((/** @type {unknown} */ param) => param === null || typeof param === 'string')

/** @param {import('node:http').IncomingHttpHeaders} headers */
function beginOf(headers) {
  const level = headers['neon-batch-isolation-level']
  if (level !== undefined && !Object.hasOwn(ISOLATION, String(level))) throw new Refused('there is no such isolation level')
  const [isReadOnly, isDeferrable] = ['neon-batch-read-only', 'neon-batch-deferrable'].map(name => {
    if (![undefined, 'true', 'false'].includes(/** @type {any} */ (headers[name]))) throw new Refused(`${name} is true or false`)
    return headers[name] === 'true'
  })
  const words = ['begin', level && `isolation level ${ISOLATION[level]}`, isReadOnly && 'read only', isDeferrable && 'deferrable']
  return words.filter(Boolean).join(' ')
}

/** @param {import('node:http').IncomingHttpHeaders} headers @param {string} text the body @param {Database} database @returns {Call} */
export function readCall(headers, text, database) {
  if (headers.authorization !== undefined) throw new Refused('the lab has no `authToken`, only the user and password of its database')
  if (headers['neon-raw-text-output'] !== 'true' || headers['neon-array-mode'] !== 'true')
    throw new Refused("the lab answers with rows as arrays of texts only, as Neon's driver asks for them")
  const login = readLogin(headers['neon-connection-string'], database)
  let body
  try {
    body = JSON.parse(text)
  } catch {
    throw new Refused('the body is no JSON')
  }
  if (isQuery(body)) return { kind: 'one', login, query: body }
  if (!Array.isArray(body?.queries) || !body.queries.every(isQuery)) throw new Refused("the body is not what Neon's driver sends")
  return { kind: 'transaction', login, begin: beginOf(headers), queries: body.queries }
}

/**
 * Asks the database. Whatever ends early ends the connection, and with it the transaction.
 * @param {Call} call @param {AbortSignal} gone when nobody waits for the answer any more @param {Shortage} shortage
 */
async function ask(call, gone, shortage) {
  const { default: pg } = await import('pg')
  /** @type {import('pg').Client} */
  let client
  gone.addEventListener('abort', () => void client?.end())
  let isWaiting = false
  try {
    for (;;) {
      gone.throwIfAborted()
      const began = shortage.now()
      client = new pg.Client(call.login)
      // Without a listener a connection that breaks would end the process.
      client.on('error', () => {})
      try {
        await client.connect()
        break
      } catch (error) {
        await client.end()
        if (!shortage.refused(error?.code, began)) throw error
      }
      // At Neon such queries share connections (DR `CHANGELOG.md`, `fetchConnectionCache`), so an app may send many at once.
      if (!isWaiting) shortage.waits()
      isWaiting = true
      await sleep(250, undefined, { signal: gone })
    }
  } finally {
    if (isWaiting) shortage.waitsNoMore()
  }
  /** `extended`: one query in each text, also without values. @param {Query} query */
  const run = async ({ query, params }) => {
    const asked = { text: query, values: params, queryMode: 'extended', rowMode: 'array', types: AS_TEXT }
    const { fields, command, rowCount, rows } = await client.query(/** @type {any} */ (asked))
    return { fields, command, rowCount, rows }
  }
  try {
    if (call.kind === 'one') return await run(call.query)
    await client.query(call.begin)
    const results = []
    for (const query of call.queries) results.push(await run(query))
    await client.query('commit')
    return { results }
  } finally {
    await client.end()
    shortage.ended()
  }
}

/**
 * Answers `POST /sql`. Throws what is neither an answer of the database nor a refusal.
 * @param {import('node:http').IncomingMessage} req @param {import('node:http').ServerResponse} res
 * @param {{ database: Database, log: (line: string) => void, shortage: Shortage }} lab
 */
export async function answerSql(req, res, { database, log, shortage }) {
  const gone = new AbortController()
  res.once('close', () => gone.abort())
  const send = (/** @type {number} */ status, /** @type {object} */ body) =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  try {
    const call = readCall(req.headers, (await readMessageBody(req, null)).toString('utf8'), database)
    send(200, await ask(call, gone.signal, shortage))
  } catch (error) {
    if (gone.signal.aborted) return
    if (error instanceof Refused) {
      log(`refused a query: ${error.message}`)
      return send(400, { message: `Kovo refused this query: ${error.message}` })
    }
    // Only what Postgres said has a severity.
    if (error?.severity === undefined) throw error
    send(400, { message: error.message, ...Object.fromEntries(ERROR_FIELDS.map(name => [name, error[name]])) })
  }
}
