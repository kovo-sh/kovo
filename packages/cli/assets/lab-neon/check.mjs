// Proof, at every boot of the lab, that its Neon lets the right ones in and nobody else. It runs in the service's own container
// (`docker exec`, `packages/cli/src/lab-sign-in-checks.mjs`), so no password, cookie or token leaves it. Each question goes the way
// the app's do: through the lab's gate, to the host in `DATABASE_URL` or `NEON_AUTH_BASE_URL`, over the lab's certificate.
//
// The database: one query with the login of the lab's database over each of the two ways of Neon's driver and at the port of every other
// client, and the same with a wrong password. Then Neon Auth,
// when the lab has it: first what must work, for two accounts of Kovo's own and an organization of the first: else a refusal proves
// nothing. Then what must be refused. Neon has no call that deletes an account, so Kovo's go by the database, at the end, and at the
// start those that a stopped check left.
// Start: `node check.mjs <settings.json>`, with `{ gate: { host, port }, caFile, timeoutMs }` on standard input. It prints one
// `Report` (`lab-sign-in/boot-check.mjs`) as JSON.
import { createPublicKey, randomBytes, verify } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import net from 'node:net'
import { fileURLToPath } from 'node:url'
import { bootCheck, connectThroughGate, NotWorking, throughGate } from '../lab-sign-in/boot-check.mjs'
import { readJwt } from '../lab-sign-in/jwt.mjs'
import { CHECK_ACCOUNTS, CHECK_ORGANIZATION, DATABASE_HOST, POSTGRES_PORT, readSettings, SQL_HOST } from './settings.mjs'

/** The path of `BASE_PATH` in `auth.mjs`, which needs the packages. */
const BASE_PATH = '/neondb/auth'
const SESSION_COOKIE = '__Secure-neon-auth.session_token='
/** A cookie that is worth nothing gets 200 and this text (Better Auth `src/api/routes/session.ts`). */
const NO_SESSION = 'null'

/** Text, so that every way answers the same. */
const QUERY = "select 'kovo'"

/** The word an answer says no with, never more of it. @param {import('../lab-sign-in/boot-check.mjs').Reply} reply */
const codeOf = ({ text, body }) => (text === NO_SESSION ? NO_SESSION : typeof body?.code === 'string' ? body.code : null)
/** Another first character: a cookie is a token and its signature, so this one is signed no more. @param {string} cookie */
const altered = cookie => {
  const [name, value] = [cookie.slice(0, SESSION_COOKIE.length), cookie.slice(SESSION_COOKIE.length)]
  return `${name}${value[0] === 'A' ? 'B' : 'A'}${value.slice(1)}`
}

/**
 * @param {{ settings: import('./settings.mjs').AuthSettings, ask: import('../lab-sign-in/boot-check.mjs').Ask,
 *   confirm: () => Promise<void>, remove: () => Promise<void> }} lab `confirm`: makes the addresses of {@link CHECK_ACCOUNTS} confirmed
 *   ones; `remove`: takes them and {@link CHECK_ORGANIZATION} away, with all they have
 * @returns {Promise<import('../lab-sign-in/boot-check.mjs').Report>}
 */
export async function checkService({ settings, ask, confirm, remove }) {
  const { host } = new URL(settings.origin)
  const appOrigin = settings.appOrigins[0] ?? 'http://localhost:3000'
  const { must, refuses, report } = bootCheck(codeOf)

  const get = (path, cookie = '') =>
    ask({ host, method: 'GET', path: `${BASE_PATH}${path}`, headers: { cookie, origin: appOrigin }, body: '' })
  /** @param {string} path @param {object} body @param {Record<string, string>} [headers] */
  const post = (path, body, headers = { origin: appOrigin }) => {
    const type = { 'content-type': 'application/json' }
    return ask({ host, method: 'POST', path: `${BASE_PATH}${path}`, headers: { ...headers, ...type }, body: JSON.stringify(body) })
  }
  /** Whatever answers with a session gives a cookie for it. @param {string} tried @param {ReturnType<typeof post>} asked */
  const cookieOf = async (tried, asked) => {
    await must(tried, asked)
    const cookie = ((await asked).headers['set-cookie'] ?? []).find(line => line.startsWith(SESSION_COOKIE))
    if (cookie === undefined) throw new NotWorking(tried, 'got no session cookie')
    return cookie.split(';')[0]
  }

  async function askAll() {
    await remove()
    const madeUp = () => randomBytes(24).toString('base64url')
    const [email, otherEmail] = CHECK_ACCOUNTS
    const password = madeUp()
    const signIn = (given, headers, address = email) => post('/sign-in/email', { email: address, password: given }, headers)
    for (const address of CHECK_ACCOUNTS)
      await must('a new account signing up', post('/sign-up/email', { email: address, password, name: 'Kovo' }))
    if (settings.confirmAddress) {
      await refuses('a sign-in with an address that is not confirmed', signIn(password), 403, 'EMAIL_NOT_VERIFIED')
      await confirm()
    }
    const own = await cookieOf('an account signing in', signIn(password))
    const other = await cookieOf('the other account signing in', signIn(password, undefined, otherEmail))
    const session = cookie => get('/get-session', cookie)
    const mustBeOf = async (address, tried, cookie) => {
      const { user } = await must(tried, session(cookie))
      if (user?.email !== address) throw new NotWorking(tried, "is not that account's")
    }
    await mustBeOf(email, 'the session of a signed-in account', own)

    const { token } = await must('a token for a signed-in account', get('/token', own))
    const { keys } = await must('the published token keys', get('/.well-known/jwks.json'))
    const jwt = readJwt(String(token))
    const key = Array.isArray(keys) ? keys.find(({ kid }) => kid === jwt?.header.kid) : undefined
    const isSigned = jwt !== null && key?.kty === 'OKP' && jwt.header.alg === 'EdDSA' &&
      verify(null, Buffer.from(jwt.signedPart), createPublicKey({ key, format: 'jwk' }), jwt.signature)
    if (!isSigned) throw new NotWorking('the published token keys', 'do not fit the token of a signed-in account')

    const made = { name: 'Kovo', slug: CHECK_ORGANIZATION }
    const { id } = await must('an account making an organization', post('/organization/create', made, { origin: appOrigin, cookie: own }))
    const organization = cookie => get(`/organization/get-full-organization?organizationId=${encodeURIComponent(id)}`, cookie)
    const read = await must('the owner reading an organization', organization(own))
    if (read.id !== id) throw new NotWorking('the owner reading an organization', 'got another one')
    // Else a refusal of the other account may be that of an account without a session.
    await mustBeOf(otherEmail, 'the session of the other account', other)

    await refuses('an account with a wrong password', signIn(madeUp()), 401, 'INVALID_EMAIL_OR_PASSWORD')
    const invented = `${SESSION_COOKIE}${encodeURIComponent(`${madeUp()}.${randomBytes(32).toString('base64')}`)}`
    await refuses('a made-up session cookie', session(invented), 200, NO_SESSION)
    await refuses('an altered session cookie', session(altered(own)), 200, NO_SESSION)
    const elsewhere = { origin: 'https://elsewhere.kovo-lab.invalid' }
    await refuses("a sign-in from an address that is not the app's", signIn(password, elsewhere), 403, 'INVALID_ORIGIN')
    await refuses('a sign-in that does not say from where', signIn(password, {}), 403, 'MISSING_OR_NULL_ORIGIN')
    const users = get('/admin/list-users?limit=1', own)
    await refuses("an ordinary account's call as administrator", users, 403, 'YOU_ARE_NOT_ALLOWED_TO_LIST_USERS')
    const foreign = 'an account reading an organization it is not in'
    await refuses(foreign, organization(other), 403, 'USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION')
    await must('an account signing out', post('/sign-out', {}, { origin: appOrigin, cookie: own }))
    await refuses('the session of an account that signed out', session(own), 200, NO_SESSION)
  }
  return report(askAll, remove)
}

/** @typedef {(password: string) => Promise<import('../lab-sign-in/boot-check.mjs').Reply>} AskDatabase an answer as over HTTPS */

/**
 * @param {{ database: import('./settings.mjs').Database, ask: import('../lab-sign-in/boot-check.mjs').Ask,
 *   askSocket: AskDatabase, askPort: AskDatabase }} lab `askSocket`: one query over the driver's WebSocket; `askPort`: one as every
 *   other client sends it
 * @returns {Promise<import('../lab-sign-in/boot-check.mjs').Report>}
 */
export async function checkDatabase({ database, ask, askSocket, askPort }) {
  const { must, refuses, report } = bootCheck(codeOf)
  const askHttps = password => {
    const [user, secret, name] = [database.user, password, database.database].map(encodeURIComponent)
    const address = `postgresql://${user}:${secret}@${DATABASE_HOST}/${name}`
    const headers = { 'neon-connection-string': address, 'neon-raw-text-output': 'true', 'neon-array-mode': 'true' }
    return ask({ host: SQL_HOST, method: 'POST', path: '/sql', headers, body: JSON.stringify({ query: QUERY, params: [] }) })
  }
  const wrong = randomBytes(24).toString('base64url')
  const askAll = async () => {
    for (const [way, asked] of /** @type {const} */ ([
      ['HTTPS', askHttps], ['a WebSocket', askSocket], [`port ${POSTGRES_PORT}`, askPort],
    ])) {
      const { rows } = await must(`a query to the database over ${way}`, asked(database.password))
      if (rows?.[0]?.[0] !== 'kovo') throw new NotWorking(`a query to the database over ${way}`, 'got another answer')
      await refuses(`a wrong database password over ${way}`, asked(wrong), 400, '28P01')
    }
  }
  return report(askAll, async () => {})
}

/**
 * What no call of Neon does, by the database.
 * @param {import('./settings.mjs').Settings} settings @param {string} tried @param {[string, unknown[]][]} queries
 */
const byDatabase = ({ database }, tried, queries) => async () => {
  const { default: pg } = await import('pg')
  const client = new pg.Client(database)
  // Without a listener a connection that breaks would end the process.
  client.on('error', () => {})
  try {
    await client.connect()
    for (const [text, values] of queries) await client.query(text, values)
  } catch (error) {
    // Never its message, which can quote a row.
    throw new NotWorking(tried, `failed (${error?.code ?? error?.name})`, false)
  } finally {
    await client.end().catch(() => {})
  }
}

/** @typedef {import('../lab-sign-in/boot-check.mjs').Way} Way */

/**
 * One query with `pg`.
 * @param {import('pg').ClientConfig} config @param {Way} way @returns {ReturnType<AskDatabase>}
 */
async function askWithPg(config, { timeoutMs }) {
  const { default: pg } = await import('pg')
  const client = new pg.Client({ ...config, connectionTimeoutMillis: timeoutMs, query_timeout: timeoutMs })
  // Without a listener a connection that breaks would end the process.
  client.on('error', () => {})
  const answer = (status, body) => ({ status, headers: {}, text: JSON.stringify(body), body })
  try {
    await client.connect()
    const { rows } = await client.query({ text: QUERY, rowMode: 'array' })
    return answer(200, { rows })
  } catch (error) {
    // Only what Postgres said has a severity.
    return error?.severity === undefined ? answer(0, null) : answer(400, { code: error.code })
  }
}

/**
 * Over the driver's WebSocket.
 * @param {Way} way @param {import('./settings.mjs').Database} database @returns {AskDatabase}
 */
const overSocket = (way, { user, database }) => {
  const connect = connectThroughGate(way)
  return async password => {
    const { WebSocket, createWebSocketStream } = await import('ws')
    const createConnection = (_, done) => void connect(DATABASE_HOST).then(opened => done(null, opened), done)
    const socket = new WebSocket(`wss://${DATABASE_HOST}/v2`, /** @type {any} */ ({ createConnection }))
    // What `pg` asks of a stream beside that.
    const asStream = { setNoDelay() {}, connect: () => void socket.once('open', () => stream.emit('connect')) }
    const stream = Object.assign(createWebSocketStream(socket), asStream)
    try {
      return await askWithPg(/** @type {any} */ ({ user, database, password, stream }), way)
    } finally {
      socket.terminate()
    }
  }
}

/**
 * As every other client of Postgres with `sslmode=require`. The host leads the lab's own services to the gate, and this container has
 * another name server, so it goes to the gate by name.
 * @param {Way} way @param {import('./settings.mjs').Database} database @returns {AskDatabase}
 */
const atPort = (way, { user, database }) => {
  const ssl = { ca: readFileSync(way.caFile, 'utf8') }
  return async password => {
    const stream = new net.Socket()
    const toGate = { connect: port => net.Socket.prototype.connect.call(stream, port, way.gate.host) }
    const address = { host: DATABASE_HOST, port: POSTGRES_PORT, user, database, password, ssl }
    try {
      return await askWithPg({ ...address, stream: Object.assign(stream, toGate) }, way)
    } finally {
      stream.destroy()
    }
  }
}

/** @param {import('../lab-sign-in/boot-check.mjs').Report} report */
const isGood = report => report.kind === 'asked' && report.checks.every(({ result }) => result === 'refused')

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const way = JSON.parse(readFileSync(0, 'utf8'))
  const settings = readSettings(process.argv[2])
  const ask = throughGate(way)
  const { database } = settings
  const asked = await checkDatabase({ database, ask, askSocket: overSocket(way, database), askPort: atPort(way, database) })
  let report = asked
  if (isGood(asked) && settings.origin !== null) {
    const accounts = [[...CHECK_ACCOUNTS]]
    const confirm = byDatabase(settings, "the confirming of the addresses of Kovo's own accounts", [
      ['update neon_auth."user" set "emailVerified" = true where email = any($1)', accounts],
    ])
    // All that an account or an organization has goes with it.
    const remove = byDatabase(settings, "the removal of Kovo's own accounts", [
      ['delete from neon_auth.organization where slug = $1', [CHECK_ORGANIZATION]],
      ['delete from neon_auth."user" where email = any($1)', accounts],
    ])
    const auth = await checkService({ settings, ask, confirm, remove })
    report = auth.kind === 'asked' ? { kind: 'asked', checks: [...asked.checks, ...auth.checks] } : auth
  }
  console.log(JSON.stringify(report))
}
