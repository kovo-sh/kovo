// Neon for a Kovo lab, on the lab's own Postgres, so that an app runs without an account at Neon:
//   Neon Auth   for an app with `@neon/auth`: Better Auth, which is what Neon runs, with Neon's settings (`auth.mjs`). Only with an
//               `origin` in the settings, and only then does it need its key in `KOVO_NEON_AUTH_SECRET`
//   the driver  for an app with `@neondatabase/serverless`: queries over HTTPS (`sql-over-http.mjs`) and a WebSocket (`socket.mjs`)
//   port 5432   for every other client of Postgres (`postgres-port.mjs`)
// Start: `node server.mjs <settings.json>` (`settings.mjs`). It listens once the database takes its login and the tables and the
// accounts of the settings are there, so an answer of `/health` says that the lab can use it. The log has one line for each answer of
// Neon Auth, by the number that is also in its `x-neon-ret-request-id`, and for each other call that did not work: method, path and
// status, never a query, a key, a password, a cookie, a code or a link.
import { readFileSync } from 'node:fs'
import https from 'node:https'
import { setTimeout as sleep } from 'node:timers/promises'
import { getMigrations } from 'better-auth/db/migration'
import { toNodeHandler } from 'better-auth/node'
import pg from 'pg'
import { makeAccounts } from './accounts.mjs'
import { BASE_PATH, createLabAuth } from './auth.mjs'
import { createMail } from './mail.mjs'
import { postgresPort } from './postgres-port.mjs'
import { DATABASE_HOST, readSettings, SQL_HOST } from './settings.mjs'
import { databaseSockets } from './socket.mjs'
import { answerSql, connectionShortage } from './sql-over-http.mjs'

const SECRET_VARIABLE = 'KOVO_NEON_AUTH_SECRET'

const log = (/** @type {string} */ line) => console.log(`lab-neon ${line}`)
/** What failed, without its message: that can quote what somebody sent. @param {any} error */
const kindOf = error => [error?.name ?? typeof error, error?.code].filter(Boolean).join(' ')

/** The path as the log has it. What follows `/reset-password/` in a link of Better Auth is a token. @param {string} url */
const pathOf = url => url.split('?')[0].replace(/(\/reset-password\/).+/, '$1...')

/** The name the request asks, without a port. @param {import('node:http').IncomingMessage} req */
const hostOf = req => String(req.headers.host).split(':')[0].toLowerCase()

/** What a Postgres says that is not ready yet, though its health check may have passed: nobody listens, or it is starting up. */
const NOT_YET = ['ECONNREFUSED', '57P03']

/** For as long as the lab gives this service to start. @param {pg.Pool} pool @param {import('./settings.mjs').Address} address */
async function waitForDatabase(pool, { host, port }) {
  for (let isFirst = true; ; isFirst = false) {
    try {
      return void (await pool.query('select 1'))
    } catch (error) {
      if (!NOT_YET.includes(error?.code)) throw error
      if (isFirst) log(`waits for the database at ${host}:${port}, which takes no connection`)
      await sleep(250)
    }
  }
}

/** @param {import('./settings.mjs').AuthSettings} settings @param {string} secret @param {pg.Pool} pool */
async function startAuth(settings, secret, pool) {
  const auth = createLabAuth({
    settings,
    secret,
    pool,
    mail: createMail({ smtp: settings.smtp, onFailure: error => log(`a mail was not sent: ${kindOf(error)}`) }),
    onFailure: error => log(`failed: ${kindOf(error)}`),
  })
  const { runMigrations } = await getMigrations(auth.options)
  await runMigrations()
  await makeAccounts(auth, settings)
  return toNodeHandler(auth)
}

async function start() {
  if (process.argv.length !== 3) throw new Error('usage: node server.mjs <settings.json>')
  const settings = readSettings(process.argv[2])
  const secret = process.env[SECRET_VARIABLE] ?? ''
  if (settings.origin !== null && secret === '') throw new Error(`${SECRET_VARIABLE} is not set`)

  const { database } = settings
  const pool = new pg.Pool(database)
  // Without a listener a connection that breaks while nobody uses it would end the process.
  pool.on('error', error => log(`lost a database connection: ${kindOf(error)}`))
  await waitForDatabase(pool, database)
  const answerOfAuth = settings.origin === null ? null : await startAuth(settings, secret, pool)
  const shortage = connectionShortage(log)
  const sockets = databaseSockets(database, log, shortage)

  let count = 0
  const { host, port, certFile, keyFile } = settings.listen
  const certificate = { cert: readFileSync(certFile), key: readFileSync(keyFile) }
  const ordinary = postgresPort(database, certificate, log)
  const server = https.createServer(certificate, (req, res) => {
    const id = `kovo-lab-${++count}`
    const path = pathOf(String(req.url))
    const isQuery = hostOf(req) === SQL_HOST && req.method === 'POST' && path === '/sql'
    const isAuth = !isQuery && answerOfAuth !== null && path.startsWith(`${BASE_PATH}/`)
    res.setHeader('x-neon-ret-request-id', id)
    res.once('close', () => {
      const status = res.headersSent ? res.statusCode : 'none'
      if (isAuth || status !== 200) log(`request=${id} method=${req.method} path=${JSON.stringify(path)} status=${status}`)
    })
    if (path === '/health') return void res.setHeader('content-type', 'application/json').end('{"status":"ok"}')
    if (!isQuery && !isAuth) return void res.writeHead(404).end('Not Found')
    const answered = isQuery ? answerSql(req, res, { database, log, shortage }) : answerOfAuth(req, res)
    answered.catch(error => {
      log(`failed: ${kindOf(error)}`)
      if (res.headersSent) res.destroy()
      else res.writeHead(500).end()
    })
  })
  server.on('upgrade', (req, connection, head) => {
    const path = pathOf(String(req.url))
    // Without a listener a connection that breaks here would end the process.
    connection.on('error', () => {})
    if (hostOf(req) === DATABASE_HOST && path === '/v2') return sockets.take(req, connection, head)
    log(`request=kovo-lab-${++count} method=${req.method} path=${JSON.stringify(path)} status=404`)
    connection.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 0\r\n\r\n')
  })
  for (const each of [ordinary.server, server]) each.once('error', stop)
  const address = settings.origin === null ? `https://${SQL_HOST}/sql` : `${settings.origin}${BASE_PATH}`
  // Docker asks the second one whether the service is ready, so that listens last.
  ordinary.server.listen(settings.postgresPort, host, () => server.listen(port, host, () => log(`ready at ${address}`)))
  for (const signal of ['SIGINT', 'SIGTERM'])
    process.once(signal, () => {
      server.close(() => void pool.end())
      server.closeAllConnections()
      sockets.stop()
      ordinary.stop()
    })
}

/** Only the code and the message: the rest of a database error can hold a whole row. @param {any} error */
function stop(error) {
  log(`did not start: ${error instanceof Error ? [error.code, error.message].filter(Boolean).join(' ') : kindOf(error)}`)
  process.exit(1)
}

start().catch(stop)
