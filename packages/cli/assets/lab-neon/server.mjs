// Neon for a Kovo lab, on the lab's own Postgres, so that an app runs without an account at Neon:
//   Neon Auth   for an app with `@neon/auth`: Better Auth, which is what Neon runs, with Neon's settings (`auth.mjs`). Only with an
//               `origin` in the settings, and only then does it need its key in `KOVO_NEON_AUTH_SECRET`
//   the driver  for an app with `@neondatabase/serverless`: queries over HTTPS (`sql-over-http.mjs`) and a WebSocket (`socket.mjs`)
// Start: `node server.mjs <settings.json>` (`settings.mjs`). It listens once the database takes its login and the tables and the
// accounts of the settings are there, so an answer of `/health` says that the lab can use it. The log has one line for each answer, by
// the number that is also in its `x-neon-ret-request-id`: method, path and status, never a query, a key, a password, a cookie or a code.
import { readFileSync } from 'node:fs'
import https from 'node:https'
import { setTimeout as sleep } from 'node:timers/promises'
import { getMigrations } from 'better-auth/db/migration'
import { toNodeHandler } from 'better-auth/node'
import pg from 'pg'
import { deliver } from '../emulate-compat/resend/smtp.mjs'
import { makeAccounts } from './accounts.mjs'
import { BASE_PATH, createLabAuth } from './auth.mjs'
import { DATABASE_HOST, readSettings, SQL_HOST } from './settings.mjs'
import { databaseSockets } from './socket.mjs'
import { answerSql } from './sql-over-http.mjs'

const SECRET_VARIABLE = 'KOVO_NEON_AUTH_SECRET'
/** D production-checklist: the address Neon's own mails come from. */
const MAIL_FROM = 'auth@mail.myneon.app'
const SUBJECTS = {
  'sign-in': 'Your sign-in code',
  'email-verification': 'Verify your email',
  'forget-password': 'Reset your password',
}

const log = (/** @type {string} */ line) => console.log(`lab-neon ${line}`)
/** What failed, without its message: that can quote what somebody sent. @param {any} error */
const kindOf = error => [error?.name ?? typeof error, error?.code].filter(Boolean).join(' ')

/** @param {{ email: string, otp: string, type: string }} code */
function mailWith({ email, otp, type }) {
  const text = `Your code is ${otp}\r\n\r\nIf you did not ask for it, you can ignore this email.\r\n`
  const raw = [
    `From: ${MAIL_FROM}`,
    `To: ${email}`,
    `Subject: ${SUBJECTS[type]}`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    ...(Buffer.from(text).toString('base64').match(/.{1,76}/g) ?? []),
  ]
  return { from: MAIL_FROM, to: [email], raw: raw.join('\r\n') }
}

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
    // As at Neon the answer is the same when the mail cannot be sent (D guides/plugins/email-otp, "Limitations").
    sendCode: code => deliver(settings.smtp, [mailWith(code)]).catch(error => log(`a code was not mailed: ${kindOf(error)}`)),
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
  const sockets = databaseSockets(database, log)

  let count = 0
  const { host, port, certFile, keyFile } = settings.listen
  const server = https.createServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) }, (req, res) => {
    const id = `kovo-lab-${++count}`
    const path = pathOf(String(req.url))
    res.setHeader('x-neon-ret-request-id', id)
    res.once('close', () => {
      const status = res.headersSent ? res.statusCode : 'none'
      log(`request=${id} method=${req.method} path=${JSON.stringify(path)} status=${status}`)
    })
    if (path === '/health') return void res.setHeader('content-type', 'application/json').end('{"status":"ok"}')
    const isQuery = hostOf(req) === SQL_HOST && req.method === 'POST' && path === '/sql'
    if (!isQuery && (answerOfAuth === null || !path.startsWith(`${BASE_PATH}/`))) return void res.writeHead(404).end('Not Found')
    const answered = isQuery ? answerSql(req, res, { database, log }) : answerOfAuth(req, res)
    answered.catch(error => {
      log(`failed: ${kindOf(error)}`)
      if (res.headersSent) res.destroy()
      else res.writeHead(500).end()
    })
  })
  server.on('upgrade', (req, connection, head) => {
    const path = pathOf(String(req.url))
    const isDatabase = hostOf(req) === DATABASE_HOST && path === '/v2'
    log(`request=kovo-lab-${++count} method=${req.method} path=${JSON.stringify(path)} status=${isDatabase ? 101 : 404}`)
    // Without a listener a connection that breaks here would end the process.
    connection.on('error', () => {})
    if (isDatabase) sockets.take(req, connection, head)
    else connection.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 0\r\n\r\n')
  })
  server.once('error', stop)
  const address = settings.origin === null ? `https://${SQL_HOST}/sql` : `${settings.origin}${BASE_PATH}`
  server.listen(port, host, () => log(`ready at ${address}`))
  for (const signal of ['SIGINT', 'SIGTERM'])
    process.once(signal, () => {
      server.close(() => void pool.end())
      server.closeAllConnections()
      sockets.stop()
    })
}

/** Only the code and the message: the rest of a database error can hold a whole row. @param {any} error */
function stop(error) {
  log(`did not start: ${error instanceof Error ? [error.code, error.message].filter(Boolean).join(' ') : kindOf(error)}`)
  process.exit(1)
}

start().catch(stop)
