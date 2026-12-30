// A strict Firebase sign-in service for a Kovo lab: it answers the calls of the real one (`identitytoolkit`, `securetoken`)
// as recorded in `tests/fixtures/firebase-expected.json`, so an app that signs its users in with Firebase runs without a
// Google account. The app keeps calling Google's host names; the lab leads them here, with a certificate the app trusts.
// Any other address answers 404. Start: `node server.mjs <settings.json>` (`settings.mjs`). The log names calls and
// answers, never a key, a password, a token or an address.
import { mkdirSync, readFileSync, realpathSync } from 'node:fs'
import https from 'node:https'
import { fileURLToPath } from 'node:url'
import { createAccountCalls } from './accounts.mjs'
import { createAdministrator } from './administrator.mjs'
import { noWebKey, Refusal, wrongWebKey } from './answers.mjs'
import { certificateOf } from './certificate.mjs'
import { createCodes } from './codes.mjs'
import { createGoogle } from './google.mjs'
import { openKeys } from './keys.mjs'
import { createSessions } from './sessions.mjs'
import { readSettings } from './settings.mjs'
import { openStore } from './store.mjs'
import { firstUsers } from './users.mjs'

/** The names of the calls in version 3, which the libraries up to version 8 use, and what they are called now. */
const OLD_NAMES = {
  createAuthUri: 'createAuthUri',
  deleteAccount: 'delete',
  emailLinkSignin: 'signInWithEmailLink',
  getAccountInfo: 'lookup',
  getOobConfirmationCode: 'sendOobCode',
  resetPassword: 'resetPassword',
  setAccountInfo: 'update',
  signupNewUser: 'signUp',
  verifyAssertion: 'signInWithIdp',
  verifyCustomToken: 'signInWithCustomToken',
  verifyPassword: 'signInWithPassword',
}
const OLD_PATH = '/identitytoolkit/v3/relyingparty/'
const TOKEN_KEYS_PATH = '/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'

/**
 * @typedef {{ url: URL, headers: import('node:http').IncomingHttpHeaders, body: string }} Asked
 * @typedef {{ call: string, answer: (asked: Asked) => object | Promise<object> }} Route `call`: its name in the log
 */

/** @param {string} body */
function json(body) {
  try {
    return JSON.parse(body)
  } catch {
    throw new Refusal('Invalid JSON payload received.')
  }
}

/** Google's answers are for pages of any origin; no cookie takes part in them. */
const FOR_ANY_PAGE = { 'access-control-allow-origin': '*' }
const PREFLIGHT = { ...FOR_ANY_PAGE, 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': '*' }

/** @param {{ settings: import('./settings.mjs').Settings, now: () => number, log: (line: string) => void }} lab */
function createRoutes({ settings, now, log }) {
  const dir = settings.dataDir
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const keys = openKeys({ dir, project: settings.project })
  const store = openStore(dir, () => firstUsers(settings.accounts, now()))
  const sessions = createSessions({ keys, store, now })
  const codes = createCodes({ settings, keys, store, now, log })
  const google = settings.google === null ? null : createGoogle({ google: settings.google, now, log })
  const calls = createAccountCalls({ settings, keys, store, sessions, codes, google, now })
  const administrator = createAdministrator({ settings, keys, store, sessions, codes, now })
  const certificate = (key, name) => ({ [key.id]: certificateOf(key.privateKey, name) })
  const tokenKeys = certificate(keys.idTokens, 'securetoken.system.gserviceaccount.com')
  const cookieKeys = certificate(keys.cookies, 'session.firebase.google.com')

  /** @param {Route['answer']} answer @returns {Route['answer']} */
  const withWebKey = answer => asked => {
    const given = [asked.url.searchParams.get('key'), asked.headers['x-goog-api-key']].filter(Boolean)
    if (given.length === 0) throw noWebKey()
    if (given.some(key => key !== keys.webKey)) throw wrongWebKey()
    return answer(asked)
  }
  /** @param {string} project @param {import('./accounts.mjs').Call} call @returns {Route['answer']} */
  const asAdministrator = (project, call) => asked => {
    administrator.check(asked.headers.authorization)
    if (project !== settings.project) throw noWebKey()
    return call(json(asked.body))
  }
  /** @type {Route} */
  const aboutProject = {
    call: 'projects',
    answer: withWebKey(() => ({ projectId: keys.projectNumber, authorizedDomains: settings.allowedDomains })),
  }
  /** @param {string} name @returns {Route | undefined} */
  const accountCall = name =>
    Object.hasOwn(calls, name) ? { call: `accounts:${name}`, answer: withWebKey(({ body }) => calls[name](json(body))) } : undefined

  /** @param {string} path @returns {Route | undefined} */
  function administratorCall(path) {
    const [, project, name] = /^\/v1\/projects\/([^/:]+)(?::createSessionCookie|\/accounts:(\w+))$/.exec(path) ?? []
    if (project === undefined) return undefined
    if (name === undefined) return { call: 'admin createSessionCookie', answer: asAdministrator(project, administrator.createSessionCookie) }
    const call = Object.hasOwn(administrator.accountCalls, name) ? administrator.accountCalls[name] : undefined
    return call && { call: `admin accounts:${name}`, answer: asAdministrator(project, call) }
  }

  /** The hosts this server stands in for. @type {Record<string, (method: string, path: string) => Route | undefined>} */
  const hosts = {
    'identitytoolkit.googleapis.com': (method, path) => {
      if (method === 'GET') return path === '/v1/projects' ? aboutProject : undefined
      const [, name] = /^\/v1\/accounts:(\w+)$/.exec(path) ?? []
      return name === undefined ? administratorCall(path) : accountCall(name)
    },
    'www.googleapis.com': (method, path) => {
      if (method === 'GET') {
        if (path === TOKEN_KEYS_PATH) return { call: 'token keys', answer: () => tokenKeys }
        if (path === `${OLD_PATH}publicKeys`) return { call: 'cookie keys', answer: () => cookieKeys }
        return path === `${OLD_PATH}getProjectConfig` ? aboutProject : undefined
      }
      const oldName = path.startsWith(OLD_PATH) ? path.slice(OLD_PATH.length) : ''
      return Object.hasOwn(OLD_NAMES, oldName) ? accountCall(OLD_NAMES[oldName]) : undefined
    },
    'securetoken.googleapis.com': (method, path) =>
      method === 'POST' && path === '/v1/token'
        ? { call: 'token', answer: withWebKey(({ body }) => sessions.renew(new URLSearchParams(body))) }
        : undefined,
    'oauth2.googleapis.com': (method, path) =>
      method === 'POST' && path === '/token'
        ? { call: 'access token', answer: ({ body }) => administrator.accessToken(new URLSearchParams(body)) }
        : undefined,
  }
  return hosts
}

/** @param {import('node:http').IncomingMessage} req */
async function readBody(req) {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, now?: () => number, log?: (line: string) => void }} lab
 * @returns {Promise<{ port: number, close: () => Promise<void> }>}
 */
export async function startLabFirebase({ settings, now = Date.now, log = console.log }) {
  const { host, port, certFile, keyFile } = settings.listen
  const hosts = createRoutes({ settings, now, log })

  /** @param {import('node:http').IncomingMessage} req @returns {Promise<{ call: string, status: number, body: object | null, code: string }>} */
  async function answerTo(req) {
    const name = String(req.headers.host).toLowerCase().replace(/:\d+$/, '')
    const target = `https://${name}${req.url}`
    const url = URL.canParse(target) ? new URL(target) : null
    let route
    try {
      if (url !== null && Object.hasOwn(hosts, name) && (req.method === 'GET' || req.method === 'POST'))
        route = hosts[name](req.method, decodeURIComponent(url.pathname))
    } catch (error) {
      if (!(error instanceof URIError)) throw error
    }
    const body = await readBody(req)
    if (url === null || route === undefined) return { call: 'unknown', status: 404, body: null, code: 'NOT_FOUND' }
    try {
      return { call: route.call, status: 200, body: await route.answer({ url, headers: req.headers, body }), code: 'OK' }
    } catch (error) {
      if (error instanceof Refusal) return { call: route.call, status: error.status, body: error.body(), code: error.code }
      log(`lab-firebase call=${JSON.stringify(route.call)} failed: ${error instanceof Error ? error.message : String(error)}`)
      return { call: route.call, status: 500, body: { error: { code: 500, message: 'INTERNAL_ERROR', status: 'INTERNAL' } }, code: 'INTERNAL_ERROR' }
    }
  }

  const server = https.createServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) }, (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, PREFLIGHT).end()
      return
    }
    answerTo(req).then(
      ({ call, status, body, code }) => {
        log(`lab-firebase call=${JSON.stringify(call)} status=${status} code=${JSON.stringify(code)}`)
        const type = body === null ? 'text/html; charset=UTF-8' : 'application/json; charset=UTF-8'
        res.writeHead(status, { ...FOR_ANY_PAGE, 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' })
        res.end(body === null ? '<!DOCTYPE html><title>Error 404 (Not Found)</title><p>Not found.</p>\n' : JSON.stringify(body))
      },
      error => {
        log(`lab-firebase request broke off: ${error instanceof Error ? error.message : String(error)}`)
        res.destroy()
      },
    )
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => {
      server.off('error', reject)
      resolve(undefined)
    })
  })
  const address = /** @type {import('node:net').AddressInfo} */ (server.address())
  log(`lab-firebase ready on ${host}:${address.port} project=${settings.project}`)
  return {
    port: address.port,
    close: () =>
      new Promise(resolve => {
        server.close(() => resolve(undefined))
        server.closeAllConnections()
      }),
  }
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw new Error('usage: node server.mjs <settings.json>')
  const { close } = await startLabFirebase({ settings: readSettings(process.argv[2]) })
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => void close())
}
