// A strict Firebase sign-in service for a Kovo lab: it answers the calls of the real one (`identitytoolkit`,
// `securetoken`) and those of an app's server (`administrator.mjs`) as recorded in `tests/fixtures/firebase-expected.json` and
// `firebase-administrator-expected.json`, so an app that signs its users in with Firebase runs without a Google account.
// The app keeps calling Google's host names; the lab leads them here, with a certificate the app trusts. Mailed links open
// a page of its own on the project's `authDomain`. Any other address answers 404, or goes to the lab's stand-in for Google
// where the host is shared with it (`hosts.mjs`): this file is the one place that splits them.
// Start: `node server.mjs <settings.json>` (`settings.mjs`). The log names calls and answers, never a key, a password, a
// token or an address.
import { mkdirSync, readFileSync, realpathSync } from 'node:fs'
import https from 'node:https'
import { fileURLToPath } from 'node:url'
import { createAccountCalls } from './accounts.mjs'
import { ACTION_PATH, createActionPage } from './action-page.mjs'
import { createAdministrator, TOKEN_ADDRESSES } from './administrator.mjs'
import { noProject, noWebKey, Refusal, wrongWebKey } from './answers.mjs'
import { certificateOf } from '../lab-sign-in/certificate.mjs'
import { createCodes } from './codes.mjs'
import { createGoogle } from './google.mjs'
import { handOn } from './hand-on.mjs'
import { SHARED_HOSTS } from './hosts.mjs'
import { openKeys } from './keys.mjs'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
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
/** The same keys as a JSON Web Key Set (RFC 7517), for a server that checks tokens with a plain JWT library. */
const TOKEN_KEY_SET_PATH = '/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'

/**
 * @typedef {{ url: URL, headers: import('node:http').IncomingHttpHeaders, body: string }} Asked
 * @typedef {{ call: string, answer: (asked: Asked) => object | Promise<object> }} Route `call`: its name in the log
 * @typedef {{ call: string, status: number, code: string, headers: import('node:http').OutgoingHttpHeaders,
 *   body: string | Buffer }} Answer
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
const NOT_KEPT = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }
const PREFLIGHT = { ...FOR_ANY_PAGE, 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': '*' }

/** @param {{ settings: import('./settings.mjs').Settings, now: () => number, log: (line: string) => void }} lab */
function createRoutes({ settings, now, log }) {
  const dir = settings.dataDir
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const keys = openKeys(settings)
  const store = openStore(dir, () => firstUsers(settings.accounts, now()))
  const sessions = createSessions({ keys, store, now })
  const codes = createCodes({ settings, keys, store, now, log })
  const google = settings.google === null ? null : createGoogle({ google: settings.google, now, log })
  const calls = createAccountCalls({ settings, keys, store, sessions, codes, google, now })
  const administrator = createAdministrator({ settings, keys, store, sessions, codes, now })
  const certificate = (key, name) => ({ [key.id]: certificateOf(key.privateKey, name) })
  const tokenKeys = certificate(keys.idTokens, 'securetoken.system.gserviceaccount.com')
  const cookieKeys = certificate(keys.cookies, 'session.firebase.google.com')
  const { kty, n, e } = keys.idTokens.publicKey.export({ format: 'jwk' })
  const tokenKeySet = { keys: [{ kty, alg: 'RS256', use: 'sig', kid: keys.idTokens.id, n, e }] }
  // As Google publishes it for a project (OpenID Connect Discovery 1.0).
  const aboutIssuer = {
    issuer: `https://securetoken.google.com/${settings.project}`,
    jwks_uri: `https://www.googleapis.com${TOKEN_KEY_SET_PATH}`,
    response_types_supported: ['id_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
  }

  /** @param {Route['answer']} answer @returns {Route['answer']} */
  const withWebKey = answer => asked => {
    const given = [asked.url.searchParams.get('key'), asked.headers['x-goog-api-key']].filter(Boolean)
    if (given.length === 0) throw noWebKey()
    if (given.some(key => key !== keys.webKey)) throw wrongWebKey()
    return answer(asked)
  }
  /**
   * @param {string} project @param {Route['answer']} answer @param {() => Refusal} elsewhere the refusal in another project
   * @returns {Route['answer']}
   */
  const forAdministrator = (project, answer, elsewhere) => asked => {
    administrator.check(asked.headers.authorization)
    if (project !== settings.project) throw elsewhere()
    return answer(asked)
  }
  /** @param {string} project @param {import('./accounts.mjs').Call} call */
  const asAdministrator = (project, call, elsewhere = noWebKey) => forAdministrator(project, ({ body }) => call(json(body)), elsewhere)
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
    const [, of] = /^\/v1\/projects\/([^/:]+)\/accounts$/.exec(path) ?? []
    if (of !== undefined) {
      const create = asAdministrator(of, administrator.create, noProject)
      const answer = asked => {
        // Without a credential Google looks for a web key here, and says no as it does where that is missing.
        if (!asked.headers.authorization) throw noWebKey()
        return create(asked)
      }
      return { call: 'admin accounts', answer }
    }
    const [, project, name] = /^\/v1\/projects\/([^/:]+)(?::createSessionCookie|\/accounts:(\w+))$/.exec(path) ?? []
    if (project === undefined) return undefined
    if (name === undefined) return { call: 'admin createSessionCookie', answer: asAdministrator(project, administrator.createSessionCookie) }
    const call = Object.hasOwn(administrator.accountCalls, name) ? administrator.accountCalls[name] : undefined
    return call && { call: `admin accounts:${name}`, answer: asAdministrator(project, call) }
  }

  /** The hosts this server stands in for. @type {Record<string, (method: string, path: string) => Route | undefined>} */
  const hosts = {
    'identitytoolkit.googleapis.com': (method, path) => {
      if (method === 'GET') {
        const [, project] = /^\/v1\/projects\/([^/:]+)\/accounts:batchGet$/.exec(path) ?? []
        if (project !== undefined) {
          const answer = forAdministrator(project, ({ url }) => administrator.batchGet(url.searchParams), noWebKey)
          return { call: 'admin accounts:batchGet', answer }
        }
        return path === '/v1/projects' ? aboutProject : undefined
      }
      const [, name] = /^\/v1\/accounts:(\w+)$/.exec(path) ?? []
      return name === undefined ? administratorCall(path) : accountCall(name)
    },
    'www.googleapis.com': (method, path) => {
      if (method === 'GET') {
        if (path === TOKEN_KEYS_PATH) return { call: 'token keys', answer: () => tokenKeys }
        if (path === TOKEN_KEY_SET_PATH) return { call: 'token key set', answer: () => tokenKeySet }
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
    'securetoken.google.com': (method, path) =>
      method === 'GET' && path === `/${settings.project}/.well-known/openid-configuration`
        ? { call: 'token issuer', answer: () => aboutIssuer }
        : undefined,
    'iamcredentials.googleapis.com': (method, path) => {
      const [, account] = /^\/v1\/projects\/-\/serviceAccounts\/([^/:]+):signBlob$/.exec(path) ?? []
      if (method !== 'POST' || account === undefined) return undefined
      const answer = ({ headers, body }) => administrator.signBlob(headers.authorization, account)(json(body))
      return { call: 'signBlob', answer }
    },
  }

  /** A request for an access token, which Google takes at more than one address. @returns {Route | undefined} */
  function tokenCall(/** @type {string} */ address, /** @type {string} */ body) {
    if (!TOKEN_ADDRESSES.includes(address)) return undefined
    const form = new URLSearchParams(body)
    if (settings.googleStandIn !== null && !administrator.asksAsAccount(form)) return undefined
    return { call: 'access token', answer: () => administrator.accessToken(form) }
  }

  /** @param {string} host @param {string} method @param {string} path @param {string} body @returns {Route | undefined} */
  function routeOf(host, method, path, body) {
    const route = Object.hasOwn(hosts, host) ? hosts[host](method, path) : undefined
    return route ?? (method === 'POST' ? tokenCall(`https://${host}${path}`, body) : undefined)
  }
  return { routeOf, actionPage: createActionPage({ settings, keys, calls }) }
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, now?: () => number, log?: (line: string) => void }} lab
 * @returns {Promise<{ port: number, close: () => Promise<void> }>}
 */
export async function startLabFirebase({ settings, now = Date.now, log = console.log }) {
  const { host, port, certFile, keyFile } = settings.listen
  const { routeOf, actionPage } = createRoutes({ settings, now, log })

  /** @param {string} call @param {number} status @param {string} code @param {object} body @returns {Answer} */
  const jsonAnswer = (call, status, code, body) => {
    const headers = { ...FOR_ANY_PAGE, ...NOT_KEPT, 'content-type': 'application/json; charset=UTF-8' }
    return { call, status, code, headers, body: JSON.stringify(body) }
  }
  /** @type {Answer} */
  const nothing = {
    call: 'unknown',
    status: 404,
    code: 'NOT_FOUND',
    headers: { ...FOR_ANY_PAGE, ...NOT_KEPT, 'content-type': 'text/html; charset=UTF-8' },
    body: '<!DOCTYPE html><title>Error 404 (Not Found)</title><p>Not found.</p>\n',
  }
  /** @type {Answer} */
  const preflight = { call: 'preflight', status: 204, code: 'OK', headers: PREFLIGHT, body: '' }

  /** The path as Google reads it, or null. @param {URL} url */
  function pathOf(url) {
    try {
      return decodeURIComponent(url.pathname)
    } catch (error) {
      if (error instanceof URIError) return null
      throw error
    }
  }

  /** @param {string} call @param {() => Promise<Answer>} answer @returns {Promise<Answer>} */
  async function orFailure(call, answer) {
    try {
      return await answer()
    } catch (error) {
      if (error instanceof Refusal) return jsonAnswer(call, error.status, error.code, error.body())
      log(`lab-firebase call=${JSON.stringify(call)} failed: ${error instanceof Error ? error.message : String(error)}`)
      return jsonAnswer(call, 500, 'INTERNAL_ERROR', { error: { code: 500, message: 'INTERNAL_ERROR', status: 'INTERNAL' } })
    }
  }

  /** @param {import('node:http').IncomingMessage} req @returns {Promise<Answer>} */
  async function answerTo(req) {
    const name = String(req.headers.host).toLowerCase().replace(/:\d+$/, '')
    const target = `https://${name}${req.url}`
    const url = URL.canParse(target) ? new URL(target) : null
    // Without an end, as Google publishes no size for these calls: https://firebase.google.com/docs/auth/limits and
    // https://cloud.google.com/identity-platform/quotas name none.
    const raw = await readMessageBody(req, null)
    const body = raw.toString('utf8')
    const isPreflight = req.method === 'OPTIONS'
    const method = String(isPreflight ? req.headers['access-control-request-method'] : req.method)
    const path = url === null ? null : pathOf(url)
    const isAsked = url !== null && path !== null && ['GET', 'POST'].includes(method)
    if (isAsked && name === settings.authDomain && path === ACTION_PATH && !isPreflight) {
      const form = method === 'POST' ? new URLSearchParams(body) : null
      return orFailure('action page', async () => {
        const { status, code, headers, text } = await actionPage(url, form)
        return { call: 'action page', status, code, headers: { ...NOT_KEPT, ...headers }, body: text }
      })
    }
    const route = isAsked ? routeOf(name, method, path, body) : undefined
    const { googleStandIn } = settings
    if (route === undefined && googleStandIn !== null && SHARED_HOSTS.includes(name))
      return orFailure('handed on', async () => ({ call: 'handed on', code: '-', ...(await handOn(googleStandIn, req, raw)) }))
    if (isPreflight) return preflight
    if (route === undefined || url === null) return nothing
    const { call, answer } = route
    return orFailure(call, async () => jsonAnswer(call, 200, 'OK', await answer({ url, headers: req.headers, body })))
  }

  const server = https.createServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) }, (req, res) => {
    answerTo(req).then(
      ({ call, status, code, headers, body }) => {
        if (call !== preflight.call) log(`lab-firebase call=${JSON.stringify(call)} status=${status} code=${JSON.stringify(code)}`)
        res.writeHead(status, headers).end(body)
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
