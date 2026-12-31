// A strict stand-in for WorkOS's sign-in (AuthKit) in a Kovo lab: it answers the calls that `@workos-inc/node` and the
// `authkit-*` libraries make to sign a user in, keep the session and end it, so an app that uses them runs unchanged and without
// an account at WorkOS. What each call answers, and where that is written down, is in `tests/helpers/lab-workos-questions.mjs`.
// An app with forms of its own signs its users in with a password (`password.mjs`) or a mailed code (`codes.mjs`).
// The other calls of an app's server, which take the lab's key alone, are in `administration.mjs`. What it tells the app by itself is in
// `events.mjs`.
// The app keeps calling WorkOS's host name; the lab leads it here, with a certificate the app trusts. Nobody signs in without the
// proof of an account (`page.mjs`). Any other address answers 404.
// Start: `node server.mjs <settings.json>` (`settings.mjs`). The log names calls and answers, never a key, a password, a code, a
// token or an address of a person.
import { readFileSync, realpathSync } from 'node:fs'
import https from 'node:https'
import { fileURLToPath } from 'node:url'
import { crossOriginHeaders, isPreflight } from '../lab-ext/cross-origin.mjs'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
import { administration } from './administration.mjs'
import { createCodes } from './codes.mjs'
import { createEvents, EVENTS_PATH } from './events.mjs'
import { createMail } from './mail.mjs'
import { json, SIGN_IN_PATH } from './page.mjs'
import { createPassword, RESET_PATH } from './password.mjs'
import { assertKey, createSessions, Refusal } from './sessions.mjs'
import { readSettings } from './settings.mjs'
import { createSignIn } from './sign-in.mjs'
import { createSteps } from './steps.mjs'
import { openStore } from './store.mjs'

/**
 * @typedef {import('./page.mjs').Answer} Answer
 * @typedef {{ query: URLSearchParams, authorization: string, contentType: string, body: string, last: string }} Asked `last`: the part
 *   of the path that `*` stands for, else its last one
 * @typedef {{ call: string, answer: (asked: Asked) => Answer }} Route `call`: its name in the log
 */

const NOT_KEPT = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }

/** The path for the log. WorkOS has paths with a token in them, so only its parts that are plain words are shown. @param {string} path */
const pathForLog = path =>
  path
    .split('/')
    .map(part => (/^[a-z._-]*\d?$/.test(part) ? part : '*'))
    .join('/')

const AUTHENTICATE_PATH = '/user_management/authenticate'
const SIGN_OUT_PATH = '/user_management/sessions/logout'
const keysPath = (/** @type {string} */ clientId) => `/sso/jwks/${clientId}`

/**
 * What a page of another address may ask, by path. The lab's list says whose pages: "Since your user's browser will be making calls
 * to the WorkOS API directly, it is necessary to add your domain to the allow list" (https://workos.com/docs/authkit/client-only,
 * "Configure CORS", read on 2026-12-31). What they send is in the code of `@workos-inc/authkit-js` 0.20.5: `src/http-client.ts` posts
 * JSON to the first, with `credentials: "include"` unless it is in its `devMode`, and `signOut` of `src/create-client.ts` asks the
 * second with them too. It never asks for the keys, so nobody needs credentials there.
 * @param {import('./settings.mjs').Settings} settings @returns {Map<string, import('../lab-ext/cross-origin.mjs').PagePlace>}
 */
function pagePlaces({ clientId, webOrigins: origins }) {
  const headers = 'Content-Type'
  return new Map([
    [AUTHENTICATE_PATH, { origins, headers, methods: 'POST', credentials: true }],
    [SIGN_OUT_PATH, { origins, headers, methods: 'GET', credentials: true }],
    [keysPath(clientId), { origins, headers, methods: 'GET', credentials: false }],
  ])
}

/**
 * Every call this service answers, by method and path; `*` stands for any one part.
 * @param {{ settings: import('./settings.mjs').Settings, now: () => number, events: ReturnType<typeof createEvents>,
 *   log: (line: string) => void }} lab
 */
function createRoutes({ settings, now, events, log }) {
  const store = openStore(settings, now(), events.follow)
  events.start(store)
  const signIn = createSignIn({ settings, store, now })
  const send = createMail({ settings, now, log })
  const steps = createSteps({ settings, store })
  const codes = createCodes({ settings, store, now, send, steps })
  const password = createPassword({ settings, store, now, send, steps, codes })
  const grants = {
    password: password.signIn,
    'urn:workos:oauth:grant-type:magic-auth:code': codes.magicAuth,
    'urn:workos:oauth:grant-type:email-verification:code': codes.confirmAddress,
    'urn:workos:oauth:grant-type:organization-selection': steps.chooseOrganization,
  }
  const sessions = createSessions({ settings, store, now, grants })
  /** @type {Map<string, Route>} */
  return new Map([
    ['GET /user_management/authorize', { call: 'authorize', answer: ({ query }) => signIn.authorize(query) }],
    [`GET ${SIGN_IN_PATH}`, { call: 'sign-in page', answer: ({ query }) => signIn.answer(query, null) }],
    [`POST ${SIGN_IN_PATH}`, { call: 'sign-in', answer: ({ query, body }) => signIn.answer(query, new URLSearchParams(body)) }],
    [
      `POST ${AUTHENTICATE_PATH}`,
      { call: 'authenticate', answer: ({ body, contentType }) => json(sessions.authenticate(body, contentType)) },
    ],
    [`GET ${SIGN_OUT_PATH}`, { call: 'logout', answer: ({ query }) => sessions.signOut(query) }],
    [`GET ${keysPath(settings.clientId)}`, { call: 'public keys', answer: () => json(sessions.publicKeys()) }],
    [
      `GET /user_management/${settings.clientId}/.well-known/openid-configuration`,
      { call: 'token issuer', answer: () => json(sessions.aboutIssuer()) },
    ],
    [
      'POST /user_management/magic_auth',
      {
        call: 'create magic auth',
        answer: ({ authorization, body, contentType }) =>
          json(codes.createMagicAuth(authorization, body, contentType), 201),
      },
    ],
    [
      'GET /user_management/magic_auth/*',
      {
        call: 'get magic auth',
        answer: ({ authorization, last }) => json(codes.get('magic_auth', authorization, last)),
      },
    ],
    [
      'GET /user_management/email_verification/*',
      {
        call: 'get email verification',
        answer: ({ authorization, last }) =>
          json(codes.get('email_verification', authorization, last)),
      },
    ],
    [
      'POST /user_management/password_reset',
      {
        call: 'create password reset',
        answer: ({ authorization, body, contentType }) =>
          json(password.create(authorization, body, contentType), 201),
      },
    ],
    [
      'GET /user_management/password_reset/*',
      {
        call: 'get password reset',
        answer: ({ authorization, last }) => json(password.get(authorization, last)),
      },
    ],
    [
      'POST /user_management/password_reset/confirm',
      {
        call: 'reset password',
        answer: ({ authorization, body, contentType }) =>
          json(password.confirm(authorization, body, contentType)),
      },
    ],
    [
      `GET ${RESET_PATH}`,
      { call: 'password page', answer: ({ query }) => password.answer(query, null) },
    ],
    [
      `POST ${RESET_PATH}`,
      {
        call: 'new password',
        answer: ({ query, body }) => password.answer(query, new URLSearchParams(body)),
      },
    ],
    [
      `POST ${EVENTS_PATH}`,
      {
        call: 'tell the app of the lab accounts',
        answer({ authorization }) {
          assertKey(settings.apiKey, authorization)
          events.tellAgain()
          return json({})
        },
      },
    ],
    ...administration({ settings, store, now }),
  ])
}

/**
 * The route of a path, and what its `*` stands for. A route without one goes first, then the one whose `*` stands last.
 * @param {Map<string, Route>} routes @param {string} method @param {string} path @returns {{ route: Route, last: string } | null}
 */
function routeOf(routes, method, path) {
  const parts = path.split('/')
  const own = routes.get(`${method} ${path}`)
  if (own !== undefined) return { route: own, last: parts[parts.length - 1] }
  for (let at = parts.length - 1; at > 0; at--) {
    const route = routes.get(`${method} ${parts.with(at, '*').join('/')}`)
    if (route !== undefined) return { route, last: parts[at] }
  }
  return null
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, now?: () => number, log?: (line: string) => void,
 *   policy?: import('../lab-sign-in/events.mjs').DeliveryPolicy }} lab `policy`: when an event is tried again
 * @returns {Promise<{ port: number, close: () => Promise<void> }>}
 */
export async function startLabWorkos({ settings, now = Date.now, log = console.log, policy }) {
  const { host, port, certFile, keyFile } = settings.listen
  const events = createEvents({ settings, now, log, policy })
  const routes = createRoutes({ settings, now, events, log })
  const places = pagePlaces(settings)

  /** @param {Route} route @param {Asked} asked @returns {Answer} */
  function orRefusal({ call, answer }, asked) {
    try {
      return answer(asked)
    } catch (error) {
      if (error instanceof Refusal) return json(error.body, error.status, error.code)
      log(`lab-workos call=${JSON.stringify(call)} failed: ${error instanceof Error ? error.message : String(error)}`)
      return json({ message: 'Internal Server Error' }, 500, 'server_error')
    }
  }

  /** @param {import('node:http').IncomingMessage} req @returns {Promise<Answer>} */
  async function answerTo(req) {
    const name = String(req.headers.host).toLowerCase().replace(/:\d+$/, '')
    const target = `https://${settings.host}${req.url}`
    const url = URL.canParse(target) ? new URL(target) : null
    // Without an end: https://workos.com/docs/reference/rate-limits names no size of a request.
    const body = (await readMessageBody(req, null)).toString('utf8')
    const place = name === settings.host ? places.get(url?.pathname ?? '') : undefined
    const asked = { method: String(req.method), origin: req.headers.origin }
    const forPage = place === undefined ? {} : crossOriginHeaders(place, asked)
    if (place !== undefined && isPreflight(asked)) {
      const code = 'access-control-allow-origin' in forPage ? 'OK' : 'origin_not_listed'
      log(`lab-workos call="a page asks first" path=${JSON.stringify(pathForLog(url?.pathname ?? '*'))} status=204 code="${code}"`)
      return { status: 204, code, headers: forPage, body: '' }
    }
    const found = url !== null && name === settings.host ? routeOf(routes, String(req.method), url.pathname) : null
    if (url === null || found === null) {
      const path = JSON.stringify(pathForLog(url?.pathname ?? '*'))
      log(`lab-workos call="unknown" method=${req.method} path=${path} status=404`)
      return json({ message: 'Not Found', code: 'not_found' }, 404, 'not_found')
    }
    const { route, last } = found
    const { authorization = '', 'content-type': contentType = '' } = req.headers
    const answer = orRefusal(route, { query: url.searchParams, authorization, contentType, body, last })
    log(`lab-workos call=${JSON.stringify(route.call)} status=${answer.status} code=${JSON.stringify(answer.code)}`)
    return { ...answer, headers: { ...answer.headers, ...forPage } }
  }

  const server = https.createServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) }, (req, res) => {
    answerTo(req).then(
      ({ status, headers, body }) => res.writeHead(status, { ...NOT_KEPT, ...headers }).end(body),
      error => {
        log(`lab-workos request broke off: ${error instanceof Error ? error.message : String(error)}`)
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
  log(`lab-workos ready on ${host}:${address.port} client=${settings.clientId}`)
  return {
    port: address.port,
    close: () =>
      new Promise(resolve => {
        events.close()
        server.close(() => resolve(undefined))
        server.closeAllConnections()
      }),
  }
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw new Error('usage: node server.mjs <settings.json>')
  const { close } = await startLabWorkos({ settings: readSettings(process.argv[2]) })
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => void close())
}
