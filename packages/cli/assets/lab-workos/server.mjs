// A strict stand-in for WorkOS's sign-in (AuthKit) in a Kovo lab: it answers the calls that `@workos-inc/node` and the
// `authkit-*` libraries make to sign a user in, keep the session and end it, so an app that uses them runs unchanged and without
// an account at WorkOS. What each call answers, and where that is written down, is in `tests/helpers/lab-workos-questions.mjs`.
// The other calls of an app's server, which take the lab's key alone, are in `administration.mjs`.
// The app keeps calling WorkOS's host name; the lab leads it here, with a certificate the app trusts. Nobody signs in without the
// proof of an account (`page.mjs`). Any other address answers 404.
// Start: `node server.mjs <settings.json>` (`settings.mjs`). The log names calls and answers, never a key, a password, a code, a
// token or an address of a person.
import { readFileSync, realpathSync } from 'node:fs'
import https from 'node:https'
import { fileURLToPath } from 'node:url'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
import { administration } from './administration.mjs'
import { json, SIGN_IN_PATH } from './page.mjs'
import { createSessions, Refusal } from './sessions.mjs'
import { readSettings } from './settings.mjs'
import { createSignIn } from './sign-in.mjs'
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

/**
 * Every call this service answers, by method and path; `*` stands for any one part.
 * @param {{ settings: import('./settings.mjs').Settings, now: () => number }} lab
 */
function createRoutes({ settings, now }) {
  const store = openStore(settings, now())
  const signIn = createSignIn({ settings, store, now })
  const sessions = createSessions({ settings, store, now })
  /** @type {Map<string, Route>} */
  return new Map([
    ['GET /user_management/authorize', { call: 'authorize', answer: ({ query }) => signIn.authorize(query) }],
    [`GET ${SIGN_IN_PATH}`, { call: 'sign-in page', answer: ({ query }) => signIn.answer(query, null) }],
    [`POST ${SIGN_IN_PATH}`, { call: 'sign-in', answer: ({ query, body }) => signIn.answer(query, new URLSearchParams(body)) }],
    [
      'POST /user_management/authenticate',
      { call: 'authenticate', answer: ({ body, contentType }) => json(sessions.authenticate(body, contentType)) },
    ],
    ['GET /user_management/sessions/logout', { call: 'logout', answer: ({ query }) => sessions.signOut(query) }],
    [`GET /sso/jwks/${settings.clientId}`, { call: 'public keys', answer: () => json(sessions.publicKeys()) }],
    [
      `GET /user_management/${settings.clientId}/.well-known/openid-configuration`,
      { call: 'token issuer', answer: () => json(sessions.aboutIssuer()) },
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
 * @param {{ settings: import('./settings.mjs').Settings, now?: () => number, log?: (line: string) => void }} lab
 * @returns {Promise<{ port: number, close: () => Promise<void> }>}
 */
export async function startLabWorkos({ settings, now = Date.now, log = console.log }) {
  const { host, port, certFile, keyFile } = settings.listen
  const routes = createRoutes({ settings, now })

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
    return answer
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
