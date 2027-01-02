/**
 * Kovo Pro team access at the HTTP boundary: checks the role behind every request, and serves the sign-in page a
 * signed-out browser gets instead of the app.
 */
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { SERVER_FN_PREFIX } from '../../src/server/app/rbac.ts'
import { openTeamRequest, teamRequestActor } from '../../src/server/app/rpc/pro-license-team.ts'
import type { TeamAuthOptions, TeamRequest } from '../../src/server/app/rpc/pro-license-team.ts'
import type { Store } from '../../src/server/store.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { sendSameOriginHop } from './serve-bootstrap-hop.ts'
import {
  isAllowedSecFetchSite,
  isBodyTooLargeError,
  readBoundedJsonBody,
  reject,
  sendJson,
  shouldReturnJsonAuthError,
} from './serve-http-guards.ts'

const START_PATH = '/_kovo/auth/team/start'
const POLL_PATH = '/_kovo/auth/team/poll'

interface AdmitInput {
  readonly req: IncomingMessage
  readonly res: ServerResponse
  /** `path` and `decodable` come from `readRequestPath`. */
  readonly path: URL
  readonly decodable: boolean
  readonly method: string
  readonly origin: string
  readonly store: Store
  readonly options: TeamAuthOptions
}

type Admission =
  | { readonly kind: 'handled' }
  | { readonly kind: 'admitted'; readonly request: TeamRequest }

const isSignInCall = (pathname: string): boolean =>
  pathname === START_PATH || pathname === POLL_PATH

/**
 * Whether a browser without the local session may go on to `admitTeamRequest`. A signed-in member may. Anyone else gets
 * only the sign-in page and its two calls, and only once the workspace has an admin: the first account to sign in to an
 * empty workspace becomes its admin, so that sign-in still needs the owner's local session.
 */
export function teamAdmitsWithoutLocalSession(input: Omit<AdmitInput, 'res' | 'origin'>): boolean {
  const { req, path, method, store, options } = input
  const actor = teamRequestActor({ store, options, cookieHeader: req.headers.cookie })
  switch (actor.kind) {
    case 'member':
      return true
    case 'anonymous':
      return isSignInCall(path.pathname)
        ? method === 'POST'
        : method === 'GET' && !shouldReturnJsonAuthError(path.pathname)
    case 'local_owner':
    case 'unclaimed':
      return false
    default:
      return assertNever(actor, 'Unexpected request actor')
  }
}

export async function admitTeamRequest(input: AdmitInput): Promise<Admission> {
  const { req, res, path, decodable, method, origin, store, options } = input
  // The sign-in page's own calls are the device flow, whatever their path.
  if (isSignInCall(path.pathname)) {
    await handleSignInCall(input)
    return { kind: 'handled' }
  }
  const request = openTeamRequest({
    store,
    options,
    method,
    pathname: path.pathname,
    decodable,
    origin,
    cookieHeader: req.headers.cookie,
  })
  if (request.denial === null) return { kind: 'admitted', request }

  req.resume()
  const { status, message } = request.denial
  // TanStack Start turns a plain-text error response into the message the page shows.
  if (status === 400 || path.pathname.startsWith(SERVER_FN_PREFIX)) reject(res, status, message)
  else if (status === 401 && method === 'GET' && !shouldReturnJsonAuthError(path.pathname)) {
    // Member cookies issued before they became SameSite=Lax are Strict and last 30 days. The browser withholds those on a
    // link from another site, so reload from Kovo's own origin before asking anyone to sign in.
    if (isAllowedSecFetchSite(req.headers['sec-fetch-site'], true)) sendSignInPage(res)
    else sendSameOriginHop(res, path, origin)
  } else
    sendJson(res, status, {
      error: message,
      code: status === 401 ? 'SIGN_IN_REQUIRED' : 'ROLE_FORBIDDEN',
    })
  return { kind: 'handled' }
}

async function handleSignInCall(input: AdmitInput): Promise<void> {
  const { req, res, path, decodable, method, origin, store, options } = input
  if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
  const { actor, signIn, cookies } = openTeamRequest({
    store,
    options,
    method: 'GET',
    pathname: path.pathname,
    decodable,
    origin,
    cookieHeader: req.headers.cookie,
  })
  if (actor.kind !== 'anonymous' && actor.kind !== 'unclaimed') {
    req.resume()
    return sendJson(res, 409, { error: 'This browser does not need to sign in. Reload the page.' })
  }
  try {
    const body = await readBoundedJsonBody(req)
    if (path.pathname === START_PATH) return sendJson(res, 200, await signIn.startDeviceFlow())
    if (typeof body.flowId !== 'string') return sendJson(res, 400, { error: 'flowId is required.' })
    const result = await signIn.pollDeviceFlow(body.flowId)
    if (cookies.length > 0) res.setHeader('set-cookie', [...cookies])
    // The page only needs to know that it is signed in, not the workspace's GitHub connection.
    return sendJson(res, 200, result.status === 'authorized' ? { status: 'authorized' } : result)
  } catch (error) {
    const message = error instanceof Error ? error.message : 'GitHub sign-in failed.'
    return sendJson(res, isBodyTooLargeError(error) ? 413 : 502, { error: message })
  }
}

const SIGN_IN_STYLE = `
:root{color-scheme:light dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;--bg:#fbfbfa;--card:#fff;--line:#e4e4e7;
--fg:#18181b;--muted:#71717a;--sunk:#f4f4f5;--danger:#b42318}
@media(prefers-color-scheme:dark){:root{--bg:#141416;--card:#1c1c20;--line:#2e2e34;--fg:#f4f4f5;--muted:#a1a1aa;
--sunk:#121215;--danger:#f97066}}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;min-height:100vh;display:grid;grid-template-columns:minmax(0,440px);place-content:center;padding:24px 16px;
background:var(--bg);color:var(--fg)}
main{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{margin:0 0 8px;font-size:20px}p{margin:0 0 16px;font-size:14px;line-height:1.5;color:var(--muted)}
button,a.button{display:block;width:100%;padding:10px 14px;font:inherit;font-size:14px;font-weight:600;text-align:center;
text-decoration:none;border:0;border-radius:8px;background:var(--fg);color:var(--card);cursor:pointer}
button:disabled{opacity:.6;cursor:default}
output{display:block;margin:0 0 16px;padding:12px;border-radius:8px;background:var(--sunk);text-align:center;
font:600 24px ui-monospace,Menlo,monospace;letter-spacing:.14em;user-select:all}
#status{margin:16px 0 0}#error{margin:16px 0 0;color:var(--danger)}`

const SIGN_IN_SCRIPT = `
const $ = id => document.getElementById(id)
const call = async (path, body) => {
  const res = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
  const json = await res.json()
  if (!res.ok) throw new Error(json.error)
  return json
}
const stop = message => {
  $('code').hidden = true
  $('start').hidden = $('start').disabled = false
  $('error').textContent = message
}
const poll = (flow, seconds) => setTimeout(async () => {
  let step
  try { step = await call('${POLL_PATH}', { flowId: flow.flowId }) } catch { step = { status: 'error' } }
  if (step.status === 'authorized') return location.reload()
  if (step.status === 'expired' || step.status === 'denied') return stop(step.error)
  poll(flow, step.intervalSec ?? seconds)
}, seconds * 1000)
$('start').onclick = async () => {
  $('start').disabled = true
  $('error').textContent = ''
  try {
    const flow = await call('${START_PATH}', {})
    $('user-code').textContent = flow.userCode
    $('open').href = flow.verificationUri
    $('start').hidden = true
    $('code').hidden = false
    poll(flow, flow.intervalSec)
  } catch (error) { stop(error.message) }
}`

function sendSignInPage(res: ServerResponse): void {
  const nonce = randomBytes(16).toString('base64')
  res.writeHead(401, {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy':
      `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self'; ` +
      "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  }).end(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in to Kovo</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg"><style nonce="${nonce}">${SIGN_IN_STYLE}</style></head>
<body><main><h1>Sign in to Kovo</h1>
<p>This workspace belongs to a team. Sign in with the GitHub account an admin invited.
Kovo reads your username and does not keep access to your GitHub account.</p>
<button id="start" type="button">Sign in with GitHub</button>
<div id="code" hidden><p>Enter this code on GitHub:</p><output id="user-code"></output>
<a id="open" class="button" target="_blank" rel="noopener noreferrer">Open GitHub</a>
<p id="status" role="status">Waiting for GitHub. This page continues by itself.</p></div>
<p id="error" role="alert"></p></main><script nonce="${nonce}">${SIGN_IN_SCRIPT}</script></body></html>`)
}
