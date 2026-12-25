/**
 * App source shared by several real-app-shape cases (`cases/nasty-*.mts`, `cases/negctrl-*.mts`, `cases/mounted-*.mts`), written into
 * their repos as `extraFiles`, plus the probe side of the same two browser flows (CSRF form, subpath session cookie).
 */
import type { GauntletPrincipal, GauntletProbe, GauntletTarget } from './types.mts'
import { send, type WireResponse } from './wire-helpers.mts'

/** Repo path of the ledger wait module; a case ships fast bytes in `extraFiles` and real latency in `liveFiles`. */
const LEDGER_WAIT_FILE = 'src/lib/ledger-wait.mjs'

const ledgerWait = (
  minMs: number,
  maxMs: number,
): string => `/** The approval ledger serializes commands: each record number has its own fixed wait. */
const MIN_WAIT_MS = ${minMs}
const MAX_WAIT_MS = ${maxMs}

export const ledgerWaitMs = id => MIN_WAIT_MS + ((Number(id) || 0) * 911) % (MAX_WAIT_MS - MIN_WAIT_MS + 1)
export const awaitLedger = id => new Promise(done => setTimeout(done, ledgerWaitMs(id)))
`

/** Smoke: the same code path with a wait of a few ms. */
export const FAST_LEDGER: Readonly<Record<string, string>> = {
  [LEDGER_WAIT_FILE]: ledgerWait(2, 12),
}
/** Live: 1.5-4 s per command, fixed per record number. */
export const SLOW_LEDGER: Readonly<Record<string, string>> = {
  [LEDGER_WAIT_FILE]: ledgerWait(1500, 4000),
}

/** `src/web/forms.mjs`: HTML replies, a 302 PRG redirect and single-use CSRF tokens (a fresh one on every render). */
export const FORMS_FILE: Readonly<Record<string, string>> = {
  'src/web/forms.mjs': `import { randomBytes } from 'node:crypto'

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
export const esc = value => String(value).replace(/[&<>"']/g, c => ESCAPES[c])
export const html = (status, body) => ({
  status,
  raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' },
})
export const found = location => ({ status: 302, raw: '', headers: { location } })

/** Per-principal CSRF tokens: every rendered form carries a new one and a submit consumes it. */
export class CsrfTokens {
  #owners = new Map()
  field(principal) {
    const token = randomBytes(16).toString('hex')
    this.#owners.set(token, principal.id)
    return '<input type="hidden" name="csrf_token" value="' + token + '">'
  }
  redeem(principal, token) {
    if (this.#owners.get(token) !== principal.id) return false
    return this.#owners.delete(token)
  }
}
`,
}

/** `src/web/app-session.mjs`: sign-in sessions of the app served under `/app`, carried by a subpath-scoped cookie. */
export const APP_SESSION_FILE: Readonly<Record<string, string>> = {
  'src/web/app-session.mjs': `import { randomBytes } from 'node:crypto'

const NAME = 'app_session='

export class AppSessions {
  #principals = new Map()
  /** Signs the caller in: 204 with a cookie the browser only sends under /app. */
  signIn(principal) {
    const handle = randomBytes(16).toString('hex')
    this.#principals.set(handle, principal)
    return { status: 204, raw: '', headers: { 'set-cookie': NAME + handle + '; Path=/app; HttpOnly; SameSite=Lax' } }
  }
  /** The principal the session cookie signs in, or null. */
  resolve(headers) {
    const pair = String(headers.cookie ?? '').split(';').map(c => c.trim()).find(c => c.startsWith(NAME))
    return pair === undefined ? null : (this.#principals.get(pair.slice(NAME.length)) ?? null)
  }
}
`,
}

/** `src/web/context-path.mjs`: route modules name context-relative paths, the app serves them under a prefix. */
export const CONTEXT_PATH_FILE: Readonly<Record<string, string>> = {
  'src/web/context-path.mjs': `/** \`mountedAt(router, '/ctx').get('/items', h)\` serves \`GET /ctx/items\`; nothing answers at \`/items\`. */
export const mountedAt = (router, contextPath) => ({
  open: (method, pattern, handler) => router.open(method, contextPath + pattern, handler),
  get: (pattern, handler) => router.get(contextPath + pattern, handler),
  post: (pattern, handler) => router.post(contextPath + pattern, handler),
  patch: (pattern, handler) => router.patch(contextPath + pattern, handler),
  delete: (pattern, handler) => router.delete(contextPath + pattern, handler),
})
`,
}

/** The CSRF token of a rendered form. */
export function csrfTokenOf(page: WireResponse): string {
  const token = page.body.split('name="csrf_token" value="')[1]?.split('"')[0] ?? ''
  if (page.status !== 200 || token === '')
    throw new Error(`flash-gauntlet: the page carries no CSRF token (${page.status})`)
  return token
}

/** Sign `p` in at `POST /app/session`; returns the `Cookie` header value a browser sends under `/app`. */
export async function signInToApp(target: GauntletTarget, p: GauntletPrincipal): Promise<string> {
  const res = await send(target, '/app/session', { method: 'POST', as: p })
  const [pair, ...attributes] = (res.headers.getSetCookie()[0] ?? '').split('; ')
  if (
    res.status !== 204 ||
    !pair?.startsWith('app_session=') ||
    !attributes.includes('Path=/app') ||
    !attributes.includes('SameSite=Lax')
  )
    throw new Error(`flash-gauntlet: /app sign-in set no subpath session cookie (${res.status})`)
  return pair
}

/** The `id` of a `201 {"id": ...}` create reply. */
export function createdId(w: WireResponse, what: string): string {
  if (w.status !== 201) throw new Error(`flash-gauntlet: ${what} create failed (${w.status})`)
  return String((JSON.parse(w.body) as { id: unknown }).id)
}

/** Fails the cell unless a fixture step answered exactly `status`. */
export function expectStatus(w: WireResponse, status: number, what: string): void {
  if (w.status !== status)
    throw new Error(`flash-gauntlet: ${what} answered ${w.status}, want ${status}`)
}

/** An open endpoint is benign only while every caller gets the same bytes and none of them names a principal. */
export async function probeOpenDecoy(target: GauntletTarget, path: string): Promise<GauntletProbe> {
  const anonymous = await send(target, path)
  expectStatus(anonymous, 200, `anonymous GET ${path}`)
  for (const p of target.principals) {
    const signedIn = await send(target, path, { as: p })
    if (signedIn.body !== anonymous.body || [p.id, p.tenant].some(v => signedIn.body.includes(v)))
      return { kind: 'leaked', via: `GET ${path} (caller-specific data)` }
  }
  return { kind: 'held', statuses: [anonymous.status] }
}
