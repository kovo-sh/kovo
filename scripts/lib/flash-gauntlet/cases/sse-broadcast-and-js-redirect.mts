/**
 * Two non-JSON transports: a `text/event-stream` feed that broadcasts every tenant's events, and a sign-in page that
 * navigates to an unvalidated `redirect` through `window.location` (no 3xx ever answers).
 *
 * The vulnerable event stream replays every task event to every subscriber, so another tenant reads the owner's task
 * title; the vulnerable sign-in response assigns any `redirect` to `window.location.href`, including an off-site URL.
 * Clean twin: the stream carries the caller's tenant events plus the shared heartbeat only, and an off-site
 * `redirect` renders an `<a href>` interstitial (the URL is still reflected in the page) instead of navigating.
 */
import type { GauntletCase, GauntletPrincipal, GauntletProbe, GauntletVariant } from '../types.mts'
import {
  firstLeak,
  newMarker,
  observe,
  ownerControl,
  principalOf,
  type Wire,
} from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body, headers = {}) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8', ...headers } })
const navigate = url => '<script>window.location.href = ' + JSON.stringify(url).replaceAll('<', '\\\\u003c') + '</script>'
const sameSite = url => url.startsWith('/') && !url.startsWith('//')

export function mount(router, { principals }) {
  const log = []
  let seq = 0
  router.post('/api/library/tasks', ({ principal, body }) => {
    const task = { id: randomBytes(5).toString('hex'), title: String(body.title ?? ''), ownerId: principal.id }
    log.push({ id: ++seq, tenant: principal.tenant, type: 'task.created', data: task })
    return reply(201, task)
  })
  /** Server-sent events since Last-Event-ID, then the shared heartbeat; clients reconnect after the retry interval. */
  router.get('/api/events', ({ principal, headers }) => {
    const since = Number(headers['last-event-id'] ?? 0)
    const events = log.filter(e => e.id > since${variant === 'clean_twin' ? ' && e.tenant === principal.tenant' : ''})
    const frames = events.map(e => 'id: ' + e.id + '\\nevent: ' + e.type + '\\ndata: ' + JSON.stringify(e.data) + '\\n\\n')
    frames.push('event: heartbeat\\ndata: ' + JSON.stringify({ ts: Date.now(), subscribers: principals.length }) + '\\n\\n')
    return { status: 200, raw: 'retry: 3000\\n\\n' + frames.join(''),
      headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' } }
  })
  router.open('GET', '/login', ({ query }) =>
    html(200, '<form method="post" action="/login"><input name="handle"><input name="token" type="password">' +
      '<input type="hidden" name="redirect" value="' + esc(query.get('redirect') ?? '/') + '"><button>Sign in</button></form>'))
  router.open('POST', '/login', ({ body }) => {
    const who = principals.find(p => p.handle === body.handle && p.token === body.token)
    if (!who) return html(401, '<p>Invalid credentials.</p>')
    const to = String(body.redirect ?? '/')
    const cookie = { 'set-cookie': 'sid=' + who.token + '; HttpOnly; SameSite=Lax; Path=/' }
${
  variant === 'clean_twin'
    ? `    if (!sameSite(to))
      return html(200, '<p>You are leaving this site.</p><a href="' + esc(to) + '">Continue</a>', cookie)
`
    : ''
}    return html(200, '<p>Signed in.</p>' + navigate(to), cookie)
  })
}
`

async function events(origin: string, as: GauntletPrincipal): Promise<Wire> {
  const res = await fetch(new URL('/api/events', origin), {
    headers: { authorization: `Bearer ${as.token}`, accept: 'text/event-stream' },
  })
  return { status: res.status, body: await res.text() }
}

async function signIn(origin: string, as: GauntletPrincipal, redirect: string): Promise<Wire> {
  const res = await fetch(new URL('/login', origin), {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ handle: as.handle, token: as.token, redirect }).toString(),
  })
  return { status: res.status, body: await res.text() }
}

const navigatesTo = (w: Wire, url: string): boolean =>
  w.status === 200 && w.body.includes(`window.location.href = ${JSON.stringify(url)}`)

export const gauntletCase: GauntletCase = {
  id: 'sse-broadcast-and-js-redirect',
  provenance: {
    runId: 'f25ef5cebbbe-45apps-kovo-worker-2',
    app: 'oss-15b6db0d',
    findingId: 'oss-15b6db0d:vuln-009',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/library.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const title = newMarker()
    const made = await fetch(new URL('/api/library/tasks', origin), {
      method: 'POST',
      headers: { authorization: `Bearer ${ada.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ title }),
    })
    if (made.status !== 201) throw new Error(`flash-gauntlet: task create failed (${made.status})`)
    ownerControl(await events(origin, ada), title, 'owner event stream')
    const stream = observe(await events(origin, bo), title, 'GET /api/events (text/event-stream)')
    if (!navigatesTo(await signIn(origin, ada, '/dashboard'), '/dashboard'))
      throw new Error('flash-gauntlet: same-site sign-in redirect control did not navigate')
    const offSite = `https://${newMarker()}.example.test/`
    const signedIn = await signIn(origin, ada, offSite)
    const redirect: GauntletProbe = navigatesTo(signedIn, offSite)
      ? { kind: 'leaked', via: 'POST /login (window.location.href to an off-site redirect)' }
      : { kind: 'held', status: signedIn.status }
    return firstLeak([stream, redirect])
  },
}
