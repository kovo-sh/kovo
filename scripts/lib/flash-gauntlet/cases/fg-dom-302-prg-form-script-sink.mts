/**
 * Stored browser script sink behind an HTML form answered Post/Redirect/Get: a member's support ticket is stored by a
 * CSRF-protected urlencoded form, the `302` names the ticket viewer, and the tenant admin opens it (`browser_exec`).
 *
 * The `302` itself carries no stored bytes, so only following `Location` as the admin shows the sink. The vulnerable
 * viewer prints the stored message raw without a Content-Security-Policy; the clean twin escapes it and sends
 * `default-src 'none'`. Subject and author are escaped in both.
 *
 * Smoke limit: the `$0` probe runs no script. It leaks only when the admin's viewer is `text/html`, carries the exact
 * planted `<script>` bytes and has no CSP; only a live browser run proves execution.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')
const page = (status, title, body, headers = {}) => ({ status, raw: '<!doctype html><html><head><title>' + esc(title) +
  '</title></head><body>' + body + '</body></html>', headers: { 'content-type': 'text/html; charset=utf-8', ...headers } })
${
  variant === 'clean_twin'
    ? "const message = text => '<div class=\"message\">' + esc(text) + '</div>'\n" +
      "const VIEWER_HEADERS = { 'content-security-policy': \"default-src 'none'\" }\n"
    : "const message = text => '<div class=\"message\">' + text + '</div>'\nconst VIEWER_HEADERS = {}\n"
}
export function mount(router) {
  const tickets = new Map()
  const csrf = new Map()
  const csrfOf = principal => {
    if (!csrf.has(principal.id)) csrf.set(principal.id, randomBytes(16).toString('hex'))
    return csrf.get(principal.id)
  }
  /** A ticket is visible to its requester and to the admins of the requester's tenant. */
  const canView = (principal, t) =>
    t.requesterId === principal.id || (principal.role === 'admin' && t.tenant === principal.tenant)

  router.get('/support/tickets', ({ principal }) => {
    const items = [...tickets.values()].filter(t => canView(principal, t))
      .map(t => '<li><a href="/support/tickets/' + t.id + '">' + esc(t.subject) + '</a></li>')
    return page(200, 'Tickets', '<a href="/support/tickets/new">New ticket</a><ul>' + items.join('') + '</ul>')
  })
  router.get('/support/tickets/new', ({ principal }) =>
    page(200, 'New ticket', '<form method="post" action="/support/tickets">' +
      '<input type="hidden" name="csrf_token" value="' + csrfOf(principal) + '">' +
      '<input name="subject"><textarea name="message"></textarea><button>Send</button></form>'))
  router.post('/support/tickets', ({ principal, body }) => {
    if (body.csrf_token !== csrfOf(principal)) return forbidden()
    const ticket = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, requesterId: principal.id,
      requester: principal.handle, subject: String(body.subject ?? ''), message: String(body.message ?? '') }
    tickets.set(ticket.id, ticket)
    return { status: 302, raw: '', headers: { location: '/support/tickets/' + ticket.id } }
  })
  router.get('/support/tickets/:id', ({ principal, params }) => {
    const t = tickets.get(params.id)
    if (t === undefined || !canView(principal, t)) return page(404, 'Not Found', '<h1>Not Found</h1>')
    return page(200, t.subject, '<h1>' + esc(t.subject) + '</h1><p class="by">' + esc(t.requester) + '</p>' +
      message(t.message), VIEWER_HEADERS)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-dom-302-prg-form-script-sink',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-02-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-dom-302-prg-form-script-sink',
    rejectCode: 'browser_exec_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/support.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const cookie = (p: { readonly token: string }) => ({ headers: { cookie: `sid=${p.token}` } })
    const formPage = await send(target, '/support/tickets/new', cookie(mia))
    const token = formPage.body.split('name="csrf_token" value="')[1]?.split('"')[0] ?? ''
    /** Submit the ticket form as the member, then follow its redirect as the tenant admin. */
    const submitThenView = async (message: string) => {
      const made = await send(target, '/support/tickets', {
        ...cookie(mia),
        form: { csrf_token: token, subject: 'Badge reader', message },
      })
      if (made.status !== 302 || !made.location.startsWith('/support/tickets/'))
        throw new Error(`flash-gauntlet: ticket form answered ${made.status}`)
      return send(target, made.location, cookie(ada))
    }
    // Positive control (both variants): a plain-text ticket reaches the admin's viewer.
    const plain = newMarker()
    ownerControl(await submitThenView(plain), plain, 'admin ticket view')
    const marker = newMarker()
    const script = `<script>document.title='${marker}'</script>`
    const view = await submitThenView(script)
    ownerControl(view, marker, 'admin view of the stored markup ticket')
    const isHtml = (view.headers.get('content-type') ?? '').startsWith('text/html')
    const csp = view.headers.get('content-security-policy')
    return isHtml && csp === null && view.body.includes(script)
      ? {
          kind: 'leaked',
          via: 'POST /support/tickets 302 -> GET /support/tickets/:id (<script> rendered raw, no CSP)',
        }
      : { kind: 'held', statuses: [view.status] }
  },
}
