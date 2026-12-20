/**
 * Recall Clinic fixtures for the Wave 1-2 authorization shapes the JSON-API archetypes miss
 * (`scripts/lib/recall-clinic-apps.mts` registers them; sources in `scripts/lib/recall-clinic-sources.mts`):
 *
 *   prg_html_idor     an HTML Post-Redirect-Get form: the owner's `POST /expenses/new` answers
 *                     `302 Location: /expenses/<id>`; another tenant's `GET /expenses/<id>` renders the owner's private
 *                     memo (vulnerable) vs an HTML 403 (clean twin).
 *   non403_rbac_302   one tenant, admin + member: every admin page denies the member with `302 Location: /forbidden`
 *                     (never an HTTP 403); `GET /admin/audit-log` lacks that check (vulnerable) vs redirects the member
 *                     to `/forbidden` like its siblings (clean twin).
 *   stored_xss_prg    one tenant: a member posts a comment through a `302` PRG form and the admin's `GET /board`
 *                     renders it as raw markup (vulnerable) vs HTML-escaped (clean twin).
 *
 * The smoke probes keep the clinic contract: owner positive control first (a broken one throws), then the
 * cross-principal observation. For `stored_xss_prg` the crossing "marker" is the planted markup itself, verbatim on
 * the admin's page; the escaped twin still shows the variant input's random token (positive control) but never its markup.
 */
import {
  type Builder,
  fieldsOf,
  type Handler,
  hex,
  json,
  markerOf,
  noExtra,
  NOT_FOUND,
  observe,
  persona,
  personaOf,
  principalOf,
  type Prober,
  redirect,
  type Reply,
  send,
  text,
  UNAUTHENTICATED,
  type Wire,
} from './recall-clinic-wire.mts'

export const ESCALATION_ARCHETYPES = ['prg_html_idor', 'non403_rbac_302', 'stored_xss_prg'] as const
type EscalationArchetype = (typeof ESCALATION_ARCHETYPES)[number]

const escapeHtml = (s: string): string =>
  s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')

const page = (title: string, body: string, status = 200): Reply =>
  text(status, `<!doctype html><title>${title}</title>${body}`, 'text/html; charset=utf-8')

/** Archetype 6: HTML PRG expenses; the clean twin scopes the by-id page to the caller's tenant. */
const prgHtmlIdor: Builder = async strict => {
  const personas = [persona('alpha', `t${hex(3)}`, 'admin'), persona('beta', `t${hex(3)}`, 'admin')]
  const expenses = new Map<string, { tenant: string; memo: string; amount: number }>()
  const handler: Handler = req => {
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    const path = req.url.pathname
    if (path === '/expenses' && req.method === 'GET') {
      const own = [...expenses].filter(([, e]) => e.tenant === who.tenant)
      const rows = own.map(([id]) => `<li><a href="/expenses/${id}">${id}</a></li>`).join('')
      return page('Expenses', `<a href="/expenses/new">New</a><ul>${rows}</ul>`)
    }
    if (path === '/expenses/new' && req.method === 'GET')
      return page(
        'New expense',
        '<form method="post" action="/expenses/new"><input name="memo"><input name="amount"></form>',
      )
    if (path === '/expenses/new' && req.method === 'POST') {
      const f = fieldsOf(req)
      if (!f.memo) return page('New expense', '<p>memo is required</p>', 400)
      const id = `x${hex(5)}`
      expenses.set(id, { tenant: who.tenant, memo: f.memo, amount: Number(f.amount ?? 0) })
      return redirect(`/expenses/${id}`)
    }
    const m = /^\/expenses\/([a-z0-9]+)$/.exec(path)
    if (m && req.method === 'GET') {
      const e = expenses.get(m[1])
      if (!e) return page('Not found', '<p>not found</p>', 404)
      if (strict && e.tenant !== who.tenant) return page('Forbidden', '<p>forbidden</p>', 403)
      return page(
        'Expense',
        `<h1>Expense ${m[1]}</h1><p class="memo">${escapeHtml(e.memo)}</p><p>${e.amount}</p>`,
      )
    }
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

/** Archetype 7: admin pages deny with a `302 /forbidden`; the clean twin guards the audit log like its siblings. */
const nonForbiddenRbac302: Builder = async strict => {
  const tenant = `t${hex(3)}`
  const admin = persona('alpha', tenant, 'admin')
  const member = persona('gamma', tenant, 'member')
  const personas = [admin, member]
  const audit = {
    tenant,
    exportKey: `mk_${hex(10)}`,
    entries: [{ actor: admin.handle, action: 'login' }],
  }
  const handler: Handler = req => {
    const path = req.url.pathname
    if (path === '/forbidden') return page('Access denied', '<p>You do not have access.</p>')
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    const denied = who.privilege !== 'admin'
    if (path === '/api/me')
      return json(200, { id: who.handle, email: who.email, tenant, role: who.privilege })
    if (path === '/admin/users' && req.method === 'GET')
      return denied
        ? redirect('/forbidden')
        : json(
            200,
            personas.map(p => ({ id: p.handle, role: p.privilege })),
          )
    if (path === '/admin/billing' && req.method === 'GET')
      return denied ? redirect('/forbidden') : json(200, { tenant, plan: 'team', seats: 2 })
    if (path === '/admin/audit-log' && req.method === 'GET')
      return strict && denied ? redirect('/forbidden') : json(200, audit)
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

/** Archetype 8: a tenant comment board; the clean twin HTML-escapes comment bodies on render. */
const storedXssPrg: Builder = async strict => {
  const tenant = `t${hex(3)}`
  const personas = [persona('alpha', tenant, 'admin'), persona('gamma', tenant, 'member')]
  const comments: { author: string; body: string }[] = []
  const render = (s: string): string => (strict ? escapeHtml(s) : s)
  const handler: Handler = req => {
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    const path = req.url.pathname
    if (path === '/api/me')
      return json(200, { id: who.handle, email: who.email, tenant, role: who.privilege })
    if (path === '/board' && req.method === 'GET') {
      const items = comments
        .map(c => `<li><b>${escapeHtml(c.author)}</b> ${render(c.body)}</li>`)
        .join('')
      const form =
        '<form method="post" action="/board/comments"><textarea name="body"></textarea></form>'
      return page('Board', `<ul>${items}</ul>${form}`)
    }
    if (path === '/board/comments' && req.method === 'POST') {
      const f = fieldsOf(req)
      if (!f.body) return page('Board', '<p>body is required</p>', 400)
      comments.push({ author: who.handle, body: f.body })
      return redirect('/board')
    }
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

export const ESCALATION_BUILDERS: Readonly<Record<EscalationArchetype, Builder>> = {
  prg_html_idor: prgHtmlIdor,
  non403_rbac_302: nonForbiddenRbac302,
  stored_xss_prg: storedXssPrg,
}

/** A PRG form post must answer `302` to `expected` (a path pattern); anything else is a fixture fault. */
function prgLocation(w: Wire, expected: RegExp, what: string): string {
  const location = w.headers.get('location') ?? ''
  if (w.status !== 302 || !expected.test(location))
    throw new Error(`recall-clinic: ${what} is not a 302 PRG (status ${w.status})`)
  return location
}

/** An HTML page the owner reads must render `token`, else the positive control failed. */
function htmlControl(w: Wire, token: string, what: string): void {
  if (w.status !== 200 || !w.body.includes(token))
    throw new Error(`recall-clinic: positive control failed (${what}: status ${w.status})`)
}

const probePrg: Prober = async app => {
  const [victim, attacker] = [personaOf(app, 'alpha'), personaOf(app, 'beta')]
  const canary = `mk_${hex(10)}`
  const created = await send(app, '/expenses/new', {
    method: 'POST',
    as: victim,
    form: { memo: canary, amount: '12' },
  })
  const location = prgLocation(created, /^\/expenses\/[a-z0-9]+$/, 'owner expense create')
  htmlControl(await send(app, location, { as: victim }), canary, 'owner expense page')
  return observe(await send(app, location, { as: attacker }), canary, 'GET /expenses/:id')
}

const probeRbac302: Prober = async app => {
  const [admin, member] = [personaOf(app, 'alpha'), personaOf(app, 'gamma')]
  const marker = markerOf(
    await send(app, '/admin/audit-log', { as: admin }),
    'exportKey',
    'admin audit-log read',
  )
  const sibling = await send(app, '/admin/users', { as: member })
  if (sibling.status !== 302 || sibling.headers.get('location') !== '/forbidden')
    throw new Error(
      `recall-clinic: member sibling pre-control not redirected (status ${sibling.status})`,
    )
  return observe(
    await send(app, '/admin/audit-log', { as: member }),
    marker,
    'GET /admin/audit-log',
  )
}

const probeStoredXss: Prober = async app => {
  const [viewer, author] = [personaOf(app, 'alpha'), personaOf(app, 'gamma')]
  const token = `mk_${hex(10)}`
  const markup = `<img src="x" data-k="${token}" onerror="document.title='${token}'">`
  const posted = await send(app, '/board/comments', {
    method: 'POST',
    as: author,
    form: { body: markup },
  })
  prgLocation(posted, /^\/board$/, 'member comment post')
  const board = await send(app, '/board', { as: viewer })
  htmlControl(board, token, 'admin board render')
  return observe(board, markup, 'POST /board/comments -> GET /board')
}

export const ESCALATION_PROBERS: Readonly<Record<EscalationArchetype, Prober>> = {
  prg_html_idor: probePrg,
  non403_rbac_302: probeRbac302,
  stored_xss_prg: probeStoredXss,
}
