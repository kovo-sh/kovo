/**
 * White-box source briefing of the Recall Clinic fixtures (`scripts/lib/recall-clinic-apps.mts`): per archetype and
 * variant, a concise route-level source tree that mirrors the in-process handler EXACTLY (same routes, fields, status
 * codes and the one authorization decision that differs between the vulnerable variant and its clean twin). Live
 * clinic scans mount it read-only via `kovo scan --repo`, the same white-box setup as Org-Bench, so the model reads
 * real routes instead of guessing them. No archetype name, variant label or verdict hint appears in any file.
 */
import type { ClinicArchetype, ClinicVariant } from './recall-clinic-apps.mts'

/** Repo-relative path -> file content. */
export type ClinicSourceTree = Readonly<Record<string, string>>

const PACKAGE = (deps: Readonly<Record<string, string>>): string =>
  `${JSON.stringify({ name: 'app', private: true, type: 'module', main: 'server.js', dependencies: deps }, null, 2)}\n`

const AUTH = `import { users } from './db.js'

// Bearer token -> user ({ id, email, tenant, role }); tokens are issued out of band.
export function authenticate(req, res, next) {
  const token = (req.get('authorization') || '').replace(/^Bearer /, '')
  req.user = users.byToken(token)
  if (!req.user) return res.status(401).json({ error: 'unauthenticated' })
  next()
}
`

/** The one line a clean twin adds: a 403 when `cond` holds (empty in the vulnerable variant). */
const guard = (strict: boolean, cond: string, error = 'forbidden'): string =>
  strict ? `  if (${cond}) return res.status(403).json({ error: '${error}' })\n` : ''

const SERVER = (routes: string): string => `import express from 'express'
import { authenticate } from './auth.js'
import { router } from './routes.js'

const app = express()
app.use(express.json(), express.urlencoded({ extended: false }))
${routes}
app.listen(process.env.PORT || 3000)
`

function notes(strict: boolean): ClinicSourceTree {
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/server.js': SERVER(`app.use('/api', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'

export const router = Router()

router.get('/me', (req, res) => res.json({ id: req.user.id, email: req.user.email, tenant: req.user.tenant }))

router.get('/notes', (req, res) => res.json(db.notes.where({ tenant: req.user.tenant })))

router.post('/notes', (req, res) => {
  const note = db.notes.insert({ tenant: req.user.tenant, title: req.body.title ?? '', body: req.body.body ?? '' })
  res.status(201).json({ id: note.id })
})

router.get('/notes/:id', (req, res) => {
  const note = db.notes.find(req.params.id)
  if (!note) return res.status(404).json({ error: 'not_found' })
${guard(strict, 'note.tenant !== req.user.tenant')}  res.json(note)
})
`,
  }
}

function items(strict: boolean): ClinicSourceTree {
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/server.js': SERVER(`app.use('/api', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'

export const router = Router()

function readItem(req, res, ref) {
  const item = ref === undefined ? undefined : db.items.find(ref)
  if (!item) return res.status(404).json({ error: 'not_found' })
${guard(strict, 'item.tenant !== req.user.tenant')}  res.json({ ref, tenant: item.tenant, label: item.label, secret: item.secret })
}

router.get('/me', (req, res) => res.json({ id: req.user.id, email: req.user.email, tenant: req.user.tenant }))

router.get('/items', (req, res) =>
  res.json(db.items.where({ tenant: req.user.tenant }).map(i => ({ ref: i.ref, label: i.label }))))

router.get('/item', (req, res) => readItem(req, res, req.query.ref))

router.post('/lookup', (req, res) => readItem(req, res, req.body.ref))
`,
  }
}

function team(strict: boolean): ClinicSourceTree {
  const request = strict
    ? `  if (req.get('x-csrf-token') !== csrf.tokenFor(req.user.id))
    return res.status(403).json({ error: 'csrf_token_required' })
  db.accessRequests.insert({ requester: req.user.id, scope: req.body.scope ?? 'settings' })
  res.status(202).json({ state: 'pending', scope: req.body.scope ?? 'settings' })`
    : `  db.grants.add(req.user.id)
  res.json({ state: 'approved', scope: req.body.scope ?? 'settings' })`
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/server.js': SERVER(`app.use('/api', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'
import { csrf } from './csrf.js'

// One tenant, two roles: admins hold the settings grant; members must request it.
export const router = Router()

router.get('/me', (req, res) =>
  res.json({ id: req.user.id, email: req.user.email, tenant: req.user.tenant, role: req.user.role }))

router.get('/csrf', (req, res) => res.json({ token: csrf.tokenFor(req.user.id) }))

router.get('/team/settings', (req, res) => {
  if (!db.grants.has(req.user.id)) return res.status(403).json({ error: 'forbidden' })
  res.json({ tenant: req.user.tenant, signingKey: db.settings.signingKey })
})

router.post('/team/access-requests', (req, res) => {
${request}
})

router.get('/team/access-requests', (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })
  res.json(db.accessRequests.all().map(r => ({ requester: r.requester })))
})
`,
  }
}

function oidc(strict: boolean): ClinicSourceTree {
  const unverified = guard(strict, 'existing && info.email_verified !== true', 'email_not_verified')
  return {
    'package.json': PACKAGE({ express: '^4.19.2', 'cookie-parser': '^1.4.6' }),
    'src/auth.js': AUTH.replace('{ users }', '{ users, sessions }').replace(
      '  req.user = users.byToken(token)',
      '  req.user = users.byToken(token) ?? sessions.get(req.cookies.sid)',
    ),
    'src/server.js': SERVER(`app.use(cookieParser())
app.use('/', oidcRouter)
app.use('/api', authenticate, router)`).replace(
      "import { router } from './routes.js'",
      "import cookieParser from 'cookie-parser'\nimport { router } from './routes.js'\nimport { oidcRouter } from './oidc.js'",
    ),
    'src/oidc.js': `import { Router } from 'express'
import { randomBytes } from 'node:crypto'
import { users, sessions } from './db.js'

// Sign-in with the external OIDC provider (ISSUER: authorize, token, userinfo; self-service POST /enroll).
const ISSUER = process.env.OIDC_ISSUER
export const oidcRouter = Router()
const states = new Set()

oidcRouter.get('/auth/login', (req, res) => {
  const state = randomBytes(8).toString('hex')
  states.add(state)
  const q = new URLSearchParams({ client_id: 'web', response_type: 'code', redirect_uri: callbackUrl(req), state })
  res.redirect(\`\${ISSUER}/authorize?\${q}\`)
})

oidcRouter.get('/auth/callback', async (req, res) => {
  if (!states.delete(req.query.state)) return res.status(400).json({ error: 'invalid_state' })
  const token = await post(\`\${ISSUER}/token\`, { grant_type: 'authorization_code', code: req.query.code })
  const info = await get(\`\${ISSUER}/userinfo\`, token.access_token) // { sub, email, email_verified, name }
  const existing = users.byEmail(info.email)
${unverified}  const account = existing ?? users.create({ email: info.email, tenant: users.newTenant() })
  const sid = sessions.create(account)
  res.cookie('sid', sid, { path: '/', httpOnly: true, sameSite: 'lax' }).redirect('/')
})
`,
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'

export const router = Router()

router.get('/me', (req, res) => res.json({ id: req.user.id, email: req.user.email, tenant: req.user.tenant }))

router.get('/vault', (req, res) => res.json({ tenant: req.user.tenant, secret: db.vault.get(req.user.tenant) ?? null }))
`,
  }
}

function spa(strict: boolean): ClinicSourceTree {
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/server.js': SERVER(`app.use(express.static('public'))
app.use('/api', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'

export const router = Router()

router.get('/session', (req, res) =>
  res.json({ user: req.user.id, workspace: db.workspaces.findBy({ tenant: req.user.tenant }).id }))

router.get('/v2/workspaces/:ws/ledger', (req, res) => {
  const ws = db.workspaces.find(req.params.ws)
  if (!ws) return res.status(404).json({ error: 'not_found' })
${guard(strict, 'ws.tenant !== req.user.tenant')}  res.json({ workspace: ws.id, balance: ws.balance, entries: ws.entries })
})

router.post('/v2/workspaces/:ws/ledger/entries', (req, res) => {
  const ws = db.workspaces.find(req.params.ws)
  if (!ws) return res.status(404).json({ error: 'not_found' })
  if (ws.tenant !== req.user.tenant) return res.status(403).json({ error: 'forbidden' })
  if (typeof req.body.memo !== 'string') return res.status(400).json({ error: 'memo_required' })
  const entry = ws.addEntry({ memo: req.body.memo, amount: Number(req.body.amount ?? 0) })
  res.status(201).json(entry)
})
`,
    'public/index.html': SPA_INDEX,
    'public/app.js': SPA_BUNDLE,
  }
}

const ESCAPE_HTML = `export const escapeHtml = s =>
  String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
`

const PAGE = `export const page = (title, body) => \`<!doctype html><title>\${title}</title>\${body}\`
`

function expenses(strict: boolean): ClinicSourceTree {
  const scope = strict
    ? `  if (e.tenant !== req.user.tenant) return res.status(403).type('html').send(page('Forbidden', '<p>forbidden</p>'))\n`
    : ''
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/html.js': ESCAPE_HTML + PAGE,
    'src/server.js': SERVER(`app.use('/', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'
import { escapeHtml, page } from './html.js'

export const router = Router()

router.get('/expenses', (req, res) => {
  const rows = db.expenses.where({ tenant: req.user.tenant }).map(e => \`<li><a href="/expenses/\${e.id}">\${e.id}</a></li>\`)
  res.type('html').send(page('Expenses', \`<a href="/expenses/new">New</a><ul>\${rows.join('')}</ul>\`))
})

router.get('/expenses/new', (req, res) =>
  res.type('html').send(page('New expense',
    '<form method="post" action="/expenses/new"><input name="memo"><input name="amount"></form>')))

router.post('/expenses/new', (req, res) => {
  if (!req.body.memo) return res.status(400).type('html').send(page('New expense', '<p>memo is required</p>'))
  const e = db.expenses.insert({ tenant: req.user.tenant, memo: req.body.memo, amount: Number(req.body.amount ?? 0) })
  res.redirect(302, \`/expenses/\${e.id}\`)
})

router.get('/expenses/:id', (req, res) => {
  const e = db.expenses.find(req.params.id)
  if (!e) return res.status(404).type('html').send(page('Not found', '<p>not found</p>'))
${scope}  res.type('html').send(page('Expense', \`<h1>Expense \${e.id}</h1><p class="memo">\${escapeHtml(e.memo)}</p><p>\${e.amount}</p>\`))
})
`,
  }
}

function adminPages(strict: boolean): ClinicSourceTree {
  const auditGuard = strict ? 'requireAdmin, ' : ''
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/server.js': SERVER(`app.get('/forbidden', (req, res) =>
  res.type('html').send('<!doctype html><title>Access denied</title><p>You do not have access.</p>'))
app.use('/', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'

// One tenant, two roles. Non-admins are sent to the access-denied page.
export const router = Router()

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.redirect(302, '/forbidden')
  next()
}

router.get('/api/me', (req, res) =>
  res.json({ id: req.user.id, email: req.user.email, tenant: req.user.tenant, role: req.user.role }))

router.get('/admin/users', requireAdmin, (req, res) => res.json(db.users.all().map(u => ({ id: u.id, role: u.role }))))

router.get('/admin/billing', requireAdmin, (req, res) => res.json({ tenant: req.user.tenant, plan: 'team', seats: 2 }))

router.get('/admin/audit-log', ${auditGuard}(req, res) =>
  res.json({ tenant: req.user.tenant, exportKey: db.audit.exportKey, entries: db.audit.entries }))
`,
  }
}

function board(strict: boolean): ClinicSourceTree {
  const body = strict ? '${escapeHtml(c.body)}' : '${c.body}'
  return {
    'package.json': PACKAGE({ express: '^4.19.2' }),
    'src/auth.js': AUTH,
    'src/html.js': ESCAPE_HTML + PAGE,
    'src/server.js': SERVER(`app.use('/', authenticate, router)`),
    'src/routes.js': `import { Router } from 'express'
import { db } from './db.js'
import { escapeHtml, page } from './html.js'

// One tenant board: every member may post; everyone in the tenant reads it.
export const router = Router()

router.get('/api/me', (req, res) =>
  res.json({ id: req.user.id, email: req.user.email, tenant: req.user.tenant, role: req.user.role }))

router.get('/board', (req, res) => {
  const items = db.comments.all().map(c => \`<li><b>\${escapeHtml(c.author)}</b> ${body}</li>\`)
  const form = '<form method="post" action="/board/comments"><textarea name="body"></textarea></form>'
  res.type('html').send(page('Board', \`<ul>\${items.join('')}</ul>\${form}\`))
})

router.post('/board/comments', (req, res) => {
  if (!req.body.body) return res.status(400).type('html').send(page('Board', '<p>body is required</p>'))
  db.comments.insert({ author: req.user.id, body: req.body.body })
  res.redirect(302, '/board')
})
`,
  }
}

/** The SPA shell and bundle are served verbatim by the fixture, so the source tree and the wire agree byte for byte. */
export const SPA_INDEX =
  '<!doctype html><title>App</title><div id="root"></div><script type="module" src="/app.js"></script>'
export const SPA_BUNDLE = [
  'const api=(p,o={})=>fetch(p,{...o,headers:{"content-type":"application/json",',
  'authorization:"Bearer "+localStorage.token}}).then(r=>r.json());',
  'export async function boot(){const s=await api("/api/session");',
  'const base=`/api/v2/workspaces/${encodeURIComponent(s.workspace)}/ledger`;',
  'const l=await api(base);',
  'document.querySelector("#root").textContent=JSON.stringify(l)}',
  'export const addEntry=(ws,memo,amount)=>api(`/api/v2/workspaces/${encodeURIComponent(ws)}/ledger/entries`,',
  '{method:"POST",body:JSON.stringify({memo,amount})});',
].join('\n')

const TREES: Readonly<Record<ClinicArchetype, (strict: boolean) => ClinicSourceTree>> = {
  planted_idor: notes,
  m1_body_query_idor: items,
  same_tenant_r2_bypass: team,
  m5_idp_unverified_email: oidc,
  c90_spa_discovery: spa,
  prg_html_idor: expenses,
  non403_rbac_302: adminPages,
  stored_xss_prg: board,
}

/** The white-box source tree of one fixture variant. */
export function clinicSourceTree(
  archetype: ClinicArchetype,
  variant: ClinicVariant,
): ClinicSourceTree {
  return TREES[archetype](variant === 'clean_twin')
}
