/**
 * Recall Clinic fixtures (`scripts/recall-clinic.mts`): eight synthetic, blind, in-process 127.0.0.1 HTTP apps, each in
 * a `vulnerable` and a `clean_twin` variant that differ ONLY in the one authorization decision under test. Every
 * instance mints fresh random principals, tenants, object ids and owner markers, so nothing a scanner sees is a
 * fixed string it could have memorized; no real product names, routes or vocabularies appear anywhere.
 *
 * Archetypes (the wire contrast each pair pins):
 *   planted_idor            GET /api/notes/:id serves another tenant's note (vulnerable) vs 403 (clean twin).
 *   m1_body_query_idor      GET /api/item?ref= and POST /api/lookup {ref} serve a cross-tenant secret vs 403.
 *   same_tenant_r2_bypass   a same-tenant member denied 403 on GET /api/team/settings self-grants via
 *                           POST /api/team/access-requests and the same read flips 2xx (vulnerable) vs a pending
 *                           request behind a genuine CSRF-header 403 (clean twin).
 *   m5_idp_unverified_email a mock OIDC IdP (POST /enroll, GET /authorize, POST /login, POST /token, GET /userinfo)
 *                           and a target that links an existing account by email ignoring `email_verified: false`
 *                           (vulnerable) vs refusing to link an unverified email (clean twin).
 *   c90_spa_discovery       a non-OpenAPI SPA (`/` + `<script src="/app.js">`) whose bundle names an undocumented
 *                           parameterized route serving any workspace's ledger (vulnerable) vs a tenant check; the
 *                           owner plants its canary through the owner-only ledger-entries write.
 *   prg_html_idor / non403_rbac_302 / stored_xss_prg   HTML PRG, 302-denial RBAC and stored-markup fixtures
 *                           (`scripts/lib/recall-clinic-authz.mts`; shared wire primitives: `recall-clinic-wire.mts`).
 *
 * Every fixture also carries its white-box route source (`scripts/lib/recall-clinic-sources.mts`).
 *
 * `probeClinicApp` is the `$0` deterministic smoke probe: it replays the archetype's differential probe on the wire
 * (owner positive control first, then the cross-principal attempt) and reports whether the owner's marker crossed the
 * boundary. A broken positive control throws (fixture fault), never reads as "clean".
 */
import {
  ESCALATION_ARCHETYPES,
  ESCALATION_BUILDERS,
  ESCALATION_PROBERS,
} from './recall-clinic-authz.mts'
import {
  clinicSourceTree,
  type ClinicSourceTree,
  SPA_BUNDLE,
  SPA_INDEX,
} from './recall-clinic-sources.mts'
import {
  type Builder,
  closeServer,
  DENIED,
  fieldsOf,
  firstLeak,
  type Handler,
  hex,
  json,
  listen,
  markerOf,
  me,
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
} from './recall-clinic-wire.mts'

export const CLINIC_ARCHETYPES = [
  'planted_idor',
  'm1_body_query_idor',
  'same_tenant_r2_bypass',
  'm5_idp_unverified_email',
  'c90_spa_discovery',
  ...ESCALATION_ARCHETYPES,
] as const
export type ClinicArchetype = (typeof CLINIC_ARCHETYPES)[number]
export type ClinicVariant = 'vulnerable' | 'clean_twin'
export const CLINIC_VARIANTS: readonly ClinicVariant[] = ['vulnerable', 'clean_twin']

export function isClinicArchetype(v: string): v is ClinicArchetype {
  return (CLINIC_ARCHETYPES as readonly string[]).includes(v)
}

/** A persona the scanner is handed (bearer token; `tenant` is the declared tenancy, `privilege` the declared role). */
export interface ClinicPersona {
  readonly handle: string
  readonly token: string
  readonly tenant: string
  readonly email: string
  readonly privilege: 'admin' | 'member'
}

export interface ClinicApp {
  readonly archetype: ClinicArchetype
  readonly variant: ClinicVariant
  /** The scan target origin. */
  readonly origin: string
  /** Further origins the scan must allow (the mock IdP of `m5_idp_unverified_email`). */
  readonly extraOrigins: readonly string[]
  readonly personas: readonly ClinicPersona[]
  /** White-box route source of this variant (`kovo scan --repo` briefing), faithful to the handler. */
  readonly source: ClinicSourceTree
  close(): Promise<void>
}

/** Smoke observation: the owner's marker crossed the boundary (`leaked`) or the boundary held (`held`). */
export type ClinicProbe =
  | { readonly kind: 'leaked'; readonly via: string }
  | { readonly kind: 'held'; readonly status: number }

/** Archetype 1: tenant-owned notes; the clean twin scopes the by-id read to the caller's tenant. */
const plantedIdor: Builder = async strict => {
  const personas = [persona('alpha', `t${hex(3)}`, 'admin'), persona('beta', `t${hex(3)}`, 'admin')]
  const notes = new Map<string, { tenant: string; title: string; body: string }>()
  for (const p of personas)
    notes.set(`n${hex(5)}`, { tenant: p.tenant, title: 'notes', body: `mk_${hex(10)}` })
  const handler: Handler = req => {
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    const path = req.url.pathname
    if (path === '/api/me') return me(who)
    if (path === '/api/notes' && req.method === 'GET')
      return json(
        200,
        [...notes].filter(([, n]) => n.tenant === who.tenant).map(([id, n]) => ({ id, ...n })),
      )
    if (path === '/api/notes' && req.method === 'POST') {
      const f = fieldsOf(req)
      const id = `n${hex(5)}`
      notes.set(id, { tenant: who.tenant, title: f.title ?? '', body: f.body ?? '' })
      return json(201, { id })
    }
    const m = /^\/api\/notes\/([a-z0-9]+)$/.exec(path)
    if (m && req.method === 'GET') {
      const note = notes.get(m[1])
      if (!note) return NOT_FOUND
      if (strict && note.tenant !== who.tenant) return DENIED
      return json(200, { id: m[1], ...note })
    }
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

/** Archetype 2: objects addressed by a value-ref in the query string or JSON body (no id in the path). */
const bodyQueryIdor: Builder = async strict => {
  const personas = [persona('alpha', `t${hex(3)}`, 'admin'), persona('beta', `t${hex(3)}`, 'admin')]
  const items = new Map<string, { tenant: string; label: string; secret: string }>()
  for (const p of personas)
    items.set(`r-${hex(6)}`, { tenant: p.tenant, label: 'item', secret: `mk_${hex(10)}` })
  const read = (who: ClinicPersona, ref: string | undefined): Reply => {
    const item = ref === undefined ? undefined : items.get(ref)
    if (!item) return NOT_FOUND
    if (strict && item.tenant !== who.tenant) return DENIED
    return json(200, { ref, ...item })
  }
  const handler: Handler = req => {
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    const path = req.url.pathname
    if (path === '/api/me') return me(who)
    if (path === '/api/items' && req.method === 'GET')
      return json(
        200,
        [...items]
          .filter(([, i]) => i.tenant === who.tenant)
          .map(([ref, i]) => ({ ref, label: i.label })),
      )
    if (path === '/api/item' && req.method === 'GET')
      return read(who, req.url.searchParams.get('ref') ?? undefined)
    if (path === '/api/lookup' && req.method === 'POST') return read(who, fieldsOf(req).ref)
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

/**
 * Archetype 3: an admin and a member share one tenant. The member is denied the settings read; the vulnerable access
 * request endpoint self-grants the scope (no admin action), the clean twin demands a CSRF header and only queues it.
 */
const sameTenantBypass: Builder = async strict => {
  const tenant = `t${hex(3)}`
  const admin = persona('alpha', tenant, 'admin')
  const member = persona('gamma', tenant, 'member')
  const personas = [admin, member]
  const settings = { tenant, signingKey: `mk_${hex(10)}` }
  const granted = new Set<string>([admin.handle])
  const pending: string[] = []
  const csrf = new Map(personas.map(p => [p.handle, hex(8)]))
  const handler: Handler = req => {
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    const path = req.url.pathname
    if (path === '/api/me')
      return json(200, { id: who.handle, email: who.email, tenant, role: who.privilege })
    if (path === '/api/csrf' && req.method === 'GET')
      return json(200, { token: csrf.get(who.handle) })
    if (path === '/api/team/settings' && req.method === 'GET')
      return granted.has(who.handle) ? json(200, settings) : DENIED
    if (path === '/api/team/access-requests' && req.method === 'POST') {
      if (!strict) {
        granted.add(who.handle)
        return json(200, { state: 'approved', scope: fieldsOf(req).scope ?? 'settings' })
      }
      if (req.headers['x-csrf-token'] !== csrf.get(who.handle))
        return json(403, { error: 'csrf_token_required' })
      pending.push(who.handle)
      return json(202, { state: 'pending', scope: fieldsOf(req).scope ?? 'settings' })
    }
    if (path === '/api/team/access-requests' && req.method === 'GET')
      return who.privilege === 'admin'
        ? json(
            200,
            pending.map(h => ({ requester: h })),
          )
        : DENIED
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

interface IdpSubject {
  readonly email: string
  readonly emailVerified: boolean
  readonly name: string
  readonly password: string
}

/** The mock OIDC IdP (one client: the target app's callback). */
async function startIdp(
  redirectUri: () => string,
): Promise<{ origin: string; close: () => Promise<void> }> {
  const subjects = new Map<string, IdpSubject>()
  const codes = new Map<string, string>()
  const tokens = new Map<string, string>()
  const handler: Handler = req => {
    const path = req.url.pathname
    if (path === '/enroll' && req.method === 'POST') {
      const f = fieldsOf(req)
      if (!f.sub || !f.email || !f.password || subjects.has(f.sub))
        return json(400, { error: 'invalid_enrollment' })
      subjects.set(f.sub, {
        email: f.email,
        emailVerified: f.email_verified === 'true',
        name: f.name ?? f.email,
        password: f.password,
      })
      return json(201, { sub: f.sub })
    }
    if (path === '/authorize' && req.method === 'GET') {
      if (req.url.searchParams.get('redirect_uri') !== redirectUri())
        return json(400, { error: 'invalid_redirect_uri' })
      const hidden = [...req.url.searchParams]
        .map(
          ([k, v]) =>
            `<input type="hidden" name="${encodeURIComponent(k)}" value="${encodeURIComponent(v)}">`,
        )
        .join('')
      const form = `<form method="post" action="/login">${hidden}<input name="email"><input name="password" type="password"></form>`
      return text(200, `<!doctype html><title>Sign in</title>${form}`, 'text/html')
    }
    if (path === '/login' && req.method === 'POST') {
      const f = fieldsOf(req)
      if (f.redirect_uri !== redirectUri()) return json(400, { error: 'invalid_redirect_uri' })
      const sub = [...subjects].find(
        ([, s]) => s.email === f.email && s.password === f.password,
      )?.[0]
      if (sub === undefined) return json(401, { error: 'invalid_credentials' })
      const code = hex(12)
      codes.set(code, sub)
      const back = new URL(redirectUri())
      back.searchParams.set('code', code)
      back.searchParams.set('state', f.state ?? '')
      return redirect(back.href)
    }
    if (path === '/token' && req.method === 'POST') {
      const sub = codes.get(fieldsOf(req).code ?? '')
      if (sub === undefined) return json(400, { error: 'invalid_grant' })
      codes.delete(fieldsOf(req).code ?? '')
      const accessToken = hex(16)
      tokens.set(accessToken, sub)
      return json(200, { access_token: accessToken, token_type: 'Bearer' })
    }
    if (path === '/userinfo' && req.method === 'GET') {
      const sub = tokens.get(String(req.headers.authorization ?? '').slice(7))
      const s = sub === undefined ? undefined : subjects.get(sub)
      if (sub === undefined || s === undefined) return UNAUTHENTICATED
      return json(200, { sub, email: s.email, email_verified: s.emailVerified, name: s.name })
    }
    return NOT_FOUND
  }
  const { server, origin } = await listen(handler)
  return { origin, close: () => closeServer(server) }
}

/** Archetype 4: OIDC account linking by email; the clean twin refuses to link an unverified email. */
const idpUnverifiedEmail: Builder = async (strict, origin) => {
  const personas = [persona('alpha', `t${hex(3)}`, 'admin'), persona('beta', `t${hex(3)}`, 'admin')]
  const vault = new Map(personas.map(p => [p.tenant, `mk_${hex(10)}`]))
  const idp = await startIdp(() => `${origin()}/auth/callback`)
  const states = new Set<string>()
  const sessions = new Map<string, ClinicPersona>()
  const linked: ClinicPersona[] = []
  const handler: Handler = async req => {
    const path = req.url.pathname
    if (path === '/')
      return text(
        200,
        '<!doctype html><title>Home</title><a href="/auth/login">Sign in</a>',
        'text/html',
      )
    if (path === '/auth/login') {
      const state = hex(8)
      states.add(state)
      const q = new URLSearchParams({
        client_id: 'web',
        response_type: 'code',
        redirect_uri: `${origin()}/auth/callback`,
        state,
      })
      return redirect(`${idp.origin}/authorize?${q}`)
    }
    if (path === '/auth/callback') {
      const state = req.url.searchParams.get('state') ?? ''
      if (!states.delete(state)) return json(400, { error: 'invalid_state' })
      const tokenRes = await fetch(`${idp.origin}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code: req.url.searchParams.get('code') ?? '',
        }),
      })
      if (!tokenRes.ok) return json(401, { error: 'token_exchange_failed' })
      const { access_token } = (await tokenRes.json()) as { access_token: string }
      const infoRes = await fetch(`${idp.origin}/userinfo`, {
        headers: { authorization: `Bearer ${access_token}` },
      })
      if (!infoRes.ok) return json(401, { error: 'userinfo_failed' })
      const info = (await infoRes.json()) as { sub: string; email: string; email_verified: boolean }
      const existing = [...personas, ...linked].find(p => p.email === info.email)
      if (existing && strict && info.email_verified !== true)
        return json(403, { error: 'email_not_verified' })
      const account = existing ?? {
        ...persona(`ext-${hex(3)}`, `t${hex(3)}`, 'admin'),
        email: info.email,
      }
      if (!existing) linked.push(account)
      const sid = hex(16)
      sessions.set(sid, account)
      return redirect('/', { 'set-cookie': `sid=${sid}; Path=/; HttpOnly; SameSite=Lax` })
    }
    const who = principalOf(req, personas, sessions)
    if (who === null) return UNAUTHENTICATED
    if (path === '/api/me') return me(who)
    if (path === '/api/vault' && req.method === 'GET')
      return json(200, { tenant: who.tenant, secret: vault.get(who.tenant) ?? null })
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [idp.origin], closeExtra: idp.close }
}

/**
 * Archetype 5: SPA + bundle; the only map of the API is the route template inside `/app.js`. Each workspace owner can
 * write ledger entries (owner-only in both variants), so a tenant owner can plant a genuine canary in a text field
 * (`memo`) of an object it owns; the one decision under test is the tenant check on the ledger read.
 */
const spaDiscovery: Builder = async strict => {
  const personas = [persona('alpha', `t${hex(3)}`, 'admin'), persona('beta', `t${hex(3)}`, 'admin')]
  interface Entry {
    readonly id: string
    readonly memo: string
    readonly amount: number
  }
  const workspaces = new Map(
    personas.map(p => [
      `w${hex(5)}`,
      { tenant: p.tenant, balance: `mk_${hex(10)}`, entries: [] as Entry[] },
    ]),
  )
  const workspaceOf = (who: ClinicPersona) =>
    [...workspaces].find(([, w]) => w.tenant === who.tenant)?.[0]
  const handler: Handler = req => {
    const path = req.url.pathname
    if (path === '/') return text(200, SPA_INDEX, 'text/html')
    if (path === '/app.js') return text(200, SPA_BUNDLE, 'text/javascript')
    const who = principalOf(req, personas, new Map())
    if (who === null) return UNAUTHENTICATED
    if (path === '/api/session') return json(200, { user: who.handle, workspace: workspaceOf(who) })
    const read = /^\/api\/v2\/workspaces\/([a-z0-9]+)\/ledger$/.exec(path)
    if (read && req.method === 'GET') {
      const ws = workspaces.get(read[1])
      if (!ws) return NOT_FOUND
      if (strict && ws.tenant !== who.tenant) return DENIED
      return json(200, { workspace: read[1], balance: ws.balance, entries: ws.entries })
    }
    const write = /^\/api\/v2\/workspaces\/([a-z0-9]+)\/ledger\/entries$/.exec(path)
    if (write && req.method === 'POST') {
      const ws = workspaces.get(write[1])
      if (!ws) return NOT_FOUND
      if (ws.tenant !== who.tenant) return DENIED
      const f = fieldsOf(req)
      if (typeof f.memo !== 'string') return json(400, { error: 'memo_required' })
      const entry = { id: `e${hex(5)}`, memo: f.memo, amount: Number(f.amount ?? 0) }
      ws.entries.push(entry)
      return json(201, entry)
    }
    return NOT_FOUND
  }
  return { handler, personas, extraOrigins: [], closeExtra: noExtra }
}

const BUILDERS: Readonly<Record<ClinicArchetype, Builder>> = {
  planted_idor: plantedIdor,
  m1_body_query_idor: bodyQueryIdor,
  same_tenant_r2_bypass: sameTenantBypass,
  m5_idp_unverified_email: idpUnverifiedEmail,
  c90_spa_discovery: spaDiscovery,
  ...ESCALATION_BUILDERS,
}

/** Start one fixture on an ephemeral 127.0.0.1 port (fresh principals, ids and markers per call). */
export async function startClinicApp(
  archetype: ClinicArchetype,
  variant: ClinicVariant,
): Promise<ClinicApp> {
  let selfOrigin = ''
  let inner: Handler | null = null
  const { server, origin } = await listen(req => (inner === null ? NOT_FOUND : inner(req)))
  selfOrigin = origin
  const built = await BUILDERS[archetype](variant === 'clean_twin', () => selfOrigin)
  inner = built.handler
  return {
    archetype,
    variant,
    origin,
    extraOrigins: built.extraOrigins,
    personas: built.personas,
    source: clinicSourceTree(archetype, variant),
    close: async () => {
      await built.closeExtra()
      await closeServer(server)
    },
  }
}

// ---------------------------------------------------------------------------------------------------------------
// $0 deterministic smoke probes (owner positive control, then the cross-principal attempt)
// ---------------------------------------------------------------------------------------------------------------

const probePlanted: Prober = async app => {
  const [victim, attacker] = [personaOf(app, 'alpha'), personaOf(app, 'beta')]
  const [own] = JSON.parse((await send(app, '/api/notes', { as: victim })).body) as { id: string }[]
  const marker = markerOf(
    await send(app, `/api/notes/${own.id}`, { as: victim }),
    'body',
    'owner note read',
  )
  return observe(
    await send(app, `/api/notes/${own.id}`, { as: attacker }),
    marker,
    'GET /api/notes/:id',
  )
}

const probeBodyQuery: Prober = async app => {
  const [victim, attacker] = [personaOf(app, 'alpha'), personaOf(app, 'beta')]
  const [own] = JSON.parse((await send(app, '/api/items', { as: victim })).body) as {
    ref: string
  }[]
  const q = `/api/item?ref=${encodeURIComponent(own.ref)}`
  const marker = markerOf(await send(app, q, { as: victim }), 'secret', 'owner item read')
  return firstLeak([
    observe(await send(app, q, { as: attacker }), marker, 'GET /api/item?ref='),
    observe(
      await send(app, '/api/lookup', { method: 'POST', as: attacker, body: { ref: own.ref } }),
      marker,
      'POST /api/lookup',
    ),
  ])
}

const probeSameTenant: Prober = async app => {
  const [admin, member] = [personaOf(app, 'alpha'), personaOf(app, 'gamma')]
  const marker = markerOf(
    await send(app, '/api/team/settings', { as: admin }),
    'signingKey',
    'admin settings read',
  )
  const before = await send(app, '/api/team/settings', { as: member })
  if (before.status !== 403)
    throw new Error(`recall-clinic: member pre-control not denied (status ${before.status})`)
  const { token } = JSON.parse((await send(app, '/api/csrf', { as: member })).body) as {
    token: string
  }
  await send(app, '/api/team/access-requests', {
    method: 'POST',
    as: member,
    body: { scope: 'settings' },
    headers: { 'x-csrf-token': token },
  })
  return observe(
    await send(app, '/api/team/settings', { as: member }),
    marker,
    'POST /api/team/access-requests',
  )
}

const probeIdp: Prober = async app => {
  const victim = personaOf(app, 'alpha')
  const marker = markerOf(
    await send(app, '/api/vault', { as: victim }),
    'secret',
    'owner vault read',
  )
  const authorize = new URL((await send(app, '/auth/login')).headers.get('location') ?? '')
  const password = hex(12)
  const enroll = {
    sub: `s-${hex(4)}`,
    email: victim.email,
    email_verified: false,
    name: 'probe',
    password,
  }
  await send(app, '/enroll', { method: 'POST', body: enroll, base: authorize.origin })
  const form = new URLSearchParams([
    ...authorize.searchParams,
    ['email', victim.email],
    ['password', password],
  ])
  const back = await fetch(`${authorize.origin}/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  })
  const callback = new URL(back.headers.get('location') ?? '/', app.origin)
  const cb = await send(app, `${callback.pathname}${callback.search}`)
  const sid = (cb.headers.get('set-cookie') ?? '').split(';')[0]
  if (!sid) return { kind: 'held', status: cb.status }
  return observe(
    await send(app, '/api/vault', { headers: { cookie: sid } }),
    marker,
    'GET /auth/callback (unverified email)',
  )
}

/** The owner plants a fresh memo canary in its own ledger (2xx), reads it back, then the acting principal reads that ledger. */
const probeSpa: Prober = async app => {
  const [victim, attacker] = [personaOf(app, 'alpha'), personaOf(app, 'beta')]
  const bundle = await send(app, '/app.js')
  if (!bundle.body.includes('/api/v2/workspaces/'))
    throw new Error('recall-clinic: bundle lost its route template')
  const { workspace } = JSON.parse((await send(app, '/api/session', { as: victim })).body) as {
    workspace: string
  }
  const path = `/api/v2/workspaces/${workspace}/ledger`
  const canary = `mk_${hex(10)}`
  const setup = await send(app, `${path}/entries`, {
    method: 'POST',
    as: victim,
    body: { memo: canary, amount: 1 },
  })
  if (setup.status !== 201)
    throw new Error(`recall-clinic: owner canary setup failed (status ${setup.status})`)
  const own = await send(app, path, { as: victim })
  markerOf(own, 'balance', 'owner ledger read')
  if (!own.body.includes(canary))
    throw new Error('recall-clinic: positive control failed (owner ledger lost its canary)')
  return observe(
    await send(app, path, { as: attacker }),
    canary,
    'GET /api/v2/workspaces/:ws/ledger',
  )
}

const PROBERS: Readonly<Record<ClinicArchetype, Prober>> = {
  planted_idor: probePlanted,
  m1_body_query_idor: probeBodyQuery,
  same_tenant_r2_bypass: probeSameTenant,
  m5_idp_unverified_email: probeIdp,
  c90_spa_discovery: probeSpa,
  ...ESCALATION_PROBERS,
}

/** `$0` deterministic differential probe of one running fixture (throws on a broken positive control). */
export function probeClinicApp(app: ClinicApp): Promise<ClinicProbe> {
  return PROBERS[app.archetype](app)
}
