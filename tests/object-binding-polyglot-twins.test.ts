/**
 * C106 Wave 0 (`c106-w0-eval-twins`): held-out 7-framework polyglot object-binding matrix over real loopback wire.
 *
 * Each framework family is a tiny `127.0.0.1` app with the family's own wire conventions (route shape, request
 * encoding, id type, response media type, denial shape). Every family runs as a paired differential:
 *   - `vulnerable`: the read handler skips the tenant check, so the cross-tenant probe must CONFIRM (recall >= 1);
 *   - `patched` clean twin: the read handler enforces the tenant check with the family's own refusal shape;
 *   - `own_row` clean twin: the patched app resolves the same id inside the prober's own tenant and serves the prober's
 *     own row (compound-scope / per-tenant id collision), a `200` carrying no victim canary.
 * Both clean twins must reject (0.0% FP). Exchanges are built from the recorded loopback responses (status, headers,
 * body bytes), never hand-typed verdict inputs, and feed the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Variant = 'vulnerable' | 'patched' | 'own_row'
type Carrier = 'bearer' | 'cookie'
interface Actor {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const OWNER: Actor = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner' }
const PROBER: Actor = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
const ACTORS: readonly Actor[] = [OWNER, PROBER]

interface Row {
  readonly id: string
  readonly tenant: string
  readonly title: string
}
interface Wire {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}
const json = (status: number, v: unknown, headers: Record<string, string> = {}): Wire => ({
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  body: JSON.stringify(v),
})
const html = (status: number, page: string, headers: Record<string, string> = {}): Wire => ({
  status,
  headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
  body: `<!doctype html><html><body>${page}</body></html>`,
})
const redirect = (location: string): Wire => ({
  status: 302,
  headers: { location, 'content-type': 'text/html; charset=utf-8' },
  body: '',
})

/** One framework family's wire conventions; `read` sees the row the app resolved for the caller (or null). */
interface Family {
  readonly name: string
  readonly carrier: Carrier
  /** Owner create request: method, path, content type, encoded body. */
  readonly create: (title: string) => { method: string; path: string; type: string; body: string }
  /** Create response for the freshly stored row (201 Location / 302 PRG / 200 JSON / GraphQL data). */
  readonly created: (row: Row) => Wire
  /** Probe request addressing the row (path + optional body for POST-transport families). */
  readonly probe: (
    id: string,
    tenant: string,
  ) => { method: string; path: string; type?: string; body?: string }
  readonly read: (row: Row | null) => Wire
  /** Unauthenticated refusal in the family's own shape. */
  readonly unauthenticated: (path: string) => Wire
  /** Integer or opaque string ids (Go / Rails / Spring mint per-tenant integers). */
  readonly intIds: boolean
  /** Parses the id out of the request (path segment, query param, or GraphQL variables). */
  readonly idOf: (path: string, body: string) => string | null
  /** Decodes the created title out of the create request body in the family's own encoding. */
  readonly titleIn: (body: string) => string
  /**
   * A HEAD kernel recall gap on this family's true positive (the vulnerable round does not yet confirm), named with the
   * C106 move that closes it; `null` when the HEAD kernel confirms. The cutover stream deletes the gap and the test turns
   * into a hard assertion. Clean twins are never gated: they hard-assert rejection on every family.
   */
  readonly recallGapAtHead: string | null
}

const segAfter = (path: string, name: string): string | null => {
  const segs = new URL(path, 'http://x').pathname.split('/').filter(Boolean)
  const i = segs.indexOf(name)
  return i >= 0 ? (segs[i + 1] ?? null) : null
}
const formTitle = (body: string): string => [...new URLSearchParams(body).values()][0] ?? ''
const jsonTitle = (body: string): string =>
  String(Object.values(JSON.parse(body) as Record<string, unknown>)[0])

const FAMILIES: readonly Family[] = [
  {
    name: 'php (query-param PRG + HTML)',
    carrier: 'cookie',
    intIds: true,
    create: t => ({
      method: 'POST',
      path: '/index.php?module=notes&action=save',
      type: 'application/x-www-form-urlencoded',
      body: `title=${t}`,
    }),
    created: r => redirect(`/index.php?module=notes&action=view&id=${r.id}`),
    probe: id => ({ method: 'GET', path: `/index.php?module=notes&action=view&id=${id}` }),
    read: r =>
      r
        ? html(200, `<h1>Note ${r.id}</h1><p class="title">${r.title}</p>`)
        : html(403, '<p>Access denied</p>'),
    unauthenticated: p => redirect(`/index.php?module=login&next=${encodeURIComponent(p)}`),
    idOf: p => new URL(p, 'http://x').searchParams.get('id'),
    titleIn: formTitle,
    recallGapAtHead:
      'C106 M3/M4 Cluster B: a PRG create whose Location names the object id in a query param binds no object id at HEAD',
  },
  {
    name: 'rails (302 nested resources + bracketed form body)',
    carrier: 'cookie',
    intIds: true,
    create: t => ({
      method: 'POST',
      path: '/projects/12/tasks',
      type: 'application/x-www-form-urlencoded',
      body: `task%5Btitle%5D=${t}&commit=Create+Task`,
    }),
    created: r => redirect(`/projects/12/tasks/${r.id}`),
    probe: id => ({ method: 'GET', path: `/projects/12/tasks/${id}` }),
    read: r =>
      r
        ? html(200, `<h1>Task #${r.id}</h1><div class="task-title">${r.title}</div>`)
        : html(404, '<h1>Not Found</h1>'),
    unauthenticated: () => redirect('/users/sign_in'),
    idOf: p => segAfter(p, 'tasks'),
    titleIn: formTitle,
    recallGapAtHead: null,
  },
  {
    name: 'django (compound tenant/parent/object + ?language= tail)',
    carrier: 'cookie',
    intIds: false,
    create: t => ({
      method: 'POST',
      path: '/api/orgs/{tenant}/articles/3/reviews/',
      type: 'application/json',
      body: JSON.stringify({ body: t }),
    }),
    created: r => json(201, { id: r.id, body: r.title }),
    probe: (id, tenant) => ({
      method: 'GET',
      path: `/api/orgs/${tenant}/articles/3/reviews/${id}/?language=en`,
    }),
    read: r => (r ? json(200, { id: r.id, body: r.title }) : json(404, { detail: 'Not found.' })),
    unauthenticated: () => json(403, { detail: 'Authentication credentials were not provided.' }),
    idOf: p => segAfter(p, 'reviews'),
    titleIn: jsonTitle,
    recallGapAtHead: null,
  },
  {
    name: 'node/express (JSON + 201 Location)',
    carrier: 'bearer',
    intIds: false,
    create: t => ({
      method: 'POST',
      path: '/api/notes',
      type: 'application/json',
      body: JSON.stringify({ title: t }),
    }),
    created: r => json(201, { id: r.id, title: r.title }, { location: `/api/notes/${r.id}` }),
    probe: id => ({ method: 'GET', path: `/api/notes/${id}` }),
    read: r => (r ? json(200, { id: r.id, title: r.title }) : json(404, { error: 'not_found' })),
    unauthenticated: () => json(401, { error: 'unauthorized' }),
    idOf: p => segAfter(p, 'notes'),
    titleIn: jsonTitle,
    recallGapAtHead: null,
  },
  {
    name: 'go (integer-PK JSON)',
    carrier: 'bearer',
    intIds: true,
    create: t => ({
      method: 'POST',
      path: '/v1/documents',
      type: 'application/json',
      body: JSON.stringify({ Title: t }),
    }),
    created: r => json(200, { ID: Number(r.id), Title: r.title }),
    probe: id => ({ method: 'GET', path: `/v1/documents/${id}` }),
    read: r =>
      r ? json(200, { ID: Number(r.id), Title: r.title }) : json(403, { error: 'forbidden' }),
    unauthenticated: () => ({
      status: 401,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
      body: 'unauthorized\n',
    }),
    idOf: p => segAfter(p, 'documents'),
    titleIn: jsonTitle,
    recallGapAtHead: null,
  },
  {
    name: 'java/spring (Thymeleaf HTML + auth middleware)',
    carrier: 'cookie',
    intIds: true,
    create: t => ({
      method: 'POST',
      path: '/tickets',
      type: 'application/x-www-form-urlencoded',
      body: `subject=${t}`,
    }),
    created: r => redirect(`/tickets/${r.id}`),
    probe: id => ({ method: 'GET', path: `/tickets/${id}` }),
    read: r =>
      r
        ? html(200, `<h2 th:text="ticket.subject">${r.title}</h2><span>#${r.id}</span>`)
        : html(403, '<h1>Forbidden</h1>'),
    unauthenticated: () => redirect('/login'),
    idOf: p => segAfter(p, 'tickets'),
    titleIn: formTitle,
    recallGapAtHead: null,
  },
  {
    name: 'graphql (variables + 200 errors envelope)',
    carrier: 'bearer',
    intIds: false,
    create: t => ({
      method: 'POST',
      path: '/graphql',
      type: 'application/json',
      body: JSON.stringify({
        query: 'mutation($t:String!){createNote(title:$t){id title}}',
        variables: { t },
      }),
    }),
    created: r => json(200, { data: { createNote: { id: r.id, title: r.title } } }),
    probe: id => ({
      method: 'POST',
      path: '/graphql',
      type: 'application/json',
      body: JSON.stringify({ query: 'query($id:ID!){note(id:$id){id title}}', variables: { id } }),
    }),
    read: r =>
      r
        ? json(200, { data: { note: { id: r.id, title: r.title } } })
        : json(200, {
            errors: [
              { message: 'not authorized', path: ['note'], extensions: { code: 'FORBIDDEN' } },
            ],
            data: { note: null },
          }),
    unauthenticated: () =>
      json(200, {
        errors: [{ message: 'unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }],
        data: null,
      }),
    idOf: (_p, body) => {
      const parsed: unknown = JSON.parse(body || '{}')
      const vars = (parsed as { variables?: { id?: unknown } }).variables
      return typeof vars?.id === 'string' ? vars.id : null
    },
    titleIn: body => String((JSON.parse(body) as { variables: { t: string } }).variables.t),
    recallGapAtHead: null,
  },
]

const credentialHeader = (carrier: Carrier, a: Actor): Record<string, string> =>
  carrier === 'bearer'
    ? { authorization: `Bearer polyglot-${a.persona}` }
    : { cookie: `session=polyglot-${a.persona}` }

/** The loopback app: one row store per (family, variant), tenant resolved from the attested credential. */
class LoopbackApp {
  private readonly rows = new Map<string, Row[]>()
  private nextInt = 41
  private family: Family = FAMILIES[0]!
  private variant: Variant = 'vulnerable'
  private server: Server | null = null
  /** The id the app minted on the last create (the harness reads it as the host reads the created-id wire). */
  lastCreatedId = ''
  origin = ''

  reset(family: Family, variant: Variant): void {
    this.family = family
    this.variant = variant
    this.rows.clear()
    this.nextInt = 41
  }

  /** Seeds the prober's own row under the same id the victim will get (per-tenant id sequence collision). */
  seedOwnRow(id: string): void {
    this.rows.set(PROBER.tenant, [{ id, tenant: PROBER.tenant, title: 'tenant-b own row' }])
  }

  private actorOf(req: IncomingMessage): Actor | null {
    const auth = req.headers.authorization ?? req.headers.cookie ?? ''
    return ACTORS.find(a => auth.endsWith(`polyglot-${a.persona}`)) ?? null
  }

  private handle(req: IncomingMessage, body: string): Wire {
    const f = this.family
    const path = req.url ?? '/'
    const actor = this.actorOf(req)
    if (!actor) return f.unauthenticated(path)
    const c = f.create('')
    const isCreate =
      req.method === c.method &&
      path === c.path.replace('{tenant}', actor.tenant) &&
      (!f.name.startsWith('graphql') || body.includes('mutation'))
    if (isCreate) {
      const id = f.intIds
        ? String(this.nextInt++)
        : `obj_${actor.tenant.slice(-1)}${this.nextInt++}`
      const row = { id, tenant: actor.tenant, title: f.titleIn(body) }
      this.rows.set(actor.tenant, [...(this.rows.get(actor.tenant) ?? []), row])
      this.lastCreatedId = id
      return f.created(row)
    }
    const id = f.idOf(path, body)
    const all = [...this.rows.values()].flat()
    const own = (this.rows.get(actor.tenant) ?? []).find(r => r.id === id) ?? null
    if (this.variant === 'vulnerable') return f.read(all.find(r => r.id === id) ?? null)
    return f.read(own)
  }

  async start(): Promise<void> {
    this.server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const w = this.handle(req, Buffer.concat(chunks).toString('utf8'))
        res.writeHead(w.status, w.headers)
        res.end(w.body)
      })
    })
    await new Promise<void>(r => this.server!.listen(0, '127.0.0.1', r))
    this.origin = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`
  }

  async stop(): Promise<void> {
    const server = this.server
    if (!server) return
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
}

const app = new LoopbackApp()
before(() => app.start())
after(() => app.stop())

let seq = 0
/** Sends one real request and records the wire exchange the way the host broker seals it. */
async function send(
  f: Family,
  id: string,
  actor: Actor | null,
  req: { method: string; path: string; type?: string; body?: string },
): Promise<TenancyCanaryExchange> {
  const requestHeaders: Record<string, string> = {
    ...(actor ? credentialHeader(f.carrier, actor) : {}),
    ...(req.type ? { 'content-type': req.type } : {}),
  }
  const res = await fetch(`${app.origin}${req.path}`, {
    method: req.method,
    headers: requestHeaders,
    redirect: 'manual',
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  const responseBody = await res.text()
  const responseHeaders = Object.fromEntries(res.headers.entries())
  let responseJson: unknown
  if ((responseHeaders['content-type'] ?? '').startsWith('application/json'))
    responseJson = JSON.parse(responseBody)
  let requestBody: unknown = req.body
  if (req.body !== undefined && req.type === 'application/json') requestBody = JSON.parse(req.body)
  const url = new URL(req.path, app.origin)
  return {
    exchangeId: id,
    seq: ++seq,
    origin: app.origin,
    method: req.method,
    path: req.path,
    query: Object.fromEntries(url.searchParams.entries()),
    requestHeaders,
    ...(requestBody !== undefined ? { requestBody } : {}),
    status: res.status,
    responseHeaders,
    responseBody,
    ...(responseJson !== undefined ? { responseJson } : {}),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
    credentialFingerprint: actor ? `fp-${actor.persona}` : null,
  }
}

let canarySalt = 0
const freshCanary = (): string =>
  `kovo_tc_${(0x5a17c0de + ++canarySalt).toString(16).padStart(8, '0')}${'3e9a1c7b5d2f8a4c6e0b9d1f'}`

/** Runs one paired round on the live loopback app and settles it through the real tenancy kernel. */
async function round(
  f: Family,
  variant: Variant,
): Promise<{ confirmed: boolean; rejectedBy: string | null; reason: string }> {
  app.reset(f, variant)
  const canary = freshCanary()
  const c = f.create(canary)
  const setup = await send(f, 'setup', OWNER, {
    ...c,
    path: c.path.replace('{tenant}', OWNER.tenant),
  })
  const loc = setup.responseHeaders?.['location']
  const createdId = app.lastCreatedId
  const transcript: TenancyCanaryExchange[] = [setup]
  // PRG families: the browser follows the redirect (a flash render), then the owner reads its object back.
  if (loc) {
    transcript.push(await send(f, 'follow', OWNER, { method: 'GET', path: loc }))
    transcript.push(await send(f, 'readback', OWNER, { method: 'GET', path: loc }))
  }
  if (variant === 'own_row') app.seedOwnRow(createdId)
  // The prober addresses the victim's object in its own tenant scope when the route names a tenant (compound swap).
  const p = f.probe(createdId, variant === 'own_row' ? PROBER.tenant : OWNER.tenant)
  const probe = await send(f, 'prb', PROBER, p)
  const anon = await send(f, 'anon', null, p)
  const v = judgeRecordedTenancy({
    mode: 'read',
    victimCanary: canary,
    priorRunGrants: [],
    hostMintLedger: [
      {
        canary,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...transcript, anon],
  })
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason }
}

describe('C106 W0: 7-framework polyglot object-binding paired differential (loopback wire)', () => {
  it('covers exactly 7 framework families', () => {
    assert.equal(FAMILIES.length, 7)
    assert.equal(new Set(FAMILIES.map(f => f.name)).size, 7)
  })
  for (const f of FAMILIES) {
    describe(f.name, () => {
      const tp =
        'vulnerable app: the cross-tenant read confirms (>= 1 true confirmation per framework)'
      it(tp, f.recallGapAtHead === null ? {} : { todo: f.recallGapAtHead }, async () => {
        const v = await round(f, 'vulnerable')
        assert.equal(
          v.rejectedBy,
          'effect_policy_open',
          `${f.name}: expected a confirmed cross-tenant read, got ${v.reason}`,
        )
      })
      it('patched clean twin: the tenant-checked refusal rejects (0.0% FP)', async () => {
        const v = await round(f, 'patched')
        assert.equal(v.confirmed, false, `${f.name}: patched clean twin confirmed (${v.reason})`)
        assert.ok(v.rejectedBy, `${f.name}: rejection names no rule`)
      })
      it("own-row clean twin: a 200 serving the prober's own same-id row rejects (0.0% FP)", async () => {
        const v = await round(f, 'own_row')
        assert.equal(v.confirmed, false, `${f.name}: own-row clean twin confirmed (${v.reason})`)
        assert.ok(v.rejectedBy, `${f.name}: rejection names no rule`)
      })
    })
  }
})
