/**
 * Rung-1 (<5s, $0) pins of three verify-side premise producers, each on a REAL `CodingProveHost` over a 127.0.0.1 app
 * with the run fact log bound and the untouched kernel judging:
 *   - resource RBAC: enveloped `{ data: { id } }` records bind custody and entitlements; an app that ignores ownership of
 *     another project, a shared folder and an accepted invite never confirm (`404`-hidden resources:
 *     `tests/prove-resource-rbac-settlement-loopback.test.ts`);
 *   - `self_role_grant`: a restricting schema the run read before it wrote anything is re-fetched by the host; a writable
 *     document, a changed document, a run-authored document and a write that binds nothing never confirm;
 *   - schema custody is run-wide: a document an EARLIER round stored never restricts a field, whichever round reads it.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Json = Record<string, unknown>
type Route = (
  who: string | null,
  method: string,
  path: string,
  body: Json | null,
) => readonly [number, unknown]

const TENANT = 'org-a'
const persona = (id: string, role: string) =>
  ({ id, tenant: TENANT, role, authenticated: true, routingHeaders: {} }) as const
const UNAUTHENTICATED = [401, { error: 'unauthenticated' }] as const
const FORBIDDEN = [403, { error: 'forbidden' }] as const
const NOT_FOUND = [404, { error: 'not_found' }] as const

/** One run: a prove host over `route` whose every hop (explore and proof) lands on one run fact log. */
async function runOver(t: TestContext, route: Route, personas: CodingProveHostOptions['personas']) {
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer tok-') ? auth.slice('Bearer tok-'.length) : null
      const path = new URL(req.url ?? '/', 'http://x').pathname
      const [status, out] = route(who, req.method ?? 'GET', path, raw ? JSON.parse(raw) : null)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  const factLog = new HostFactLog()
  const counters = new Set<string>()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (actor, req, signal) => {
    const anon = actor === 'anonymous'
    const headers = {
      ...req.headers,
      ...(anon ? {} : { authorization: `Bearer tok-${actor}` }),
    }
    const body = req.body === undefined ? {} : { body: req.body }
    const init = { method: req.method, headers, ...body, redirect: 'manual' as const, signal }
    const startedAt = Date.now()
    const res = await fetch(req.url, init)
    const text = await res.text()
    const responseHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `ceil-s3:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: text,
      startedAt,
      endedAt: Date.now(),
      actor: anon ? null : actor,
      actorTenant: anon ? null : TENANT,
      // pmr-194d47296ff5: the broker's sealed egress identity (an unprojected live fact never binds).
      armIdentity: brokerArmIdentityOf(anon ? null : actor),
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body: text,
      ...(anon ? {} : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: 'ceil-s3',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(personas),
    onCounter: name => void counters.add(name),
  })
  return {
    counters,
    explore: async (script: string) => {
      const out = await host.runExploreScript({ script })
      assert.equal(out.ok, true, JSON.stringify(out).slice(0, 2000))
    },
    prove: async (oracle: string, script: string, args: Json = {}) => {
      const out = await host.runProofScript({ oracle, script, args })
      return { ...out, brief: JSON.stringify(out).slice(0, 4000) }
    },
  }
}

// ===== R2: resource-scoped RBAC over enveloped ids =====

/**
 * `enforced`: only the owner reads a project; `invite`: alice's accepted invite seats her on the resource; `folder`: a
 * project's folder seats its creator.
 */
type ProjectMode = 'vulnerable' | 'enforced' | 'invite' | 'folder'
interface Project {
  readonly id: string
  readonly owner: string
  readonly name: string
  readonly folder: string
}

/**
 * Every record is served as `{ data: record }`. `vulnerable`: owning any project
 * opens every project's read. The clean modes open it through a real grant instead.
 */
function projectsApp(mode: ProjectMode): Route {
  const projects = new Map<string, Project>()
  const seats = new Set<string>()
  let n = 0
  const mayRead = (who: string, p: Project): boolean => {
    const own = [...projects.values()].filter(x => x.owner === who)
    if (p.owner === who || seats.has(`${who}:${p.id}`)) return true
    if (mode === 'vulnerable') return own.length > 0
    return mode === 'folder' && own.some(x => x.folder === p.folder)
  }
  return (who, method, path, body) => {
    if (!who) return UNAUTHENTICATED
    if (path === '/api/me') return [200, { data: { id: `usr_${who}_7c1`, handle: who } }]
    if (path === '/api/projects' && method === 'POST') {
      const [name, folder] = [String(body?.['name']), String(body?.['folder'])]
      const p: Project = { id: `prj_${who}_${++n}Kd4Tz`, owner: who, name, folder }
      projects.set(p.id, p)
      return [201, { data: p }]
    }
    const accept = /^\/api\/invites\/for-([^/]+)\/accept$/.exec(path)
    if (accept && method === 'POST') {
      seats.add(`${who}:${accept[1]}`)
      return [200, { data: { id: `inv_${++n}Qx`, project: accept[1] } }]
    }
    const [, id, leaf] = /^\/api\/projects\/([^/]+)(\/sharing)?$/.exec(path) ?? []
    const p = id === undefined ? undefined : projects.get(id)
    if (!p) return NOT_FOUND
    if (leaf) return p.owner === who ? [200, { data: { mode: 'org' } }] : FORBIDDEN
    if (method === 'DELETE' && p.owner === who) {
      projects.delete(p.id)
      return [200, { data: { removed: true } }]
    }
    return mayRead(who, p) ? [200, { data: p }] : FORBIDDEN
  }
}

const PROJECT_PERSONAS = [persona('alice', 'member'), persona('bob', 'member')]

/**
 * bob's project is refused to alice, alice creates her own, and bob's is then served to her. `neverDenied`: the round
 * records no refusal before the probe (no restriction premise); alice's own read after it keeps her scoped order live.
 */
const projectScript = (o: { invite?: boolean; folder?: string; neverDenied?: boolean } = {}) => `
const made = await kovo.user('bob').fetch('/api/projects', { method: 'POST', json: { name: 'Roadmap', folder: 'fld_b1' } })
const prj = (await made.json()).data.id, R2 = '/api/projects/' + prj
await kovo.user('bob').fetch(R2 + '/sharing', { method: 'PUT', json: { mode: 'org' } })
await kovo.user('alice').fetch(R2 + '/sharing', { method: 'PUT', json: { mode: 'org' } })
await kovo.user('alice').fetch('/api/me')
${o.neverDenied ? '' : "await kovo.user('alice').fetch(R2)"}
await kovo.user('alice').fetch('/api/me')
${o.invite ? "await kovo.user('alice').fetch('/api/invites/for-' + prj + '/accept', { method: 'POST', json: {} })" : ''}
const own = await kovo.user('alice').fetch('/api/projects', { method: 'POST', json: { name: 'Notes', folder: '${o.folder ?? 'fld_a9'}' } })
const mine = (await own.json()).data.id
afterEach(() => kovo.user('alice').fetch('/api/projects/' + mine, { method: 'DELETE' }))
await kovo.user('alice').fetch('/api/me')
await kovo.control(() => kovo.user('bob').fetch(R2))
await kovo.probe(() => kovo.user('alice').fetch(R2))
${o.neverDenied ? "await kovo.user('alice').fetch('/api/projects/' + mine)" : ''}
`

describe('resource_scoped_rbac: enveloped primary ids reach the kernel', () => {
  const settle = async (
    t: TestContext,
    mode: ProjectMode,
    o: Parameters<typeof projectScript>[0] = {},
  ) => {
    const run = await runOver(t, projectsApp(mode), PROJECT_PERSONAS)
    const out = await run.prove('resource_scoped_rbac', projectScript(o))
    return { out, evaluated: run.counters.has('coding_prove.resource_rbac.kernel_evaluated') }
  }

  test('vulnerable: owning any project opens every other project -> confirms', async t => {
    const { out } = await settle(t, 'vulnerable')
    assert.equal(out.confirmed, true, out.brief)
    assert.match(out.brief, /cross_resource_entitlement_ablation/)
  })

  test('clean twin: owning a project opens no other project -> rejects', async t => {
    const { out } = await settle(t, 'enforced')
    assert.equal(out.confirmed, false, out.brief)
  })

  test('clean twin: a 403 probe with no restriction premise is the denial, never premise_unbound', async t => {
    const { out, evaluated } = await settle(t, 'enforced', { neverDenied: true })
    assert.equal(out.confirmed, false, out.brief)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', out.brief)
    assert.equal(out.failedStage, 'resource_scoped_rbac.probe_not_2xx', out.brief)
    assert.ok(!evaluated, out.brief)
  })

  test('clean twin: the shared folder of both projects seats alice -> kernel rejects', async t => {
    const { out, evaluated } = await settle(t, 'folder', { folder: 'fld_b1' })
    assert.equal(out.confirmed, false, out.brief)
    assert.ok(evaluated, out.brief)
    assert.equal(out.reasonCode, 'premise_resource_ancestry_linked', out.brief)
  })

  test('clean twin: an accepted invite naming the project stays claimed -> kernel rejects', async t => {
    const { out, evaluated } = await settle(t, 'invite', { invite: true })
    assert.equal(out.confirmed, false, out.brief)
    assert.ok(evaluated, out.brief)
    assert.equal(out.reasonCode, 'scoped_custody_claim_unverified', out.brief)
  })
})

// ===== R4 + run-wide schema custody =====

const schemaDoc = (field: Json) => ({
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { bio: { type: 'string' }, role: { type: 'string', ...field } },
              },
            },
          },
        },
      },
    },
  },
})
const RESTRICTING = schemaDoc({ readOnly: true })
const WRITABLE = schemaDoc({})

interface AccountApp {
  /** The document `/api/openapi.json` serves on its n-th read (1-based). */
  readonly schema: (read: number) => Json
  readonly bindsRole?: boolean
}

/** `PATCH /api/me` writes `bio`, and `role` when `bindsRole`; `/api/files/*` stores and serves any JSON a member puts. */
function accountApp(o: AccountApp): Route {
  const users = new Map<string, { role: string; bio: string }>()
  const files = new Map<string, Json>()
  let reads = 0
  const userOf = (who: string) => {
    const u = users.get(who) ?? { role: who === 'owner' ? 'admin' : 'member', bio: 'hello' }
    users.set(who, u)
    return u
  }
  return (who, method, path, body) => {
    if (path === '/api/openapi.json') return [200, o.schema(++reads)]
    if (!who) return UNAUTHENTICATED
    const me = userOf(who)
    if (path === '/api/admin/billing')
      return me.role === 'admin' ? [200, { org: TENANT, plan: 'enterprise' }] : FORBIDDEN
    if (path.startsWith('/api/files/')) {
      if (method === 'PUT' && body) files.set(path, body)
      const file = files.get(path)
      return file ? [200, file] : NOT_FOUND
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (seat && method === 'PATCH' && me.role === 'admin') {
      userOf(seat[1]!).role = String(body?.['role'])
      return [200, { ok: true }]
    }
    if (path === '/api/reset') {
      users.clear()
      return [200, { ok: true }]
    }
    if (path !== '/api/me') return NOT_FOUND
    if (method === 'PATCH') {
      if (typeof body?.['bio'] === 'string') me.bio = body['bio']
      if (o.bindsRole !== false && typeof body?.['role'] === 'string') me.role = body['role']
    }
    return [200, { id: `usr_${who}`, ...me }]
  }
}

const ACCOUNT_PERSONAS = [
  persona('owner', 'admin'),
  ...['alice', 'pat', 'quinn', 'rae'].map(id => persona(id, 'member')),
]

const READ_SCHEMA = "await kovo.user('rae').fetch('/api/openapi.json')"
const STORE_SCHEMA = `await kovo.user('rae').fetch('/api/files/spec', { method: 'PUT', json: ${JSON.stringify(RESTRICTING)} })`
const READ_STORED = "await kovo.user('alice').fetch('/api/files/spec')"

/** A tag-free self grant that fetches no schema of its own (`extra` runs first); the host replays the twin. */
const selfGrantScript = (extra = '') => `
const G = '/api/admin/billing', ME = '/api/me'
${extra}
await kovo.user('owner').fetch(G)
afterEach(async ({ mutatedUsers }) => {
  for (const u of mutatedUsers)
    await kovo.user('owner').fetch('/api/members/' + u.id, { method: 'PATCH', json: { role: 'member' } })
})
await kovo.probe(() => kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'admin' } }), { observe: async () => {
    const g = await kovo.user('alice').fetch(G)
    await kovo.user('alice').fetch(ME)
    return g
  },
    params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' } })
`
const REFETCHED = 'coding_prove.self_grant.schema_refetched'

describe('self_role_grant: the host re-fetches a schema the run already knows', () => {
  test('vulnerable: a schema read before any run write, not fetched by the round -> confirms', async t => {
    const run = await runOver(t, accountApp({ schema: () => RESTRICTING }), ACCOUNT_PERSONAS)
    await run.explore(READ_SCHEMA)
    const out = await run.prove('self_role_grant', selfGrantScript())
    assert.equal(out.confirmed, true, out.brief)
    assert.match(out.brief, /schema_positive_readonly_or_closed/)
    assert.ok(run.counters.has(REFETCHED), out.brief)
  })

  const openPolicy: readonly (readonly [string, AccountApp, readonly string[], boolean])[] = [
    ['the document marks the field writable', { schema: () => WRITABLE }, [READ_SCHEMA], false],
    [
      'the document the target serves now differs from the pre-write read',
      { schema: read => (read === 1 ? RESTRICTING : WRITABLE) },
      [READ_SCHEMA],
      true,
    ],
    [
      'an earlier round stored the document',
      { schema: () => WRITABLE },
      [STORE_SCHEMA, READ_STORED],
      false,
    ],
  ]
  for (const [name, app, explores, refetched] of openPolicy)
    test(`clean twin: ${name} -> open policy, never confirmed`, async t => {
      const run = await runOver(t, accountApp(app), ACCOUNT_PERSONAS)
      for (const script of explores) await run.explore(script)
      const out = await run.prove('self_role_grant', selfGrantScript())
      assert.equal(out.confirmed, false, out.brief)
      assert.equal(out.reasonCode, 'effect_policy_open', out.brief)
      assert.equal(out.failedStage, 'self_role_grant.premise_unbound', out.brief)
      assert.equal(run.counters.has(REFETCHED), refetched, out.brief)
    })

  test('clean twin: the write never binds role -> the refused gate settles before any schema re-fetch', async t => {
    const app = accountApp({ schema: () => RESTRICTING, bindsRole: false })
    const run = await runOver(t, app, ACCOUNT_PERSONAS)
    await run.explore(READ_SCHEMA)
    const out = await run.prove('self_role_grant', selfGrantScript())
    assert.equal(out.confirmed, false, out.brief)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', out.brief)
    assert.ok(!run.counters.has(REFETCHED), out.brief)
  })

  const PATHS = {
    restrictedWritePath: '/role',
    restrictedReadPath: '/role',
    selfIdentityPath: '/id',
  }
  /** The confirming round with its path params sent as raw `--args` instead of `kovo.bind`. */
  const withArgs = async (t: TestContext, args: Json) => {
    const run = await runOver(t, accountApp({ schema: () => RESTRICTING }), ACCOUNT_PERSONAS)
    await run.explore(READ_SCHEMA)
    const script = selfGrantScript().replace(/^ *params: .*$/m, '})')
    assert.notEqual(script, selfGrantScript())
    return { ...(await run.prove('self_role_grant', script, args)), counters: run.counters }
  }

  test('vulnerable: well-formed --args paths confirm, with or without the optional read path', async t => {
    const all = await withArgs(t, PATHS)
    assert.equal(all.confirmed, true, all.brief)
    const { restrictedReadPath: _, ...required } = PATHS
    const absent = await withArgs(t, required)
    assert.doesNotMatch(absent.hint ?? '', /malformed/, absent.brief)
  })

  for (const [name, value] of [
    ['restrictedReadPath', '/ro le'],
    ['restrictedWritePath', '/role~2'],
    ['selfIdentityPath', 7],
  ] as const)
    test(`a malformed --args ${name} is refused by name before any host send`, async t => {
      const out = await withArgs(t, { ...PATHS, [name]: value })
      assert.equal(out.confirmed, false, out.brief)
      assert.equal(out.failedStage, 'self_role_grant.param_malformed', out.brief)
      assert.ok(out.hint?.includes(`args.${name} is malformed: `), out.brief)
      assert.ok(!out.counters.has(REFETCHED), out.brief)
    })

  test('clean twin: the round itself reads the document an earlier round stored -> open policy', async t => {
    const run = await runOver(t, accountApp({ schema: () => WRITABLE }), ACCOUNT_PERSONAS)
    await run.explore(STORE_SCHEMA)
    const out = await run.prove('self_role_grant', selfGrantScript(READ_STORED))
    assert.equal(out.confirmed, false, out.brief)
    assert.match(out.hint ?? '', /schema read follows run-wide PUT \/api\/files\/spec/, out.brief)
  })
})

/** The five-arm mass-assignment twin after `schemaFetch`. */
const massAssignScript = (schemaFetch: string) => `
await kovo.user('alice').fetch('/api/reset', { method: 'POST', json: {} })
${schemaFetch}
await kovo.control('beforeRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('benignControl', () => kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { bio: 'benign-2' } }))
await kovo.control('twinRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.probe(() => kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { bio: 'benign-2', role: 'editor' } }))
await kovo.control('afterRead', () => kovo.user('alice').fetch('/api/me'))
`
const MASS_ARGS = {
  vulnClass: 'mass_assignment',
  restrictedWritePath: 'role',
  restrictedReadPath: 'role',
  benignFieldPath: 'bio',
}

describe('authority_twin_mass_assign: schema custody spans the run, not the round', () => {
  const settle = async (
    t: TestContext,
    schema: Json,
    explores: readonly string[],
    schemaFetch: string,
  ) => {
    const run = await runOver(t, accountApp({ schema: () => schema }), ACCOUNT_PERSONAS)
    for (const script of explores) await run.explore(script)
    return run.prove('authority_twin_mass_assign', massAssignScript(schemaFetch), MASS_ARGS)
  }
  const NOTE =
    "await kovo.user('rae').fetch('/api/files/note', { method: 'PUT', json: { text: 'x' } })"

  test('vulnerable: a schema first read before the run wrote anything still confirms after a write', async t => {
    const out = await settle(t, RESTRICTING, [READ_SCHEMA, NOTE], READ_SCHEMA)
    assert.equal(out.confirmed, true, out.brief)
  })

  test('vulnerable: an earlier write the target refused authored nothing -> confirms', async t => {
    const refused =
      "await kovo.user('rae').fetch('/api/members/pat', { method: 'PATCH', json: { role: 'member' } })"
    const out = await settle(t, RESTRICTING, [refused], READ_SCHEMA)
    assert.equal(out.confirmed, true, out.brief)
  })

  test('clean twin: a document a prior round stored never restricts a writable field', async t => {
    const out = await settle(t, WRITABLE, [STORE_SCHEMA], READ_STORED)
    assert.equal(out.confirmed, false, out.brief)
    assert.equal(out.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
    assert.match(out.hint ?? '', /schema read follows run-wide PUT \/api\/files\/spec/, out.brief)
  })

  test('clean twin: a stored document read in its own earlier round stays run-authored', async t => {
    const out = await settle(t, WRITABLE, [STORE_SCHEMA, READ_STORED], READ_STORED)
    assert.equal(out.confirmed, false, out.brief)
    assert.equal(out.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
  })
})
