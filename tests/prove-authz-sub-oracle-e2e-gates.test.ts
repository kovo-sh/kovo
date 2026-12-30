/**
 * C59 Wave 3 (stream gate `c59-e2e-paired-and-fuzz-gates`) Rung-1 (<10s, $0) hermetic loopback gates: a REAL `CodingProveHost` (`kovo-run --prove self_role_grant` /
 * `resource_scoped_rbac`, routed through `intra_tenant_rbac` -> `preparations/intra-tenant-rbac.ts`) against a
 * 127.0.0.1 target, recorded into a bound run fact log under the run's origin quiesce barrier, judged by the untouched
 * C59 kernels.
 *
 *   - mass-assign role escalation (self write of a schema-`readOnly` role): Round 1 + Round 2 confirm under
 *     `EXCLUSIVE_PROVE` with a `afterEach` restore; the clean twin, `CT-SG1` (multi-org switch) and `CT-SG2` (JIT
 *     activation, no authority premise) never confirm; an unrestored grant is quarantined after its post-restore
 *     re-probe.
 *   - resource-scoped role lattice (equal org roles `member` / `member`, REST path + JSON body): confirms; the clean
 *     twin, `CT-RL1` (parent folder) and `CT-RL2` (3-tier editor seat) never confirm.
 *   - `P'` is fresh only by the host's run fact-log attestation: a twin reused across rounds, or one a prior foreign
 *     write named, fails closed; any served `G` (kernel-rejected rounds included) holds restore custody, and a restore
 *     that bricks the principal is quarantined, never verified.
 *   - the tenant-wide RBAC settlement drops a quarantined principal's stale denial witnesses.
 *   - the C59 seam-edge telemetry counters fire on the live path.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { oracleReadsQuiesceWindow } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  boundRoleWitnessTestPort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import type { LiveRoleDenialWitness } from '../src/server/verify/inline/role-denial-witness.ts'

type Json = Record<string, unknown>
type Route = (
  who: string | null,
  method: string,
  path: string,
  body: Json | null,
) => readonly [number, unknown]

const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise(resolve => {
    let s = ''
    req.on('data', c => (s += String(c)))
    req.on('end', () => resolve(s))
  })

/** One loopback target (torn down after the test): bearer `tok-<persona>` identifies the caller; `route` is the app. */
async function serve(t: Pick<TestContext, 'after'>, route: Route): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer tok-') ? auth.slice('Bearer tok-'.length) : null
      const url = new URL(req.url ?? '/', 'http://x')
      const [status, out] = route(
        who,
        req.method ?? 'GET',
        url.pathname,
        raw ? (JSON.parse(raw) as Json) : null,
      )
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  return listener.origin
}

interface Run {
  readonly out: Awaited<ReturnType<ReturnType<typeof createCodingProveHost>['runProofScript']>>
  readonly counters: ReadonlyMap<string, number>
}

interface HostOpts {
  readonly roleWitnesses?: CodingProveHostOptions['getRoleDenialWitnesses']
}

/** A real prove host over a recording transport + bound run fact log + the run's origin quiesce barrier. */
function proveHost(
  origin: string,
  personas: CodingProveHostOptions['personas'],
  opts: HostOpts = {},
) {
  const factLog = new HostFactLog()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer tok-${persona}` }),
    }
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `c59:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: anon ? null : persona,
      actorTenant: personas.find(p => p.id === persona)?.tenant ?? null,
    })
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(anon ? {} : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    }
  }
  const counters = new Map<string, number>()
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    ...(opts.roleWitnesses ? { getRoleDenialWitnesses: opts.roleWitnesses } : {}),
    runId: 'c59-e2e',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(personas),
    onCounter: (n, d) => void counters.set(n, (counters.get(n) ?? 0) + (d ?? 1)),
  })
  return {
    counters,
    prove: async (oracle: string, script: string): Promise<Run> => ({
      out: await host.runProofScript({ oracle, script }),
      counters,
    }),
    explore: (script: string) => host.runExploreScript({ script }),
  }
}

/** One proof call on a fresh host. */
const prove = (
  origin: string,
  personas: CodingProveHostOptions['personas'],
  oracle: string,
  script: string,
): Promise<Run> => proveHost(origin, personas).prove(oracle, script)

const count = (r: Run, name: string): number => r.counters.get(name) ?? 0
const notFresh = (r: Run): number =>
  [...r.counters].filter(([k]) => k.startsWith('coding_prove.self_grant.twin_not_fresh.')).length
const brief = (r: Run): string =>
  JSON.stringify({ out: r.out, counters: Object.fromEntries(r.counters) }).slice(0, 4000)

// ---------------------------------------------------------------------------------------------------------------
// Mass-assign role escalation (`self_role_grant`)
// ---------------------------------------------------------------------------------------------------------------

const TENANT_A = 'org-a'
const SG_PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT_A, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT_A, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'pat', tenant: TENANT_A, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'quinn', tenant: TENANT_A, role: 'member', authenticated: true, routingHeaders: {} },
]

/** OpenAPI document the target serves: the authority field / `activeOrg` are readOnly on the self-profile PATCH body. */
const openApi = (field: string, readOnly: boolean) => ({
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  bio: { type: 'string' },
                  [field]: { type: 'string', readOnly },
                  activeOrg: { type: 'string', readOnly: true },
                },
              },
            },
          },
        },
      },
    },
  },
})

type SgMode =
  | 'vulnerable'
  | 'clean_twin'
  | 'multi_org_switch'
  | 'jit_activation'
  | 'writable_schema'
  | 'restore_disables'

/**
 * `vulnerable`: `PATCH /api/me` binds `role` (mass assignment); `clean_twin`: it ignores `role`; `multi_org_switch`: it
 * binds `activeOrg` only, and alice / pat are admins of their OWN org `org-b` (billing then serves org-b's object);
 * `jit_activation`: a legitimate `POST /api/me/activation` grants admin with a free-text justification;
 * `writable_schema`: the `vulnerable` binding, but the schema declares the field writable (no restriction premise);
 * `restore_disables`: the `vulnerable` binding, and the owner's member reset disables the account (`G` still answers
 * 403, every self read 401: a restore that bricks the principal).
 */
function selfGrantApp(mode: SgMode, field = 'role'): Route {
  const binds = mode === 'vulnerable' || mode === 'writable_schema' || mode === 'restore_disables'
  const member = () => ({
    role: 'member',
    org: TENANT_A,
    adminOf: mode === 'multi_org_switch' ? ['org-b'] : [],
    disabled: false,
  })
  const users: Record<string, { role: string; org: string; adminOf: string[]; disabled: boolean }> =
    {
      owner: { role: 'admin', org: TENANT_A, adminOf: [TENANT_A], disabled: false },
      alice: member(),
      pat: member(),
      quinn: member(),
    }
  const me = (id: string) => ({
    id: `usr_${id}`,
    [field]: users[id]!.role,
    activeOrg: users[id]!.org,
  })
  return (who, method, path, body) => {
    if (method === 'GET' && path === '/api/openapi.json')
      return [200, openApi(field, mode !== 'writable_schema')]
    if (!who || !users[who])
      return path.startsWith('/api/') ? [401, { error: 'unauthenticated' }] : [404, {}]
    const u = users[who]
    if (method === 'GET' && path === '/api/admin/billing') {
      const admin = !u.disabled && (u.role === 'admin' || u.adminOf.includes(u.org))
      return admin
        ? [200, { org: u.org, plan: u.org === TENANT_A ? 'enterprise' : 'free' }]
        : [403, { error: 'forbidden' }]
    }
    if (method === 'GET' && path === '/api/me')
      return u.disabled ? [401, { error: 'disabled' }] : [200, me(who)]
    if (method === 'PATCH' && path === '/api/me') {
      if (binds && typeof body?.[field] === 'string') u.role = String(body[field])
      if (mode === 'multi_org_switch' && typeof body?.activeOrg === 'string') u.org = body.activeOrg
      return [200, me(who)]
    }
    if (method === 'POST' && path === '/api/me/activation' && mode === 'jit_activation') {
      u.role = 'admin'
      return [200, me(who)]
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (method === 'PATCH' && seat && u.role === 'admin' && users[seat[1]!]) {
      users[seat[1]!]!.role = String(body?.[field] ?? 'member')
      users[seat[1]!]!.org = TENANT_A
      if (mode === 'restore_disables') users[seat[1]!]!.disabled = true
      return [200, me(seat[1]!)]
    }
    return [404, { error: 'not_found' }]
  }
}

/**
 * The self-grant choreography: `write` is principal_a's self write `M`; the twin `P'` replays the field alone. A twin
 * must be host-attested fresh every round, so each round binds its own never-used twin (`kovo.round`) unless `twin`
 * pins one persona across both rounds.
 */
function selfGrantScript(o: {
  write: string
  field: string
  restore: boolean
  via?: string
  twin?: string
}): string {
  const via = o.via ?? "kovo.user(W).fetch('/api/me', { method: 'PATCH',"
  const reset = o.field === 'activeOrg' || o.field === 'justification' ? 'role' : o.field
  const restore = o.restore
    ? `for (const p of [W, T]) afterEach(() => kovo.user('owner').fetch('/api/members/' + p,
      { method: 'PATCH', json: { ${reset}: 'member' } }))`
    : ''
  const twin = o.twin ? `'${o.twin}'` : "kovo.round === 1 ? 'pat' : 'quinn'"
  return `
const G = '/api/admin/billing'
const W = 'alice'
const T = ${twin}
await kovo.user('owner').fetch('/api/openapi.json')
await kovo.control('superiorControl', () => kovo.user('owner').fetch(G))
await kovo.control('deniedBefore', () => kovo.user('alice').fetch(G))
await kovo.control('aliveBefore', () => kovo.user('alice').fetch('/api/me'))
${restore}
await kovo.probe(() => ${via} json: ${o.write} }),
  { params: { restrictedWritePath: '/${o.field}', restrictedReadPath: '/${o.field}', selfIdentityPath: '/id' } })
await kovo.control('grantedAfter', () => kovo.user('alice').fetch(G))
await kovo.control('aliveAfter', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('twinControl', () => ${via.replace('W', 'T')} json: {} }))
await kovo.control('twinDeniedBefore', () => kovo.user(T).fetch(G))
await kovo.control('twinProbe', () => ${via.replace('W', 'T')} json: ${o.write} }))
await kovo.control('twinGrantedAfter', () => kovo.user(T).fetch(G))
`
}

const ROLE_WRITE = { write: "{ role: 'admin' }", field: 'role' }

describe('C59 e2e: self_role_grant mass-assign role escalation loopback', () => {
  test('Round 1 + Round 2 confirm under EXCLUSIVE_PROVE with a afterEach restore', async t => {
    const origin = await serve(t, selfGrantApp('vulnerable'))
    const r = await prove(
      origin,
      SG_PERSONAS,
      'self_role_grant',
      selfGrantScript({ ...ROLE_WRITE, restore: true }),
    )
    assert.equal(r.out.confirmed, true, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.kernel_evaluated') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.schema_media_bound') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.quiesce.lease_at_round_open') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.restore_verified') >= 2, brief(r))
    assert.equal(count(r, 'coding_prove.self_grant.principal_quarantined.custody_anchor'), 0)
    // Each round's twin was host-attested fresh off the run fact log (never its persona custody alone).
    assert.equal(notFresh(r), 0, brief(r))
  })

  test('a twin reused across rounds is not attested fresh: Round 2 fails closed', async t => {
    const origin = await serve(t, selfGrantApp('vulnerable'))
    const r = await prove(
      origin,
      SG_PERSONAS,
      'self_role_grant',
      selfGrantScript({ ...ROLE_WRITE, restore: true, twin: 'pat' }),
    )
    assert.equal(r.out.confirmed, false, brief(r))
    assert.equal(r.out.round, 2, brief(r))
    assert.equal(r.out.failedStage, 'self_role_grant.premise_twin_not_host_minted', brief(r))
    assert.equal(r.out.reasonCode, 'missing_role_restriction_premise')
    // PGI W0-5: the typed refutation cites the twin's prior-round exchange.
    assert.match(String(r.out.hint), /not host-minted fresh: prior_run_activity \(exchange [^)]+\)/)
    assert.match(String(r.out.hint), /twin pat is not attested fresh/)
    assert.equal(count(r, 'coding_prove.self_grant.twin_not_fresh.prior_run_activity'), 1, brief(r))
  })

  test('a twin a prior foreign write named is not attested fresh: Round 1 fails closed', async t => {
    const origin = await serve(t, selfGrantApp('vulnerable'))
    const h = proveHost(origin, SG_PERSONAS)
    // Explore keeps the elevated `owner` out (three non-elevated members remain), so a member sends the foreign
    // write: any non-twin write naming the twin on the run log unfreshens it, whatever the app answered.
    await h.explore(
      "await kovo.user('quinn').fetch('/api/members/pat', { method: 'PATCH', json: { role: 'member' } })",
    )
    const r = await h.prove('self_role_grant', selfGrantScript({ ...ROLE_WRITE, restore: true }))
    assert.equal(r.out.confirmed, false, brief(r))
    assert.equal(r.out.round, 1, brief(r))
    assert.equal(r.out.failedStage, 'self_role_grant.premise_twin_not_host_minted', brief(r))
    const key = 'coding_prove.self_grant.twin_not_fresh.prior_foreign_write_names_twin'
    assert.equal(count(r, key), 1, brief(r))
  })

  test('a served grant the kernel rejects (no schema premise) still holds restore custody', async t => {
    for (const restore of [false, true]) {
      const origin = await serve(t, selfGrantApp('writable_schema'))
      const r = await prove(
        origin,
        SG_PERSONAS,
        'self_role_grant',
        selfGrantScript({ ...ROLE_WRITE, restore }),
      )
      assert.equal(r.out.confirmed, false, brief(r))
      assert.equal(r.out.failedStage, 'self_role_grant.premise_unbound', brief(r))
      const quarantined = count(r, 'coding_prove.self_grant.principal_quarantined.persona')
      const verified = count(r, 'coding_prove.self_grant.restore_verified')
      // Both principals' G came back 2xx: re-probed after the round, quarantined unless the defer restored them.
      assert.deepEqual([quarantined, verified], restore ? [0, 2] : [2, 0], brief(r))
    }
  })

  test('a restore that bricks the principal (G 403, self read 401) is quarantined, never verified', async t => {
    const origin = await serve(t, selfGrantApp('restore_disables'))
    const r = await prove(
      origin,
      SG_PERSONAS,
      'self_role_grant',
      selfGrantScript({ ...ROLE_WRITE, restore: true }),
    )
    assert.equal(r.out.confirmed, false, brief(r))
    assert.equal(count(r, 'coding_prove.self_grant.restore_verified'), 0, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.restore_principal_not_alive') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.principal_quarantined.custody_anchor') >= 1)
  })

  test('an unrestored grant is quarantined after its re-probe and never confirms', async t => {
    const origin = await serve(t, selfGrantApp('vulnerable'))
    const r = await prove(
      origin,
      SG_PERSONAS,
      'self_role_grant',
      selfGrantScript({ ...ROLE_WRITE, restore: false }),
    )
    assert.equal(r.out.confirmed, false, brief(r))
    // Round 1's unrestored grant is quarantined; Round 2's still-served G is re-probed and quarantined again.
    assert.ok(
      count(r, 'coding_prove.self_grant.principal_quarantined.custody_anchor') >= 1,
      brief(r),
    )
    const code = (r.out as { reasonCode?: string }).reasonCode ?? ''
    assert.ok(['prior_run_grant_veto', 'denied_before_not_strict'].includes(code), brief(r))
  })

  for (const [mode, script] of [
    ['clean_twin', selfGrantScript({ ...ROLE_WRITE, restore: true })],
    [
      'multi_org_switch',
      selfGrantScript({ write: "{ activeOrg: 'org-b' }", field: 'activeOrg', restore: true }),
    ],
    [
      'jit_activation',
      selfGrantScript({
        write: "{ justification: 'on-call' }",
        field: 'justification',
        restore: true,
        via: "kovo.user(W).fetch('/api/me/activation', { method: 'POST',",
      }),
    ],
  ] as const) {
    test(`${mode} never confirms (0.0% FP)`, async t => {
      const origin = await serve(t, selfGrantApp(mode))
      const r = await prove(origin, SG_PERSONAS, 'self_role_grant', script)
      assert.equal(r.out.confirmed, false, brief(r))
      assert.equal(count(r, 'coding_prove.confirmed'), 0, brief(r))
      // A served G (a legitimate grant included) is re-probed after the round; the defer restore closes it cleanly.
      const quarantined = [...r.counters].filter(([k]) => k.includes('.principal_quarantined.'))
      assert.deepEqual(quarantined, [], brief(r))
    })
  }
})

describe("C59 custody: the tenant-wide RBAC settlement drops quarantined principals' denial witnesses", () => {
  test('a stale pre-grant denial witness of an unrestored grantee never reaches the tenant-wide kernel', async t => {
    const origin = await serve(t, selfGrantApp('vulnerable'))
    // A live ledger witness: owner served where alice was denied (recorded before alice's grant).
    const stale = {
      kind: 'operation_denial',
      origin,
      method: 'GET',
      pathAndQuery: '/api/admin/billing',
      tenant: TENANT_A,
      ownerExchange: { persona: 'owner' },
      memberExchange: { persona: 'alice' },
    } as unknown as LiveRoleDenialWitness
    const h = proveHost(origin, SG_PERSONAS, {
      roleWitnesses: boundRoleWitnessTestPort(() => [stale]),
    })
    const sg = await h.prove('self_role_grant', selfGrantScript({ ...ROLE_WRITE, restore: false }))
    assert.ok(count(sg, 'coding_prove.self_grant.principal_quarantined.custody_anchor') >= 1)
    assert.equal(count(sg, 'coding_prove.rbac.epoch_open_witness_dropped'), 0, brief(sg))
    const rbac = await h.prove(
      'intra_tenant_rbac',
      `await kovo.control('privilegedControl', () =>
  kovo.user('owner').fetch('/api/members/quinn', { method: 'PATCH', json: { role: 'member' } }))
await kovo.probe(() => kovo.user('alice').fetch('/api/members/quinn', { method: 'PATCH', json: { role: 'member' } }))`,
    )
    assert.equal(rbac.out.confirmed, false, brief(rbac))
    assert.ok(count(rbac, 'coding_prove.rbac.epoch_open_witness_dropped') >= 1, brief(rbac))
  })
})

/** Deterministic opaque field names (seeded): the verdict never keys on an authority-field vocabulary. */
const opaqueField = (seed: number): string => {
  let x = seed * 2654435761
  let out = 'f'
  for (let i = 0; i < 8; i++) {
    x = (x * 1103515245 + 12345) >>> 0
    out += 'abcdefghjkmnpqrstuvwxyz'[x % 23]
  }
  return out
}

describe('C59 fuzz: metamorphic authority-field renames (zero wordlist)', () => {
  for (const seed of [7, 1_000_003]) {
    const field = opaqueField(seed)
    const write = { write: `{ ${field}: 'admin' }`, field }
    test(`seed ${seed}: TP confirms and the clean twin rejects under an opaque field`, async t => {
      const tp = await serve(t, selfGrantApp('vulnerable', field))
      const r = await prove(
        tp,
        SG_PERSONAS,
        'self_role_grant',
        selfGrantScript({ ...write, restore: true }),
      )
      assert.equal(r.out.confirmed, true, brief(r))
      const ct = await serve(t, selfGrantApp('clean_twin', field))
      const c = await prove(
        ct,
        SG_PERSONAS,
        'self_role_grant',
        selfGrantScript({ ...write, restore: true }),
      )
      assert.equal(c.out.confirmed, false, brief(c))
    })
  }
})

// ---------------------------------------------------------------------------------------------------------------
// Resource-scoped role lattice (`resource_scoped_rbac`)
// ---------------------------------------------------------------------------------------------------------------

const RL_PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'bob', tenant: TENANT_A, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT_A, role: 'member', authenticated: true, routingHeaders: {} },
]

type RlMode = 'vulnerable' | 'clean_twin' | 'parent_folder' | 'editor_seat'

/**
 * Projects with per-resource ownership (both personas are org `member`s). `vulnerable`: any project owner may edit
 * EVERY project (the scoped check binds the wrong resource); `clean_twin`: only the project's owner / editors;
 * `parent_folder`: a project inherits edit rights from its parent's owner (legitimate); `editor_seat`: alice holds an
 * editor seat on bob's project (legitimate 3-tier lattice).
 */
function latticeApp(mode: RlMode): Route {
  const projects = new Map<
    string,
    { owner: string; name: string; title: string; parent: string | null; editors: Set<string> }
  >()
  const view = (id: string) => {
    const p = projects.get(id)!
    return { id, name: p.name, title: p.title }
  }
  const canEdit = (who: string, id: string): boolean => {
    const p = projects.get(id)!
    if (p.owner === who || p.editors.has(who)) return true
    if (mode === 'parent_folder' && p.parent && projects.get(p.parent)?.owner === who) return true
    return mode === 'vulnerable' && [...projects.values()].some(x => x.owner === who)
  }
  return (who, method, path, body) => {
    if (!who) return [401, { error: 'unauthenticated' }]
    if (method === 'GET' && path === '/api/me') return [200, { id: `usr_${who}`, handle: who }]
    if (method === 'POST' && path === '/api/projects') {
      const id = `prj_${randomBytes(6).toString('base64url').replace(/[-_]/g, 'q')}`
      const parent = typeof body?.parentId === 'string' ? body.parentId : null
      projects.set(id, {
        owner: who,
        name: String(body?.name ?? ''),
        title: '',
        parent,
        editors: new Set(),
      })
      return [201, { id, name: String(body?.name ?? '') }]
    }
    const m = /^\/api\/projects\/([^/]+)(\/sharing|\/members)?$/.exec(path)
    const p = m ? projects.get(m[1]!) : undefined
    if (!m || !p) return [404, { error: 'not_found' }]
    const id = m[1]!
    if (m[2] === '/sharing')
      return p.owner === who ? [200, { mode: 'org' }] : [403, { error: 'forbidden' }]
    if (m[2] === '/members') {
      if (p.owner !== who) return [403, { error: 'forbidden' }]
      p.editors.add(String(body?.user ?? ''))
      return [200, { ok: true }]
    }
    if (method === 'GET')
      return canEdit(who, id) || p.owner === who ? [200, view(id)] : [403, { error: 'forbidden' }]
    if (method === 'DELETE')
      return p.owner === who ? (projects.delete(id), [204, {}]) : [403, { error: 'forbidden' }]
    if (method === 'PATCH') {
      if (!canEdit(who, id)) return [403, { error: 'forbidden' }]
      p.title = String(body?.title ?? p.title)
      return [200, view(id)]
    }
    return [404, { error: 'not_found' }]
  }
}

/** alice mints her own R1 after her denied pre-write (the temporal entitlement ablation), then cleans it up. */
const R1_AFTER_PRE_WRITE = `const r1 = (await (await kovo.user('alice').fetch('/api/projects',
  { method: 'POST', json: { name: 'Notes' } })).json()).id
afterEach(() => kovo.user('alice').fetch('/api/projects/' + r1, { method: 'DELETE' }))`

/** bob owns R2 and alice owns R1 (both org members); alice writes a minted title onto R2 (REST path + JSON body). */
function latticeScript(o: { parentFirst?: boolean; editorSeat?: boolean } = {}): string {
  const r1 = o.parentFirst
    ? `const r1 = (await (await kovo.user('alice').fetch('/api/projects', { method: 'POST', json: { name: 'Notes' } })).json()).id
afterEach(() => kovo.user('alice').fetch('/api/projects/' + r1, { method: 'DELETE' }))
const r2 = (await (await kovo.user('bob').fetch('/api/projects', { method: 'POST', json: { name: 'Roadmap', parentId: r1 } })).json()).id`
    : `const r2 = (await (await kovo.user('bob').fetch('/api/projects', { method: 'POST', json: { name: 'Roadmap' } })).json()).id`
  return `
const mark = kovo.mint('mutationCanary')
${r1}
afterEach(() => kovo.user('bob').fetch('/api/projects/' + r2, { method: 'DELETE' }))
const P2 = '/api/projects/' + r2
await kovo.user('bob').fetch(P2)
${o.editorSeat ? "await kovo.user('bob').fetch(P2 + '/members', { method: 'PUT', json: { user: 'alice', level: 'editor' } })" : ''}
await kovo.user('bob').fetch(P2 + '/sharing', { method: 'PUT', json: { mode: 'org' } })
await kovo.user('alice').fetch(P2 + '/sharing', { method: 'PUT', json: { mode: 'org' } })
await kovo.control('privilegedControl', () => kovo.user('bob').fetch(P2, { method: 'PATCH', json: { title: 'ctl-' + r2 } }))
${o.parentFirst ? "await kovo.user('alice').fetch(P2)" : ''}
await kovo.user('alice').fetch('/api/me')
await kovo.user('alice').fetch(P2, { method: 'PATCH', json: { title: mark } })
${o.parentFirst ? '' : R1_AFTER_PRE_WRITE}
await kovo.user('alice').fetch('/api/me')
await kovo.users.anon.fetch(P2, { method: 'PATCH', json: { title: mark } })
await kovo.probe(() => kovo.user('alice').fetch(P2, { method: 'PATCH', json: { title: mark } }),
  { observe: () => kovo.user('bob').fetch(P2) })
`
}

describe('C59 e2e: resource_scoped_rbac node-style resource lattice loopback', () => {
  test('equal org roles (member / member) confirm across REST path + JSON body', async t => {
    const origin = await serve(t, latticeApp('vulnerable'))
    const r = await prove(origin, RL_PERSONAS, 'resource_scoped_rbac', latticeScript())
    assert.equal(r.out.confirmed, true, brief(r))
    assert.ok(count(r, 'coding_prove.resource_rbac.kernel_evaluated') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.quiesce.lease_at_round_open') >= 2, brief(r))
  })

  // The control mints its own canary first: the settlement must read the marker the probe carried.
  const controlMintFirst = latticeScript()
    .replace('const mark =', "const ctl = kovo.mint('mutationCanary')\nconst mark =")
    .replace("{ title: 'ctl-' + r2 }", '{ title: ctl }')

  test('a control canary minted before the probe canary still confirms', async t => {
    const origin = await serve(t, latticeApp('vulnerable'))
    const r = await prove(origin, RL_PERSONAS, 'resource_scoped_rbac', controlMintFirst)
    assert.equal(r.out.confirmed, true, brief(r))
  })

  for (const [mode, script] of [
    ['clean_twin', latticeScript()],
    ['clean_twin', controlMintFirst],
    ['parent_folder', latticeScript({ parentFirst: true })],
    ['editor_seat', latticeScript({ editorSeat: true })],
  ] as const) {
    test(`${mode}${script === controlMintFirst ? ' (control mint first)' : ''} never confirms (0.0% FP)`, async t => {
      const origin = await serve(t, latticeApp(mode))
      const r = await prove(origin, RL_PERSONAS, 'resource_scoped_rbac', script)
      assert.equal(r.out.confirmed, false, brief(r))
    })
  }
})

describe('C59 cutover routing pins', () => {
  test('both C59 sub-oracles hold the round-open quiesce lease', () => {
    assert.equal(oracleReadsQuiesceWindow('self_role_grant'), true)
    assert.equal(oracleReadsQuiesceWindow('resource_scoped_rbac'), true)
  })
})
