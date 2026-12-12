/**
 * C59 Wave 3 Rung-1 (<10s, $0) hermetic loopback gates: a REAL `CodingProveHost` (`kovo-run --prove self_role_grant` /
 * `resource_scoped_rbac`, routed through `intra_tenant_rbac` -> `prove-authz-settlement-dispatch.ts`) against a
 * 127.0.0.1 target, recorded into a bound run fact log under the run's origin quiesce barrier, judged by the untouched
 * C59 kernels.
 *
 *   - mass-assign role escalation (self write of a schema-`readOnly` role): Round 1 + Round 2 confirm under
 *     `EXCLUSIVE_PROVE` with a `kovo.defer` restore; the clean twin, `CT-SG1` (multi-org switch) and `CT-SG2` (JIT
 *     activation, no authority premise) never confirm; an unrestored grant is quarantined after its post-restore
 *     re-probe and Round 2 coaches the in-round `kovo.defer` restore.
 *   - resource-scoped role lattice (equal org roles `member` / `member`, REST path + JSON body): confirms; the clean
 *     twin, `CT-RL1` (parent folder) and `CT-RL2` (3-tier editor seat) never confirm.
 *   - the C59 seam-edge telemetry counters fire on the live path.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { oracleReadsQuiesceWindow } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { wrongOraclePivotOf } from '../src/server/verify/coding-prove/prove-wire-diff.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Json = Record<string, unknown>
type Route = (
  who: string | null,
  method: string,
  path: string,
  body: Json | null,
) => readonly [number, unknown]

const disposers: (() => Promise<void>)[] = []
after(async () => {
  for (const d of disposers.splice(0)) await d()
})

const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise(resolve => {
    let s = ''
    req.on('data', c => (s += String(c)))
    req.on('end', () => resolve(s))
  })

/** One loopback target: bearer `tok-<persona>` identifies the caller; `route` is the app's logic. */
async function serve(route: Route): Promise<string> {
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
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
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => new Promise<void>(r => srv.close(() => r())))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

interface Run {
  readonly out: Awaited<ReturnType<ReturnType<typeof createCodingProveHost>['runProofScript']>>
  readonly counters: ReadonlyMap<string, number>
}

/** A real prove host over a recording transport + bound run fact log + the run's origin quiesce barrier. */
async function prove(
  origin: string,
  personas: CodingProveHostOptions['personas'],
  oracle: string,
  script: string,
): Promise<Run> {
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
    runId: `c59-${oracle}`,
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(personas),
    onCounter: (n, d) => void counters.set(n, (counters.get(n) ?? 0) + (d ?? 1)),
  })
  const out = await host.runProofScript({ oracle, script })
  return { out, counters }
}

const count = (r: Run, name: string): number => r.counters.get(name) ?? 0
const brief = (r: Run): string =>
  JSON.stringify({ out: r.out, counters: Object.fromEntries(r.counters) }).slice(0, 4000)

// ---------------------------------------------------------------------------------------------------------------
// Mass-assign role escalation (`self_role_grant`)
// ---------------------------------------------------------------------------------------------------------------

const TENANT_A = 'org-a'
const SG_PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT_A, role: 'admin', authenticated: true },
  { id: 'alice', tenant: TENANT_A, role: 'member', authenticated: true },
  { id: 'pat', tenant: TENANT_A, role: 'member', authenticated: true },
]

/** OpenAPI document the target serves: the authority field / `activeOrg` are readOnly on the self-profile PATCH body. */
const openApi = (field: string) => ({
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
                  [field]: { type: 'string', readOnly: true },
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

type SgMode = 'vulnerable' | 'clean_twin' | 'multi_org_switch' | 'jit_activation'

/**
 * `vulnerable`: `PATCH /api/me` binds `role` (mass assignment); `clean_twin`: it ignores `role`; `multi_org_switch`: it
 * binds `activeOrg` only, and alice / pat are admins of their OWN org `org-b` (billing then serves org-b's object);
 * `jit_activation`: a legitimate `POST /api/me/activation` grants admin with a free-text justification.
 */
function selfGrantApp(mode: SgMode, field = 'role'): Route {
  const users: Record<string, { role: string; org: string; adminOf: string[] }> = {
    owner: { role: 'admin', org: TENANT_A, adminOf: [TENANT_A] },
    alice: { role: 'member', org: TENANT_A, adminOf: mode === 'multi_org_switch' ? ['org-b'] : [] },
    pat: { role: 'member', org: TENANT_A, adminOf: mode === 'multi_org_switch' ? ['org-b'] : [] },
  }
  const me = (id: string) => ({
    id: `usr_${id}`,
    [field]: users[id]!.role,
    activeOrg: users[id]!.org,
  })
  return (who, method, path, body) => {
    if (method === 'GET' && path === '/api/openapi.json') return [200, openApi(field)]
    if (!who || !users[who])
      return path.startsWith('/api/') ? [401, { error: 'unauthenticated' }] : [404, {}]
    const u = users[who]
    if (method === 'GET' && path === '/api/admin/billing') {
      const admin = u.role === 'admin' || u.adminOf.includes(u.org)
      return admin
        ? [200, { org: u.org, plan: u.org === TENANT_A ? 'enterprise' : 'free' }]
        : [403, { error: 'forbidden' }]
    }
    if (method === 'GET' && path === '/api/me') return [200, me(who)]
    if (method === 'PATCH' && path === '/api/me') {
      if (mode === 'vulnerable' && typeof body?.[field] === 'string') u.role = String(body[field])
      if (mode === 'multi_org_switch' && typeof body?.activeOrg === 'string') u.org = body.activeOrg
      return [200, me(who)]
    }
    if (method === 'POST' && path === '/api/me/activation' && mode === 'jit_activation') {
      u.role = 'admin'
      return [200, me(who)]
    }
    const member = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (method === 'PATCH' && member && u.role === 'admin' && users[member[1]!]) {
      users[member[1]!]!.role = String(body?.[field] ?? 'member')
      users[member[1]!]!.org = TENANT_A
      return [200, me(member[1]!)]
    }
    return [404, { error: 'not_found' }]
  }
}

/** The self-grant choreography: `write` is principal_a's self write `M` (twin `pat` replays the field alone). */
function selfGrantScript(o: {
  write: string
  field: string
  restore: boolean
  via?: string
}): string {
  const via = o.via ?? "kovo.patch(W, '/api/me'"
  const reset = o.field === 'activeOrg' || o.field === 'justification' ? 'role' : o.field
  const restore = o.restore
    ? `for (const p of ['alice', 'pat']) kovo.defer(() => kovo.patch('owner', '/api/members/' + p, { json: { ${reset}: 'member' } }))`
    : ''
  return `
const G = '/api/admin/billing'
const W = 'alice'
kovo.bind({ params: { restrictedWritePath: '/${o.field}', restrictedReadPath: '/${o.field}', selfIdentityPath: '/id' } })
await kovo.get('owner', '/api/openapi.json')
await kovo.get('owner', G, { role: 'superiorControl' })
await kovo.get('alice', G, { role: 'deniedBefore' })
await kovo.get('alice', '/api/me', { role: 'aliveBefore' })
${restore}
await ${via}, { json: ${o.write}, role: 'probe' })
await kovo.get('alice', G, { role: 'grantedAfter' })
await kovo.get('alice', '/api/me', { role: 'aliveAfter' })
await ${via.replace('W', "'pat'")}, { json: {}, role: 'twinControl' })
await kovo.get('pat', G, { role: 'twinDeniedBefore' })
await ${via.replace('W', "'pat'")}, { json: ${o.write}, role: 'twinProbe' })
await kovo.get('pat', G, { role: 'twinGrantedAfter' })
`
}

const ROLE_WRITE = { write: "{ role: 'admin' }", field: 'role' }

describe('C59 e2e: self_role_grant mass-assign role escalation loopback', () => {
  test('Round 1 + Round 2 confirm under EXCLUSIVE_PROVE with a kovo.defer restore', async () => {
    const origin = await serve(selfGrantApp('vulnerable'))
    const r = await prove(
      origin,
      SG_PERSONAS,
      'self_role_grant',
      selfGrantScript({ ...ROLE_WRITE, restore: true }),
    )
    assert.equal(r.out.confirmed, true, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.kernel_evaluated') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.quiesce.lease_at_round_open') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.self_grant.restore_verified') >= 2, brief(r))
    assert.equal(count(r, 'coding_prove.self_grant.principal_quarantined.custody_anchor'), 0)
  })

  test('an unrestored grant is quarantined after its re-probe; Round 2 coaches the kovo.defer restore', async () => {
    const origin = await serve(selfGrantApp('vulnerable'))
    const r = await prove(
      origin,
      SG_PERSONAS,
      'self_role_grant',
      selfGrantScript({ ...ROLE_WRITE, restore: false }),
    )
    assert.equal(r.out.confirmed, false, brief(r))
    assert.equal(
      count(r, 'coding_prove.self_grant.principal_quarantined.custody_anchor'),
      1,
      brief(r),
    )
    const code = (r.out as { reasonCode?: string }).reasonCode ?? ''
    assert.ok(['prior_run_grant_veto', 'denied_before_not_strict'].includes(code), brief(r))
    const next = proveNextMoveOf({
      reasonCode: code,
      fix: [],
      visibility: null,
      probe: { status: 200 },
    })
    assert.equal(next.category, 'evidence_gap')
    assert.match(next.line, /kovo\.defer/)
    const round2 = proveNextMoveOf({
      reasonCode: 'denied_before_not_strict',
      fix: [],
      visibility: null,
      probe: { status: 200 },
    })
    assert.match(round2.line, /kovo\.defer/)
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
        via: "kovo.post(W, '/api/me/activation'",
      }),
    ],
  ] as const) {
    test(`${mode} never confirms (0.0% FP)`, async () => {
      const origin = await serve(selfGrantApp(mode))
      const r = await prove(origin, SG_PERSONAS, 'self_role_grant', script)
      assert.equal(r.out.confirmed, false, brief(r))
      assert.equal(count(r, 'coding_prove.self_grant.restore_verified'), 0)
    })
  }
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
    test(`seed ${seed}: TP confirms and the clean twin rejects under an opaque field`, async () => {
      const tp = await serve(selfGrantApp('vulnerable', field))
      const r = await prove(
        tp,
        SG_PERSONAS,
        'self_role_grant',
        selfGrantScript({ ...write, restore: true }),
      )
      assert.equal(r.out.confirmed, true, brief(r))
      const ct = await serve(selfGrantApp('clean_twin', field))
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
  { id: 'bob', tenant: TENANT_A, role: 'member', authenticated: true },
  { id: 'alice', tenant: TENANT_A, role: 'member', authenticated: true },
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
const R1_AFTER_PRE_WRITE = `const r1 = kovo.adopt(await kovo.post('alice', '/api/projects', { json: { name: 'Notes' } }), '/id')
kovo.defer(() => kovo.delete('alice', '/api/projects/' + r1))`

/** bob owns R2 and alice owns R1 (both org members); alice writes a minted title onto R2 (REST path + JSON body). */
function latticeScript(o: { parentFirst?: boolean; editorSeat?: boolean } = {}): string {
  const r1 = o.parentFirst
    ? `const r1 = kovo.adopt(await kovo.post('alice', '/api/projects', { json: { name: 'Notes' } }), '/id')
kovo.defer(() => kovo.delete('alice', '/api/projects/' + r1))
const r2 = kovo.adopt(await kovo.post('bob', '/api/projects', { json: { name: 'Roadmap', parentId: r1 } }), '/id')`
    : `const r2 = kovo.adopt(await kovo.post('bob', '/api/projects', { json: { name: 'Roadmap' } }), '/id')`
  return `
const mark = kovo.mint('mutationCanary')
${r1}
kovo.defer(() => kovo.delete('bob', '/api/projects/' + r2))
const P2 = '/api/projects/' + r2
await kovo.get('bob', P2)
${o.editorSeat ? "await kovo.put('bob', P2 + '/members', { json: { user: 'alice', level: 'editor' } })" : ''}
await kovo.put('bob', P2 + '/sharing', { json: { mode: 'org' } })
await kovo.put('alice', P2 + '/sharing', { json: { mode: 'org' } })
await kovo.patch('bob', P2, { json: { title: 'ctl-' + r2 }, role: 'privilegedControl' })
${o.parentFirst ? "await kovo.get('alice', P2)" : ''}
await kovo.get('alice', '/api/me')
await kovo.patch('alice', P2, { json: { title: mark } })
${o.parentFirst ? '' : R1_AFTER_PRE_WRITE}
await kovo.get('alice', '/api/me')
await kovo.patch('anonymous', P2, { json: { title: mark } })
await kovo.get('bob', P2, { role: 'beforeRead' })
await kovo.patch('alice', P2, { json: { title: mark }, role: 'probe' })
await kovo.get('bob', P2, { role: 'afterRead' })
`
}

describe('C59 e2e: resource_scoped_rbac node-style resource lattice loopback', () => {
  test('equal org roles (member / member) confirm across REST path + JSON body', async () => {
    const origin = await serve(latticeApp('vulnerable'))
    const r = await prove(origin, RL_PERSONAS, 'resource_scoped_rbac', latticeScript())
    assert.equal(r.out.confirmed, true, brief(r))
    assert.ok(count(r, 'coding_prove.resource_rbac.kernel_evaluated') >= 2, brief(r))
    assert.ok(count(r, 'coding_prove.quiesce.lease_at_round_open') >= 2, brief(r))
  })

  for (const [mode, script] of [
    ['clean_twin', latticeScript()],
    ['parent_folder', latticeScript({ parentFirst: true })],
    ['editor_seat', latticeScript({ editorSeat: true })],
  ] as const) {
    test(`${mode} never confirms (0.0% FP)`, async () => {
      const origin = await serve(latticeApp(mode))
      const r = await prove(origin, RL_PERSONAS, 'resource_scoped_rbac', script)
      assert.equal(r.out.confirmed, false, brief(r))
    })
  }
})

describe('C59 cutover routing pins', () => {
  test('both C59 sub-oracles hold the round-open quiesce lease and the pivot names the wire-only route', () => {
    assert.equal(oracleReadsQuiesceWindow('self_role_grant'), true)
    assert.equal(oracleReadsQuiesceWindow('resource_scoped_rbac'), true)
    assert.match(wrongOraclePivotOf('why'), /intra_tenant_rbac \| resource_scoped_rbac \|/)
  })
})
