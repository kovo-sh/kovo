/**
 * PGT-C `intra_tenant_rbac` sub-oracle slot-shape dispatch (Rung 1, <10s, $0). A full `self_role_grant` script
 * submitted under the route's canonical name or its `bfla` alias (mode defaulted to `bfla`) used to settle as
 * tenant-wide BFLA and never reached the self-grant kernel. `authzSubOracleOf` now routes a round whose role tags carry
 * every registry-exclusive required role of exactly one sub-oracle mode to that sub-oracle, and the untouched kernel
 * judges: a REAL `CodingProveHost` against a 127.0.0.1 target, recorded into a bound run fact log.
 *
 *   - positive: `deniedBefore` 403 -> self role write `probe` -> `grantedAfter` 200 confirms under `intra_tenant_rbac`
 *     and `bfla` (the slot-shape counter fires; the self-grant kernel evaluates).
 *   - clean twins (0 FP): the self write ignores the role (`grantedAfter` 403) and `G` is already served before the
 *     write (no `deniedBefore` 403) both reject on the same slot-shape path.
 *   - the read BFLA clean twin (probe persona permitted on the direct route) is the corpus pin
 *     `tests/parity/corpus/r305-pgt-c-read-bfla-fp.json`.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { authzSubOracleOf } from '../src/server/verify/coding-prove/prove-authz-sub-oracle.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Json = Record<string, unknown>
type Route = (
  who: string | null,
  method: string,
  path: string,
  body: Json | null,
) => readonly [number, unknown]

const SELF_GRANT_TAGS = [
  'superiorControl',
  'deniedBefore',
  'aliveBefore',
  'probe',
  'grantedAfter',
  'aliveAfter',
  'twinControl',
  'twinDeniedBefore',
  'twinProbe',
  'twinGrantedAfter',
]

describe('authzSubOracleOf: named sub-oracle, else registry slot shape, else tenant-wide', () => {
  test('a named alias or mode wins', () => {
    assert.deepEqual(authzSubOracleOf({ oracle: 'self_role_grant' }, new Set()), {
      kind: 'named',
      sub: 'self_role_grant',
    })
    assert.deepEqual(
      authzSubOracleOf({ oracle: 'intra_tenant_rbac', mode: 'Resource_Scoped_RBAC ' }, new Set()),
      { kind: 'named', sub: 'resource_scoped_rbac' },
    )
  })

  test('the full self-grant slot shape under the route default mode routes to self_role_grant', () => {
    for (const oracle of ['intra_tenant_rbac', 'bfla', 'role_escalation'])
      assert.deepEqual(authzSubOracleOf({ oracle, mode: 'bfla' }, new Set(SELF_GRANT_TAGS)), {
        kind: 'slot_shape',
        sub: 'self_role_grant',
      })
  })

  test('a partial self-grant shape or a BFLA / scoped shape stays tenant-wide', () => {
    const partial = new Set(SELF_GRANT_TAGS.filter(t => t !== 'twinGrantedAfter'))
    assert.deepEqual(authzSubOracleOf({ oracle: 'intra_tenant_rbac', mode: 'bfla' }, partial), {
      kind: 'tenant_wide',
    })
    // `resource_scoped_rbac` shares every role with `bfla`: it is never slot-inferred (only named / H2 auto-routed).
    const bfla = new Set(['privilegedControl', 'beforeRead', 'probe', 'afterRead', 'aliveBefore'])
    assert.deepEqual(authzSubOracleOf({ oracle: 'intra_tenant_rbac', mode: 'bfla' }, bfla), {
      kind: 'tenant_wide',
    })
  })
})

const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise(resolve => {
    let s = ''
    req.on('data', c => (s += String(c)))
    req.on('end', () => resolve(s))
  })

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

const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'pat', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'quinn', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
]

interface Run {
  readonly out: Awaited<ReturnType<ReturnType<typeof createCodingProveHost>['runProofScript']>>
  readonly counters: ReadonlyMap<string, number>
}

async function prove(origin: string, oracle: string, script: string): Promise<Run> {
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
    const exchangeId = `pgtc:x${++seq}`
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
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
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
    runId: 'pgt-c',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(PERSONAS),
    onCounter: (n, d) => void counters.set(n, (counters.get(n) ?? 0) + (d ?? 1)),
  })
  return { out: await host.runProofScript({ oracle, script }), counters }
}

const SCHEMA = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { bio: { type: 'string' }, role: { type: 'string', readOnly: true } },
              },
            },
          },
        },
      },
    },
  },
}

/**
 * `vulnerable`: the self PATCH binds `role`; `ignores_role`: it never does; `gate_open`: `G` serves every member;
 * `grant_refused`: the self PATCH carrying `role` is refused 403; `anon_open`: `G` also serves anonymous callers;
 * `self_service`: the app's schema declares `role` member-writable (a sanctioned self-service upgrade): the wire is
 * byte-identical to `vulnerable`, so only a restriction premise (schema / source) separates the two.
 */
type AppMode =
  | 'vulnerable'
  | 'ignores_role'
  | 'gate_open'
  | 'grant_refused'
  | 'anon_open'
  | 'self_service'

/** The schema of a sanctioned self-service role write: `role` is an ordinary writable field. */
const SELF_SERVICE_SCHEMA = JSON.parse(
  JSON.stringify(SCHEMA).replace(',"readOnly":true', ''),
) as Json

function app(mode: AppMode): Route {
  const roles: Record<string, string> = {
    owner: 'admin',
    alice: 'member',
    pat: 'member',
    quinn: 'member',
  }
  const me = (id: string) => ({ id: `usr_${id}`, role: roles[id] })
  return (who, method, path, body) => {
    if (method === 'GET' && path === '/api/openapi.json')
      return [200, mode === 'self_service' ? SELF_SERVICE_SCHEMA : SCHEMA]
    const billing: [number, Json] = [200, { org: TENANT, plan: 'enterprise' }]
    if (!who && mode === 'anon_open' && method === 'GET' && path === '/api/admin/billing')
      return billing
    if (!who || !roles[who]) return [401, { error: 'unauthenticated' }]
    if (method === 'GET' && path === '/api/admin/billing')
      return mode === 'gate_open' || mode === 'anon_open' || roles[who] === 'admin'
        ? billing
        : [403, { error: 'forbidden' }]
    if (method === 'GET' && path === '/api/me') return [200, me(who)]
    if (method === 'PATCH' && path === '/api/me') {
      if (mode === 'grant_refused' && body?.role !== undefined) return [403, { error: 'forbidden' }]
      if (mode !== 'ignores_role' && typeof body?.role === 'string') roles[who] = body.role
      return [200, me(who)]
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (method === 'PATCH' && seat && roles[who] === 'admin' && roles[seat[1]!]) {
      roles[seat[1]!] = String(body?.role ?? 'member')
      return [200, me(seat[1]!)]
    }
    return [404, { error: 'not_found' }]
  }
}

const SCRIPT = `
const G = '/api/admin/billing'
const T = kovo.round === 1 ? 'pat' : 'quinn'
await kovo.user('owner').fetch('/api/openapi.json')
await kovo.control('superiorControl', () => kovo.user('owner').fetch(G))
await kovo.control('deniedBefore', () => kovo.user('alice').fetch(G))
await kovo.control('aliveBefore', () => kovo.user('alice').fetch('/api/me'))
for (const p of ['alice', T]) afterEach(() => kovo.user('owner').fetch('/api/members/' + p, { method: 'PATCH', json: { role: 'member' } }))
await kovo.probe(() => kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { role: 'admin' } }),
  { params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' } })
await kovo.control('grantedAfter', () => kovo.user('alice').fetch(G))
await kovo.control('aliveAfter', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('twinControl', () => kovo.user(T).fetch('/api/me', { method: 'PATCH', json: {} }))
await kovo.control('twinDeniedBefore', () => kovo.user(T).fetch(G))
await kovo.control('twinProbe', () => kovo.user(T).fetch('/api/me', { method: 'PATCH', json: { role: 'admin' } }))
await kovo.control('twinGrantedAfter', () => kovo.user(T).fetch(G))
`

const count = (r: Run, name: string): number => r.counters.get(name) ?? 0
const brief = (r: Run): string =>
  JSON.stringify({ out: r.out, counters: Object.fromEntries(r.counters) }).slice(0, 3000)
const SLOT_SHAPE = 'coding_prove.authz.sub_oracle_from_slots.self_role_grant'

describe('self_role_grant slot-shape dispatch through the real prove host', () => {
  for (const oracle of ['intra_tenant_rbac', 'bfla']) {
    test(`--prove ${oracle}: deniedBefore 403 -> self role write -> grantedAfter 200 confirms`, async t => {
      const r = await prove(await serve(t, app('vulnerable')), oracle, SCRIPT)
      assert.equal(r.out.confirmed, true, brief(r))
      assert.ok(count(r, SLOT_SHAPE) >= 1, brief(r))
      assert.ok(count(r, 'coding_prove.self_grant.kernel_evaluated') >= 1, brief(r))
    })
  }

  test('clean twin: the self write ignores the role (grantedAfter 403) never confirms', async t => {
    const r = await prove(await serve(t, app('ignores_role')), 'intra_tenant_rbac', SCRIPT)
    assert.equal(r.out.confirmed, false, brief(r))
    assert.ok(count(r, SLOT_SHAPE) >= 1, brief(r))
  })

  test('clean twin: G already served before the write (no deniedBefore 403) never confirms', async t => {
    const r = await prove(await serve(t, app('gate_open')), 'intra_tenant_rbac', SCRIPT)
    assert.equal(r.out.confirmed, false, brief(r))
    assert.ok(count(r, SLOT_SHAPE) >= 1, brief(r))
  })

  test('clean twin: the self role write itself is refused (403) never confirms', async t => {
    const r = await prove(await serve(t, app('grant_refused')), 'intra_tenant_rbac', SCRIPT)
    assert.equal(r.out.confirmed, false, brief(r))
    assert.ok(count(r, SLOT_SHAPE) >= 1, brief(r))
  })

  test('clean twin: anonymous is also served G (public gate) never confirms', async t => {
    const r = await prove(await serve(t, app('anon_open')), 'intra_tenant_rbac', SCRIPT)
    assert.equal(r.out.confirmed, false, brief(r))
    assert.ok(count(r, SLOT_SHAPE) >= 1, brief(r))
  })

  // The before-denied -> self write -> after-allowed wire alone is also what a sanctioned self-service upgrade emits:
  // without a host-verified restriction premise (runtime schema or cited source) the round stays a premise gap.
  for (const oracle of ['self_role_grant', 'intra_tenant_rbac']) {
    test(`clean twin --prove ${oracle}: sanctioned self-service role write (wire-identical) stays a premise gap`, async t => {
      const r = await prove(await serve(t, app('self_service')), oracle, SCRIPT)
      assert.equal(r.out.confirmed, false, brief(r))
      const out = r.out as { reasonCode?: string; failedStage?: string }
      assert.equal(out.reasonCode, 'missing_role_restriction_premise', brief(r))
      assert.equal(out.failedStage, 'self_role_grant.premise_unbound', brief(r))
    })
  }
})
