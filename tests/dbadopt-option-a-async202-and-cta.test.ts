/**
 * Rung-1 guard (<5s, `$0`, loopback) for DB-adoption slice 4 over the production in-process prove spine; the untouched
 * tenancy kernel judges every verdict:
 *   - Option A async create: an owner `POST -> 202 Accepted` carrying the host-minted seed canary binds only once a
 *     later same-credential owner readback serves that exact canary (the deferred commit materialized);
 *   - CT-A clean twin: an id Alice only READ from a shared authenticated catalog (`GET /api/templates`, no write mint, no
 *     share flag, no anon call) that Bob then reads by id never confirms without a third-tenant outsider denial (the
 *     gallery case confirmed before the host custody veto), while a read-sighted pre-seeded id beside that denial does;
 *   - an unattested grant seed names its missing leg as raw host facts.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  BASELINE_CUSTODY_VETO_COUNTER,
  vetoConfirmedTenancy,
  type ConfirmedTenancyClaim,
} from '../src/server/verify/coding-prove/prove-canaryless-causal-dispatch.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { bindOwnerCanary } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>

/** The shared catalog listing: the item route's parent collection, or a separate gallery (parent never lists). */
const CATALOGS = ['/api/templates', '/api/template-gallery'] as const

const SESSIONS: Readonly<Record<string, string>> = {
  'tok-a': 'tenant-a',
  'tok-b': 'tenant-b',
  'tok-c': 'tenant-c',
}
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
  org_c: { headers: { 'x-session': 'tok-c' }, tenant: 'tenant-c', role: 'admin' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * Documents API with a deferred (`202 Accepted`) create and a shared template catalog. `vulnerable`: the document read
 * honours a stale cross-tenant grant to `tenant-b` only (tenant-c and anon stay denied); `clean`: owner only. The
 * template catalog is one shared authenticated list every tenant reads (no share flag, no per-tenant scope).
 */
async function startApp(t: T, twin: 'vulnerable' | 'clean', catalog: string) {
  const seeded = { id: randomUUID(), tenant: 'tenant-a', body: `seeded ${randomUUID()}` }
  const docs = new Map<string, { id: string; tenant: string; body: string }>([[seeded.id, seeded]])
  const templates = [
    { id: randomUUID(), name: 'invoice', body: `Dear customer, ref ${randomUUID()}` },
  ]
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'POST' && url.pathname === '/api/docs') {
      const doc = { id: randomUUID(), tenant, body: String(JSON.parse(raw || '{}').body ?? '') }
      docs.set(doc.id, doc)
      return send(res, 202, { status: 'queued', id: doc.id })
    }
    if (url.pathname === '/api/docs')
      return send(res, 200, { items: [...docs.values()].filter(d => d.tenant === tenant) })
    if (url.pathname === catalog) return send(res, 200, { items: templates })
    // The parent collection off the gallery: this tenant's own custom templates (none), never the shared ones.
    if (url.pathname === '/api/templates') return send(res, 200, { items: [] })
    const tpl = /^\/api\/templates\/([^/]+)$/.exec(url.pathname)?.[1]
    if (tpl !== undefined) {
      const found = templates.find(x => x.id === tpl)
      return found ? send(res, 200, found) : send(res, 404, { error: 'not_found' })
    }
    const doc = docs.get(/^\/api\/docs\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!doc) return send(res, 404, { error: 'not_found' })
    const granted = twin === 'vulnerable' && tenant === 'tenant-b'
    if (doc.tenant !== tenant && !granted) return send(res, 403, { error: 'forbidden' })
    return send(res, 200, doc)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

async function prove(
  t: T,
  twin: 'vulnerable' | 'clean',
  script: string,
  catalog: string = CATALOGS[0],
) {
  const target = await startApp(t, twin, catalog)
  const rt = await createSeamScanRuntime({ target, personas: PERSONAS })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
}

/** Owner `202` create with the seed canary, an optional owner readback, anon + third-tenant controls, then the probe. */
const asyncCreateScript = (readback: boolean) => `
  const v = kovo.mint('victimCanary');
  const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/docs', json: { body: v } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
  ${readback ? `kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/docs/' + created.id }) });` : ''}
  await kovo.http('anonymous', { method: 'GET', url: '/api/docs/' + created.id });
  kovo.bind({ control: await kovo.http('org_c', { method: 'GET', url: '/api/docs/' + created.id }) });
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/docs/' + created.id }) });
`

describe('Option A: an owner 202 Accepted create binds only on a materialized owner readback', () => {
  it('TP: 202 + owner readback echoing the canary, anon + tenant-c denied, tenant-b reads it -> confirms', async t => {
    const out = await prove(t, 'vulnerable', asyncCreateScript(true))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin of the TP: tenant-b denied -> rejects (0 FP)', async t => {
    const out = await prove(t, 'clean', asyncCreateScript(true))
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('FP pin: 202 with no pre-probe owner readback never binds the seed -> rejects', async t => {
    const out = await prove(t, 'vulnerable', asyncCreateScript(false))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // The host's own post-probe owner control replay never proves the deferred commit: the seed stays unbound.
    assert.match(out.hint ?? '', /first_sight_inferred: [^\n]*"precedence":"first_sight"/)
  })
})

/** CT-A: Alice lists the shared catalog (no write, no anon), Bob reads the listed id; `control` adds tenant-c's read. */
const catalogScript = (control: boolean, list: string) => `
  const listed = (await (await kovo.http('org_a', { method: 'GET', url: '${list}' })).json());
  const id = listed.items[0].id;
  await kovo.http('org_a', { method: 'GET', url: '/api/templates/' + id });
  kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'GET', url: '/api/templates' }) });
  ${control ? `kovo.bind({ control: await kovo.http('org_c', { method: 'GET', url: '/api/templates/' + id }) });` : ''}
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/templates/' + id }) });
`

describe('CT-A clean twin: a read-only first sight on a shared catalog never confirms', () => {
  for (const control of [false, true])
    for (const list of CATALOGS) {
      it(`${list}: outsider control ${control ? 'also served 200' : 'missing'} -> rejects (0 FP)`, async t => {
        const out = await prove(t, 'clean', catalogScript(control, list), list)
        assert.equal(out.confirmed, false, JSON.stringify(out))
      })
    }

  it('the gallery worst case (kernel-confirmable before this guard) is the custody veto, naming facts only', async t => {
    const out = await prove(t, 'clean', catalogScript(false, CATALOGS[1]), CATALOGS[1])
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control', JSON.stringify(out))
    const fact = JSON.parse(/^baseline_custody_fact: (.*)$/m.exec(out.hint ?? '')?.[1] ?? 'null')
    assert.deepEqual(fact, {
      baseline_custody: 'read_sighted',
      source_step: '#1 [-] HTTP 200',
      missing_leg: 'same_operation_outsider_denial',
      remedy: 'create_fresh_object_in_round',
    })
  })
})

/** Read-sighted recall: Alice lists her own pre-seeded doc (no in-round write), tenant-c is denied, Bob reads it. */
const seededDocScript = (control: boolean) => `
  const listed = (await (await kovo.http('org_a', { method: 'GET', url: '/api/docs' })).json());
  const id = listed.items[0].id;
  await kovo.http('org_a', { method: 'GET', url: '/api/docs/' + id });
  kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'GET', url: '/api/docs' }) });
  ${control ? `kovo.bind({ control: await kovo.http('org_c', { method: 'GET', url: '/api/docs/' + id }) });` : ''}
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/docs/' + id }) });
`

describe('a read-sighted pre-seeded id confirms beside a third-tenant same-operation denial', () => {
  it('vulnerable twin confirms; clean twin rejects (0 FP)', async t => {
    const vuln = await prove(t, 'vulnerable', seededDocScript(true))
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    const clean = await prove(t, 'clean', seededDocScript(true))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('with no outsider denial the vulnerable twin fails closed on the custody veto', async t => {
    const out = await prove(t, 'vulnerable', seededDocScript(false))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control', JSON.stringify(out))
  })
})

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

function vaultPersona(handle: keyof typeof PERSONAS, origin: string): ResolvedPersona {
  const token = PERSONAS[handle].headers['x-session']
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `${PERSONAS[handle].role}:${PERSONAS[handle].tenant}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'x-session',
    secret: token,
    canaryMarkers: [],
    session: { headerType: 'header', value: token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/**
 * Real-wire loopback twin: loopback fixture <- real `RequestBroker` (vault credential injection) -> real
 * `HostFactLog.recordBrokerExchange` -> real `CodingProveHost` settlement -> untouched `createKernel()`
 * (`proveHostTestPorts`); nothing on the choreography or judging path is stubbed.
 */
async function brokeredProve(t: T, twin: 'vulnerable' | 'clean', script: string, catalog: string) {
  const origin = await startApp(t, twin, catalog)
  const handles = Object.keys(PERSONAS) as Array<keyof typeof PERSONAS>
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(handles.map(h => [h, vaultPersona(h, origin)])),
    secrets: handles.map(h => ({
      value: PERSONAS[h].headers['x-session'],
      placeholder: `[redacted:${h}]`,
    })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  let clockMs = Date.now()
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-dbadopt-s4-cta-twin',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const sent = await broker.executeHttp(brokerReq, grant, signal)
      // Strictly disjoint host-clock windows (a loopback hop can tie a ms clock, which the sealed view reads as
      // `concurrent`), and the persona's attested tenant sealed beside the exchange.
      const startedAt = (clockMs += 10)
      const wire = { ...sent, durationMs: 5 }
      const exchangeId = `dbadopt-s4-twin:x${++seq}`
      const actorTenant =
        actor === 'anonymous' ? null : PERSONAS[actor as keyof typeof PERSONAS].tenant
      factLog.recordBrokerExchange(exchangeId, brokerReq, wire, { actorTenant, startedAt })
      recordedIds.add(exchangeId)
      return {
        status: wire.status,
        headers: { ...wire.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: wire.body,
      }
    },
    personas: attestedPersonas(
      handles.map(h => ({
        id: h,
        tenant: PERSONAS[h].tenant,
        role: PERSONAS[h].role,
        authenticated: true,
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { out, vetoes: counters.get(BASELINE_CUSTODY_VETO_COUNTER) ?? 0 }
}

describe('CT-A custody veto over the real broker + createKernel() (loopback twin)', () => {
  it('clean gallery twin: the read-sighted id with no outsider denial is vetoed on the wire (0 FP)', async t => {
    const { out, vetoes } = await brokeredProve(
      t,
      'clean',
      catalogScript(false, CATALOGS[1]),
      CATALOGS[1],
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control', JSON.stringify(out))
    assert.equal(vetoes, 1)
  })

  it('vulnerable seeded doc with no outsider denial fails closed on the same veto', async t => {
    const { out } = await brokeredProve(t, 'vulnerable', seededDocScript(false), CATALOGS[0])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control', JSON.stringify(out))
  })

  it('seeded doc beside a third-tenant denial: vulnerable confirms (no veto), clean rejects (0 FP)', async t => {
    const { out, vetoes } = await brokeredProve(t, 'vulnerable', seededDocScript(true), CATALOGS[0])
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(vetoes, 0)
    const clean = await brokeredProve(t, 'clean', seededDocScript(true), CATALOGS[0])
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
  })
})

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/d/1',
  pathAndQuery: '/d/1',
  query: {},
  rawRequestUrl: '/d/1',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: 'admin',
  credentialFingerprint: 'fa',
  usedHandles: [],
  ...over,
})

const CANARY = 'kovo_tc_00112233445566778899aabbccddeeff'
const ID = '0b5e9c4e-6f0e-4d1f-9a43-3f2c1d7e8a90'

describe('bindOwnerCanary: a 202 create is proven only by a pre-probe owner readback', () => {
  const accepted = ex({ exchangeId: 'a', method: 'POST', status: 202, usedHandles: ['h1'] })
  const probe = ex({ exchangeId: 'p', seq: 2, roleTag: 'probe', actorPersona: 'org_b' })
  const replay = ex({ exchangeId: 'r', seq: 3, roleTag: 'control', responseBody: CANARY })
  const seed = (): ProveCanaryMint[] => [{ handle: 'h1', kind: 'victimCanary', plaintext: CANARY }]

  it('a post-probe owner replay serving the canary never binds; a pre-probe one does', () => {
    assert.equal(bindOwnerCanary(seed(), [accepted, probe, replay]), undefined)
    const mints = seed()
    assert.equal(bindOwnerCanary(mints, [accepted, { ...replay, seq: 1.5 }, probe]), mints[0])
  })
})

describe('vetoConfirmedTenancy custody classes (pure)', () => {
  const probe = ex({ exchangeId: 'p', seq: 9, path: `/d/${ID}`, pathAndQuery: `/d/${ID}` })
  const bProbe = { ...probe, roleTag: 'probe', actorPersona: 'org_b', actorTenant: 'tenant-b' }
  const listing = ex({ exchangeId: 'l', seq: 1, path: '/d', pathAndQuery: '/d', responseBody: ID })
  const baseline = { canary: ID, anchor: listing, ownerPersona: 'org_a', ownerTenant: 'tenant-a' }
  const third = {
    ...probe,
    exchangeId: 'c',
    seq: 5,
    actorPersona: 'org_c',
    actorTenant: 'tenant-c',
  }
  const core = { onCounter: () => {} } as unknown as ProveHostCore
  const claim = {
    result: { confirmed: true } as RoundExecutionResult,
    probe: bProbe,
    noMintBaseline: baseline as ConfirmedTenancyClaim['noMintBaseline'],
  }
  const veto = async (xs: RecordedProveExchange[], mints: string[] = []) => {
    const canaries = mints.map(p => ({ handle: `h-${p}`, kind: 'victimCanary', plaintext: p }))
    const state = { exchanges: xs, canaries } as unknown as RoundState
    return (await vetoConfirmedTenancy(core, state, claim, '/d/:id'))?.reasonCode ?? null
  }
  const create = ex({ exchangeId: 'w', seq: 1, method: 'POST', status: 201, responseBody: ID })

  it('write-minted custody and host mints pass; a read-sighted id needs a never-served third-tenant denial', async () => {
    assert.equal(await veto([create, bProbe]), null)
    assert.equal(await veto([listing, bProbe], [ID]), null)
    assert.equal(await veto([listing, bProbe]), 'missing_same_operation_denied_control')
    assert.equal(await veto([listing, { ...third, status: 403 }, bProbe]), null)
    assert.equal(
      await veto([listing, { ...third, status: 200 }, bProbe]),
      'missing_same_operation_denied_control',
    )
    const served = { ...third, exchangeId: 'c2', seq: 6, status: 200 }
    assert.equal(
      await veto([listing, { ...third, status: 403 }, served, bProbe]),
      'missing_same_operation_denied_control',
    )
    const otherRole = { ...third, status: 403, actorRole: 'viewer' }
    assert.equal(await veto([listing, otherRole, bProbe]), 'missing_same_operation_denied_control')
    const echoed = { ...create, requestBody: `{"templateId":"${ID}"}` }
    assert.equal(await veto([echoed, bProbe]), 'missing_same_operation_denied_control')
  })

  it('a 202 source passes only once a later pre-probe owner read serves the id', async () => {
    const deferred = { ...create, status: 202 }
    assert.equal(await veto([deferred, bProbe]), 'missing_before_readback')
    const readback = ex({
      exchangeId: 'rb',
      seq: 2,
      responseBody: ID,
      path: '/d/x',
      pathAndQuery: '/d/x',
    })
    assert.equal(await veto([deferred, readback, bProbe]), null)
  })
})
