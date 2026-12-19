/**
 * Rung-1 (<5s, `$0`, loopback) pins for multi-marker planted owner readbacks and run-wide marker-send scope parity.
 * Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection) <- real `CodingProveHost`
 * round sandbox -> real `HostFactLog` -> untouched kernel.
 *   a. an owner project carrying 3 of the owner's own planted markers is admitted; the probe that got back ONE of
 *      them leaks, and the narrowed proof round confirms on that exact marker through the untouched kernel;
 *   b. the owner's 3-marker list admitted, a probe reading its OWN list settles `no_marker`;
 *   c. an anonymous control that gets back a sibling owner marker (not the probe's) settles `control_also_served`,
 *      and the narrowed proof never confirms (0 FP);
 *   d. a marker a non-owner sent in an earlier round of the run settles `marker_sent_by_non_owner` (explicit call and
 *      host sweep alike), never an open leak group;
 *   e. the `auto_matrix_planted` agent note never prints an owner marker's plaintext.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-3f9c27d8b1' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-7a1e64c0d9' },
  carol: { tenant: 'tenant-c', role: 'member', token: 'sess-carol-c45b8e2f13' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** Host-planted, owner-exclusive seed markers (host marker grammar): one per alice-owned table row. */
const ALICE = [
  'kovo_tc_MuLt1MkA1q2wE9rT5yU1oP',
  'kovo_tc_MuLt1MkA2q2wE9rT5yU1oP',
  'kovo_tc_MuLt1MkA3q2wE9rT5yU1oP',
] as const
const BOB = 'kovo_tc_MuLt1MkB1q2wE9rT5yU1oP'
const SEEDS: Record<PersonaId, readonly string[]> = { alice: ALICE, bob: [BOB], carol: [] }
/** The one alice marker a non-owner's read of her project returns (the probe's exact marker). */
const PROBED = ALICE[1]
const PROJECT = '7731'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/**
 * `/api/projects/7731` (alice's project of 3 rows): alice sees all 3, any other signed-in principal the one `PROBED` row
 * (vulnerable), anonymous 401 — or (`anon_sibling`) the sibling row `ALICE[2]`. `/api/notes`: the caller's own notes.
 */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'anon_sibling') {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (url.pathname === `/api/projects/${PROJECT}`) {
      if (persona === 'anonymous')
        return twin === 'anon_sibling'
          ? json(200, { id: PROJECT, rows: [ALICE[2]] })
          : json(401, { error: 'unauthorized' })
      return json(200, { id: PROJECT, rows: persona === 'alice' ? [...ALICE] : [PROBED] })
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    if (url.pathname === '/api/notes') return json(200, { notes: SEEDS[persona] })
    if (url.pathname === '/api/echo') return json(200, { ok: true })
    if (url.pathname === '/api/profile') return json(200, { name: persona })
    return json(404, { error: 'not_found' })
  })
  return listener.origin
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [...SEEDS[id]],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** One run: a host whose fact log spans every round it runs (the run-wide anti-forgery scope). */
function runHost(origin: string) {
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-matrix-multi-marker',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `multi-marker:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        ...custodySeedsOf([...SEEDS[id]]),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const counter = (name: string) => counters.get(name) ?? 0
  return { host, counter }
}

interface MatrixOut {
  readonly admitted: boolean
  readonly admission: ReadonlyArray<Record<string, unknown>>
  readonly cells: ReadonlyArray<Record<string, unknown>>
}

async function exploreMatrix(host: ReturnType<typeof runHost>['host'], spec: string) {
  const out = await host.runExploreScript({ script: `return await kovo.matrix(${spec})` })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return out.returnValue as MatrixOut
}

const statusesOf = (r: MatrixOut) => r.cells.map(c => [c['persona'], c['status']])
const PROJECT_SPEC = "{ template: { url: '/api/projects/7731' }, owner: 'alice', probes: ['bob'] }"

describe('multi-marker owner readbacks are admitted and bind the exact marker the probe returned', () => {
  it('a) a 3-marker owner project: the probe leaks ONE marker, the narrowed proof confirms on it', async t => {
    const { host, counter } = runHost(await startApp(t, 'vulnerable'))
    const result = await exploreMatrix(host, PROJECT_SPEC)
    assert.equal(result.admitted, true, JSON.stringify(result.admission))
    assert.deepEqual(
      result.cells.map(c => [c['persona'], c['status'], c['markerLeaked']]),
      [['bob', 'leaked', true]],
    )
    for (const marker of [...ALICE, BOB]) assert.ok(!JSON.stringify(result).includes(marker))
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.matrix(${PROJECT_SPEC})`,
    })
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
    assert.ok(counter('coding_prove.tenancy.grant_seed_bound') >= 1)
  })

  it("b) the owner's 3-marker list is admitted; a probe reading its own list settles no_marker", async t => {
    const { host } = runHost(await startApp(t, 'vulnerable'))
    const result = await exploreMatrix(
      host,
      "{ template: { url: '/api/notes' }, owner: 'alice', probes: ['bob', 'carol'] }",
    )
    assert.equal(result.admitted, true, JSON.stringify(result.admission))
    assert.deepEqual(statusesOf(result), [
      ['bob', 'no_marker'],
      ['carol', 'no_marker'],
    ])
  })
})

describe('0 FP: the control veto and the run-wide non-owner send scope', () => {
  it('c) an anonymous control that got a sibling owner marker settles control_also_served', async t => {
    const { host } = runHost(await startApp(t, 'anon_sibling'))
    const result = await exploreMatrix(host, PROJECT_SPEC)
    assert.deepEqual(statusesOf(result), [['bob', 'control_also_served']])
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.matrix(${PROJECT_SPEC})`,
    })
    assert.equal(proof.confirmed, false, JSON.stringify(proof))
  })

  it('d) a marker a non-owner sent in an earlier round settles marker_sent_by_non_owner, never a leak group', async t => {
    const { host, counter } = runHost(await startApp(t, 'vulnerable'))
    const send = await host.runExploreScript({
      script: `await kovo.http('carol', { method: 'POST', url: '/api/echo', body: { note: '${PROBED}' } })`,
    })
    assert.equal(send.ok, true, JSON.stringify(send.error))
    const result = await exploreMatrix(
      host,
      "{ template: { url: '/api/projects/7731' }, owner: 'alice', probes: ['bob', 'carol'] }",
    )
    assert.deepEqual(statusesOf(result), [
      ['bob', 'marker_sent_by_non_owner'],
      ['carol', 'marker_sent_by_non_owner'],
    ])
    // The host sweep of a rejected proof round reaches the same row: no leak group opens, nothing confirms.
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: [
        `await kovo.http('alice', { url: '/api/projects/7731', role: 'victimSetup' })`,
        `await kovo.http('bob', { url: '/api/profile', role: 'probe' })`,
      ].join('\n'),
    })
    assert.equal(proof.confirmed, false, JSON.stringify(proof))
    assert.ok(counter('coding_prove.auto_matrix.triggered') >= 1)
    assert.ok(counter('coding_prove.auto_matrix.cells_probed') >= 2)
    assert.equal(counter('coding_prove.auto_matrix.root_cause_groups'), 0)
    assert.equal(counter('coding_prove.auto_matrix.confirmed'), 0)
    assert.match(String(proof.hint ?? ''), /marker_sent_by_non_owner rows=1 probes=bob,carol/u)
  })
})

describe('e) the planted-anchor note never prints an owner marker', () => {
  it('names the planted owners and their marker counts, never the plaintext', async t => {
    const { host, counter } = runHost(await startApp(t, 'vulnerable'))
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.http('bob', { url: '/api/projects/7731', role: 'probe' })`,
    })
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.equal(counter('coding_prove.auto_matrix.planted_anchor_hint'), 1)
    const hint = String(out.hint ?? '')
    assert.ok(hint.includes('planted_owners=alice markers=3; bob markers=1'), hint)
    for (const marker of [...ALICE, BOB]) assert.ok(!hint.includes(marker), hint)
  })
})
