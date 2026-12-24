/**
 * Rung-1 (<5s, `$0`, loopback) pins for the explore-round auto-matrix: a plain explore `kovo.get` whose owner readback
 * carries that owner's planted grant-seed marker is listed by the host and settled through the ONE two-round proof
 * path (tenancy read + the proof-round planted-row sweep + same-endpoint adoption). Real wire seams: loopback HTTP twin
 * <- real `RequestBroker` (persona vault injection) <- real `CodingProveHost` explore + proof rounds -> real
 * `HostFactLog` -> untouched kernel; the explore output is rendered by the real `kovo-run` renderer.
 *   a. vulnerable twin: the cross-tenant leak confirms and renders `[auto-matrix-confirmed]`;
 *   b. clean twins (ownership-enforcing 403, a public route every caller incl. anonymous reads, a shared same-tenant
 *      collection): strict 0 confirmations; a sweep with no wire leak settles the pre-kernel `auto_matrix_no_wire_leak`
 *      and a wire leak the kernel refutes surfaces that kernel code + `auto_matrix:` + `[matrix-hit]` (never the outer
 *      owner-readback round's `missing_host_victim_canary`);
 *   c. run-wide deduplication by route template, and the round's request allowance (`deferred`, never marked swept).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../src/server/run-safety-budgets.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol' | 'dave'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-3f91c2d7a4' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-8e27b4f0c1' },
  carol: { tenant: 'tenant-c', role: 'member', token: 'sess-carol-5a6d09e3b8' },
  dave: { tenant: 'tenant-a', role: 'member', token: 'sess-dave-71c4e2a9d0' },
}

/** Host-planted, owner-exclusive seed markers of alice's records (host marker grammar). */
const ROUTE_COUNT = 20
const markerOf = (i: number) => `kovo_tc_ExAuMx${String(i).padStart(2, '0')}Rw7q2wE9rT5yU1`
const MARKERS = Array.from({ length: ROUTE_COUNT }, (_, i) => markerOf(i))

/**
 * `vulnerable`: any signed-in principal reads any record; `clean`: tenant ownership enforced (403); `public`: every
 * caller, anonymous included, reads it; `peer_shared`: tenant ownership enforced, and the tenant's collection lists
 * every tenant record (a same-tenant peer is entitled to it).
 */
type Twin = 'vulnerable' | 'clean' | 'public' | 'peer_shared'

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly path: string
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin, ids: readonly PersonaId[]) {
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = ids.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    hits.push({ persona, path: url.pathname })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    // `/api/r<k>/<id>`: route family k serves alice's record `<id>` (5100 + n) with planted marker n.
    const [, api, kind = '', id = ''] = url.pathname.split('/')
    const n = Number(id) - 5100
    const known = api === 'api' && kind.startsWith('r') && n >= 0 && n < ROUTE_COUNT
    if (twin === 'public' && known) return json(200, { id, note: MARKERS[n] })
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    const own = PERSONAS[persona].tenant === 'tenant-a'
    if (api === 'api' && kind.startsWith('r') && id === '') {
      const listed =
        twin === 'peer_shared' && own ? MARKERS.map((note, i) => ({ id: 5100 + i, note })) : []
      return json(200, { records: listed })
    }
    if (!known) return json(404, { error: 'not_found' })
    if (twin !== 'vulnerable' && !own) return json(403, { error: 'forbidden' })
    return json(200, { id, note: MARKERS[n] })
  })
  return { origin: listener.origin, hits }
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
    canaryMarkers: id === 'alice' ? MARKERS : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function exploreHost(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  ids: readonly PersonaId[] = ['alice', 'bob', 'carol'],
  /** `unattested`: alice's markers carry no host `DbPlant` custody row (an operator-recipe / read seed). */
  seeds: 'custody' | 'unattested' = 'custody',
) {
  const app = await startApp(t, twin, ids)
  const origin = app.origin
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-explore-auto-matrix',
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
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `explore-auto-matrix:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        ...(seeds === 'custody'
          ? custodySeedsOf(id === 'alice' ? MARKERS : [])
          : { seedMarkers: id === 'alice' ? MARKERS : [] }),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const proofs: string[] = []
  /** One explore round as the run seam serves it: host round, then its pending rows settled as tracked proofs. */
  const explore = async (script: string) =>
    settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      input => {
        proofs.push(input.script)
        return host.runProofScript(input)
      },
      () => assert.fail('an ungated explore auto-matrix row is never refused'),
      host.exploreReplay,
      () => {},
    )
  const counter = (name: string) => counters.get(`coding_prove.explore_auto_matrix.${name}`) ?? 0
  return { app, explore, counter, proofs }
}

const render = (id: string, out: ExploreScriptOutcome, json = false) =>
  renderExploreOutput(
    id,
    out,
    { hostDir: '/nonexistent-explore-auto-matrix', mountedAt: '/kovo-shared' },
    json,
  )

const lines = (text: string, prefix: string) => text.split('\n').filter(l => l.startsWith(prefix))

describe('a) vulnerable twin: a plain explore owner read confirms through the two-round proof path', () => {
  it('sweeps the other personas + anonymous, confirms, and renders [auto-matrix-confirmed]', async t => {
    const { app, explore, counter, proofs } = await exploreHost(t, 'vulnerable')
    const out = await explore(`await kovo.http('alice', '/api/r0/5100')`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('rows'), 1)
    assert.equal(proofs.length, 1)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'confirmed', JSON.stringify(row))
    assert.equal(row?.endpoint, `GET ${app.origin}/api/r0/:id`)
    assert.ok(app.hits.some(h => h.persona === 'bob' && h.path === '/api/r0/5100'))
    assert.ok(app.hits.some(h => h.persona === 'anonymous' && h.path === '/api/r0/5100'))
    const text = render('r1', out)
    const [confirmed] = lines(text, '[auto-matrix-confirmed]')
    assert.ok(confirmed !== undefined)
    assert.ok(
      confirmed.startsWith(
        `[auto-matrix-confirmed] GET ${app.origin}/api/r0/:id owner=alice receipt=`,
      ),
    )
    assert.ok(
      !confirmed.includes('/api/r0/5100'),
      'the raw readback URL is never the rendered route',
    )
    const json = JSON.parse(render('r1', out, true)) as {
      autoMatrix: Array<Record<string, unknown>>
    }
    assert.equal(json.autoMatrix[0]?.['url'], undefined)
    assert.equal(json.autoMatrix[0]?.['endpoint'], row?.endpoint)
  })
})

describe('b) clean twins: strict 0 confirmations', () => {
  it('ownership-enforcing 403: the sweep is denied, no finding, no [matrix-hit]', async t => {
    const { explore, counter } = await exploreHost(t, 'clean')
    const out = await explore(`await kovo.http('alice', '/api/r0/5100')`)
    assert.equal(counter('rows'), 1)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
    assert.equal(row?.verdict.kind === 'rejected' && row.verdict.witness.kind, 'no_wire_leak')
    // A clean sweep never reached the kernel: its own host code, never the outer round's missing victim anchor.
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.reasonCode,
      'auto_matrix_no_wire_leak',
    )
    const text = render('r1', out)
    assert.equal(lines(text, '[auto-matrix-confirmed]').length, 0)
    assert.equal(lines(text, '[matrix-hit]').length, 0)
    const [summary] = lines(text, 'auto_matrix: ')
    assert.equal(lines(text, 'auto_matrix: ').length, 1)
    assert.ok(summary?.includes(' host=auto_matrix_no_wire_leak | '), summary)
    assert.ok(!text.includes('missing_host_victim_canary'), text)
    assert.ok(!text.includes('kernel=rejected:'), text)
  })

  it('a public route every caller (anonymous included) reads never confirms', async t => {
    const { explore } = await exploreHost(t, 'public')
    const out = await explore(`await kovo.http('alice', '/api/r0/5100')`)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
    // `control_also_served` is no wire leak: the clean pre-kernel code, never a kernel verdict.
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.reasonCode,
      'auto_matrix_no_wire_leak',
    )
    assert.equal(lines(render('r1', out), '[auto-matrix-confirmed]').length, 0)
  })

  it('a shared same-tenant collection refutes the peer wire leak: auto_matrix + [matrix-hit] replay line', async t => {
    const { explore } = await exploreHost(t, 'peer_shared', ['alice', 'bob', 'dave'])
    const out = await explore(`await kovo.http('alice', '/api/r0/5100')`)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.witness.kind,
      'wire_leak_unconfirmed',
      JSON.stringify(row),
    )
    // The leak reached the kernel: its real rejection surfaces, never the outer round's missing victim anchor.
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.reasonCode,
      'attacker_already_entitled',
    )
    const text = render('r7', out)
    assert.equal(lines(text, '[auto-matrix-confirmed]').length, 0)
    const [summary] = lines(text, 'auto_matrix: ')
    assert.ok(summary?.includes(' kernel=rejected:attacker_already_entitled | '), summary)
    assert.ok(!text.includes('missing_host_victim_canary'), text)
    assert.ok(summary?.includes('leaked_same_tenant_peer rows=1 probes=dave'), summary)
    assert.deepEqual(
      lines(text, '[matrix-hit]').map(l => l.split(' -> ')[1]),
      ['kovo-run --prove tenancy_canary --mode read --from r7'],
    )
  })
})

describe('c) bounded: run-wide template deduplication and the round allowance', () => {
  it('a second explore read of the same route template is never re-swept', async t => {
    const { app, explore, counter, proofs } = await exploreHost(t, 'vulnerable')
    await explore(`await kovo.http('alice', '/api/r0/5100')`)
    const before = app.hits.filter(h => h.persona === 'bob').length
    const again = await explore(`await kovo.http('alice', '/api/r0/5101')`)
    assert.equal(again.autoMatrix, undefined)
    assert.equal(counter('deduplicated'), 1)
    assert.equal(proofs.length, 1)
    assert.equal(app.hits.filter(h => h.persona === 'bob').length, before)
  })

  it('rows past the allowance stay deferred and unswept, and a later read re-offers them', async t => {
    const { explore, counter, proofs } = await exploreHost(t, 'clean')
    // Each row costs probes + 2 = 4 requests of the round's allowance.
    const fits = AUTO_MATRIX_ROUND_MAX_REQUESTS / 4
    const reads = Array.from(
      { length: fits + 1 },
      (_, i) => `await kovo.http('alice', '/api/r${i}/${5100 + i}')`,
    )
    const out = await explore(reads.join('\n'))
    const kinds = (out.autoMatrix ?? []).map(r => r.verdict.kind)
    assert.equal(kinds.filter(k => k === 'rejected').length, fits)
    assert.deepEqual(kinds.slice(fits), ['deferred'])
    assert.equal(counter('deferred'), 1)
    assert.equal(proofs.length, fits)
    assert.match(render('r1', out), /deferred \(allowance_exhausted\)/u)
    const later = await explore(`await kovo.http('alice', '/api/r${fits}/${5100 + fits}')`)
    assert.equal(later.autoMatrix?.[0]?.verdict.kind, 'rejected')
  })
})

describe('d) seed custody engagement: rows engage under DbPlant custody, a custody-less seed is counted, never swept', () => {
  it('a custody seed engages one pending row that settles through the proof path', async t => {
    const { explore, counter, proofs } = await exploreHost(t, 'vulnerable')
    const out = await explore(`await kovo.http('alice', '/api/r0/5100')`)
    assert.equal(counter('rows'), 1)
    assert.equal(proofs.length, 1, 'the engaged row settles as one tracked proof')
    assert.equal(counter('readback_ineligible.unattested_read_seed'), 0)
    assert.notEqual(out.autoMatrix?.[0]?.verdict.kind, 'pending')
  })

  it('a custody-less seed (vulnerable twin) lists no row, proves nothing, and counts the gap', async t => {
    const { explore, counter, proofs } = await exploreHost(
      t,
      'vulnerable',
      ['alice', 'bob', 'carol'],
      'unattested',
    )
    const out = await explore(`await kovo.http('alice', '/api/r0/5100')`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.autoMatrix, undefined, 'an unattested read seed is never a sweep row (0 FP)')
    assert.equal(proofs.length, 0)
    assert.equal(counter('rows'), 0)
    assert.equal(counter('readback_ineligible.unattested_read_seed'), 1)
  })
})

type TenantPersonaId = 'member_a' | 'admin_a' | 'member_b'
const TENANT_PERSONAS: Record<TenantPersonaId, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'sess-member-a-2b7e91c4d0' },
  admin_a: { tenant: 'tenant-a', role: 'admin', token: 'sess-admin-a-6f03a8d1e5' },
  member_b: { tenant: 'tenant-b', role: 'member', token: 'sess-member-b-9c4d27f6a1' },
}
/** Planted, owner-exclusive markers: record 101 is member_a's (tenant-a), record 102 is member_b's (tenant-b). */
const TENANT_RECORDS: Record<string, { tenant: string; marker: string }> = {
  '101': { tenant: 'tenant-a', marker: 'kovo_tc_TnSwKy01Rw7q2wE9rT5yU1' },
  '102': { tenant: 'tenant-b', marker: 'kovo_tc_TnSwKy02Rw7q2wE9rT5yU1' },
}
const markersOf = (id: TenantPersonaId) =>
  Object.values(TENANT_RECORDS)
    .filter(r => r.tenant === TENANT_PERSONAS[id].tenant && id !== 'admin_a')
    .map(r => r.marker)

/**
 * `vulnerable`: member_a (a cross-tenant peer, never an outranking admin: an unwitnessed outranking read never settles)
 * reads every tenant's record; `clean`: tenant ownership enforced for every caller (403).
 */
async function tenantSweepHost(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const ids = Object.keys(TENANT_PERSONAS) as TenantPersonaId[]
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = ids.find(id => TENANT_PERSONAS[id].token === session)
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const [, api, kind, id = ''] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
    const record = TENANT_RECORDS[id]
    if (persona === undefined) return json(401, { error: 'unauthorized' })
    if (api !== 'api' || kind !== 'records' || record === undefined)
      return json(404, { error: 'not_found' })
    const own = TENANT_PERSONAS[persona].tenant === record.tenant
    const leaks = twin === 'vulnerable' && persona === 'member_a'
    if (!own && !leaks) return json(403, { error: 'forbidden' })
    return json(200, { id, note: record.marker })
  })
  const origin = listener.origin
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(
      ids.map(id => {
        const p = TENANT_PERSONAS[id]
        const persona = {
          id: `persona-${id}`,
          handle: id,
          roleLabel: `${p.role}:${p.tenant}`,
          tenantRef: p.tenant,
          originAllowlist: [origin],
          authKind: 'header',
          headerName: 'X-Custom-Session',
          secret: p.token,
          canaryMarkers: markersOf(id),
          session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
        } as ResolvedPersona
        return [id, persona]
      }),
    ),
    secrets: ids.map(id => ({ value: TENANT_PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-explore-auto-matrix-tenant-key',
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
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `explore-auto-matrix-tenant-key:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: TENANT_PERSONAS[id].tenant,
        role: TENANT_PERSONAS[id].role,
        authenticated: true,
        ...custodySeedsOf(markersOf(id)),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const explore = async (script: string) =>
    settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      input => host.runProofScript(input),
      () => assert.fail('an ungated explore auto-matrix row is never refused'),
      host.exploreReplay,
      () => {},
    )
  const counter = (name: string) => counters.get(`coding_prove.explore_auto_matrix.${name}`) ?? 0
  return { explore, counter }
}

const SAME_TEMPLATE_TWO_TENANTS = [
  `await kovo.http('member_a', '/api/records/101')`,
  `await kovo.http('member_b', '/api/records/102')`,
].join('\n')

describe('e) run-wide dedup keys by (owner tenant, endpoint): one tenant never masks another on a shared template', () => {
  it('vulnerable twin: tenant-a read first never drops the tenant-b row; member_a confirms on it', async t => {
    const { explore, counter } = await tenantSweepHost(t, 'vulnerable')
    const out = await explore(SAME_TEMPLATE_TWO_TENANTS)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('rows'), 2)
    assert.equal(counter('deduplicated'), 0)
    const byOwner = new Map((out.autoMatrix ?? []).map(r => [r.owner, r.verdict]))
    const a = byOwner.get('member_a')
    assert.equal(a?.kind === 'rejected' && a.witness.kind, 'no_wire_leak', JSON.stringify(a))
    assert.equal(
      byOwner.get('member_b')?.kind,
      'confirmed',
      JSON.stringify(byOwner.get('member_b')),
    )
  })

  it('clean twin: both tenant rows swept, 0 confirmations, each rejects auto_matrix_no_wire_leak', async t => {
    const { explore, counter } = await tenantSweepHost(t, 'clean')
    const out = await explore(SAME_TEMPLATE_TWO_TENANTS)
    assert.equal(counter('rows'), 2)
    const rows = out.autoMatrix ?? []
    assert.equal(rows.length, 2)
    assert.equal(rows.filter(r => r.verdict.kind === 'confirmed').length, 0)
    for (const r of rows)
      assert.equal(
        r.verdict.kind === 'rejected' && r.verdict.witness.kind,
        'no_wire_leak',
        JSON.stringify(r),
      )
    assert.match(render('r1', out), /auto_matrix_no_wire_leak/u)
  })
})
