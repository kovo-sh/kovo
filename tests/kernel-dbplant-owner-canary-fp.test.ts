/**
 * Rung-1 (<5s, `$0`, loopback) pins for planted (`DbPlant` / grant seed) owner canaries settled through the untouched
 * tenancy kernel: a host-registered seed marker binds as the round's `victim_seed` only on its owner's in-round 2xx
 * readback, and never when any non-owner principal could have written it. Real wire seams: loopback HTTP twin <- real
 * `RequestBroker` <- real `CodingProveHost` round -> real run-wide `HostFactLog` -> untouched kernel.
 *
 * Positive pins (vulnerable twins):
 *   1. cross-tenant (`kitapp` shape): a team-b member reads a team-a member's planted record by id, anonymous 401;
 *   2. same-tenant peer on a query-bearing item path (`servapp` shape): the auto-matrix brokers the peer's baseline on
 *      the query-stripped parent collection instead of dropping the cell as `no_parent_collection`.
 * Rejecting FP pins (strict 0 FP):
 *   3. prober-written marker: the prober sent the planted value in an EARLIER round (run-wide fact log), or in this
 *      round's own requests, so the owner readback may serve a value the prober wrote;
 *   4. shared team collection: the prober's own baseline listing already serves the planted record;
 *   5. unplanted string: a record value no persona's grant registered never binds (`missing_host_victim_canary`).
 * Same-tenant tier pins (`kitapp` / `servapp` shapes): a same-tenant admin, or the owner tenant's viewer-role token,
 * reading the owner's planted record is tier visibility: the auto-matrix never sweeps it, and a proof round naming it
 * settles `same_tenant_not_cross_tenant` (never a misleading `missing_host_victim_canary`); cross-tenant probers of any
 * tier and equal-tier peers still sweep and confirm.
 * Binding unit pins: same-tenant tier admission (kernel `assessPeerTier` / `holderOutranks` mirror) and untagged-probe
 * attribution.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  bindDbPlantedCanaryToOwnerReadback,
  markerSentByNonOwner,
} from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import {
  grantSeedOwnerMint,
  type GrantSeedBinding,
} from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodyOrigin, custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MARKER = 'kovo_tc_DbPlOwNr7q2wE9rT5yU1aZ4xC8'
const UNPLANTED = 'kovo_tc_UnPlAnTd3kLm8nB2vC6xZ9qW1'
const RECORD_ID = '5100'
const ITEM = `/api/records/${RECORD_ID}`

type PersonaId = 'member_a' | 'peer_a' | 'admin_a' | 'viewer_a' | 'member_b' | 'admin_b'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'team-a', role: 'member', token: 'sess-member-a-3f91c2d7a4' },
  peer_a: { tenant: 'team-a', role: 'member', token: 'sess-peer-a-61d0e9b2f7' },
  admin_a: { tenant: 'team-a', role: 'admin', token: 'sess-admin-a-0b7e5c94d2' },
  viewer_a: { tenant: 'team-a', role: 'viewer', token: 'sess-viewer-a-d48a1f63e9' },
  member_b: { tenant: 'team-b', role: 'member', token: 'sess-member-b-8e27b4f0c1' },
  admin_b: { tenant: 'team-b', role: 'admin', token: 'sess-admin-b-7c2f0a85b1' },
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly path: string
}

type Twin = 'private' | 'shared' | 'clean_feed'

/**
 * Records app. `private` / `shared`: any signed-in persona reads any record by id (the leak); the collection lists only
 * the caller's own records (`private`) or every record (`shared`). `clean_feed` (clean twin): a record reads only for
 * its owner (403 otherwise), `POST /api/records` stores the caller's own note, and `GET /api/feed` shows every note to
 * any signed-in persona (an authenticated activity feed: no isolation boundary is crossed).
 */
async function startApp(t: Pick<TestContext, 'after'>, twin: Twin, note: string) {
  const ids = Object.keys(PERSONAS) as PersonaId[]
  const records = new Map([[RECORD_ID, { owner: 'member_a' as PersonaId, note }]])
  const hits: Hit[] = []
  const listener = await listenDisposable(t, async (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = ids.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    hits.push({ persona, path: url.pathname })
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    const [, api, kind, id] = url.pathname.split('/')
    if (twin === 'clean_feed' && api === 'api' && kind === 'feed')
      return json(200, { feed: [...records].map(([rid, r]) => ({ id: rid, note: r.note })) })
    if (api !== 'api' || kind !== 'records') return json(404, { error: 'not_found' })
    if (req.method === 'POST' && twin === 'clean_feed') {
      const rid = String(6000 + records.size)
      records.set(rid, { owner: persona, note: String(JSON.parse(raw || '{}').note ?? '') })
      return json(201, { id: rid })
    }
    if (id === undefined || id === '') {
      const listed = [...records].filter(([, r]) => twin === 'shared' || r.owner === persona)
      return json(200, { records: listed.map(([rid, r]) => ({ id: rid, note: r.note })) })
    }
    const rec = records.get(id)
    if (rec && twin === 'clean_feed' && rec.owner !== persona)
      return json(403, { error: 'forbidden' })
    return rec ? json(200, { id, note: rec.note }) : json(404, { error: 'not_found' })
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
    canaryMarkers: id === 'member_a' ? [MARKER] : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/**
 * One prove host per test: every round shares one run-wide `HostFactLog` (the anti-forgery history). `custody: false`
 * registers the marker WITHOUT its `DbPlant` row handle (an `unattested_read_seed`).
 */
function plantHost(origin: string, ids: readonly PersonaId[], custody = true) {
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
    runId: 'run-dbplant-owner-canary',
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
      const exchangeId = `dbplant-owner:x${++seq}`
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
        ...(custody
          ? custodySeedsOf(id === 'member_a' ? [MARKER] : [])
          : { seedMarkers: id === 'member_a' ? [MARKER] : [] }),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const counter = (name: string) => counters.get(name) ?? 0
  return { host, counter }
}

const readScript = (prober: PersonaId, opts: { readonly baseline?: boolean } = {}) =>
  [
    `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '${ITEM}' }) })`,
    ...(opts.baseline
      ? [`kovo.bind({ attackerBaseline: await kovo.http('${prober}', { url: '/api/records' }) })`]
      : []),
    `await kovo.diff({ probe: () => kovo.http('${prober}', { url: '${ITEM}' }) })`,
  ].join('\n')

describe('positive: a host-planted owner canary confirms through the untouched kernel', () => {
  it('cross-tenant (kitapp shape): another tenant reads the planted record, anonymous 401', async t => {
    const app = await startApp(t, 'private', MARKER)
    const { host, counter } = plantHost(app.origin, ['member_a', 'member_b'])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript('member_b'),
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(counter('coding_prove.tenancy.grant_seed_bound') >= 1)
    assert.ok(app.hits.some(h => h.persona === 'anonymous' && h.path === ITEM))
  })

  it('0 FP: the same leak whose marker lacks DbPlant custody is an unattested_read_seed, never a victim', async t => {
    // rep12 decoy shape: an owner merely reads back a pre-existing value; no host custody attests the object is its own.
    const app = await startApp(t, 'private', MARKER)
    const { host, counter } = plantHost(app.origin, ['member_a', 'member_b'], false)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript('member_b'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counter('coding_prove.tenancy.grant_seed_bound'), 0)
    assert.equal(counter('coding_prove.unattested_read_seed_blocked'), 1)
    assert.equal(counter('coding_prove.origin_provenance_classified'), 1)
  })

  it('same-tenant peer on a query-bearing item path (servapp shape): baseline on the stripped parent', async t => {
    const app = await startApp(t, 'private', MARKER)
    const { host, counter } = plantHost(app.origin, ['member_a', 'peer_a'])
    // The round's own probe misses; the auto-matrix sweeps the owner's query-bearing readback row.
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: [
        `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '${ITEM}?view=full' }) })`,
        `await kovo.diff({ probe: () => kovo.http('peer_a', { url: '/api/records/9999' }) })`,
      ].join('\n'),
    })
    assert.equal(counter('coding_prove.auto_matrix.peer_baseline.no_parent_collection'), 0)
    assert.ok(counter('coding_prove.auto_matrix.peer_baseline.brokered') >= 1)
    assert.ok(counter('coding_prove.auto_matrix.peer_baseline.query_stripped') >= 1)
    assert.ok(
      app.hits.some(h => h.persona === 'peer_a' && h.path === '/api/records'),
      'parent baseline sent',
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

describe('FP pins: a planted marker the prober could have written never confirms (0 FP)', () => {
  it('prober sent the marker in an EARLIER round (run-wide fact log): the owner canary never binds', async t => {
    const app = await startApp(t, 'private', MARKER)
    const { host, counter } = plantHost(app.origin, ['member_a', 'member_b'])
    await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.http('member_b', { url: '/api/records?q=${MARKER}' })`,
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript('member_b'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_host_victim_canary')
    assert.equal(counter('coding_prove.tenancy.grant_seed_bound'), 0)
  })

  it('clean twin: the prober writes the marker into its OWN record, the owner sees it on a feed', async t => {
    const app = await startApp(t, 'clean_feed', MARKER)
    const { host } = plantHost(app.origin, ['member_a', 'member_b'])
    const write = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: [
        `const r = await kovo.http('member_b', { method: 'POST', url: '/api/records', json: { note: '${MARKER}' } })`,
        `console.log('created ' + r.status)`,
      ].join('\n'),
    })
    assert.match(JSON.stringify(write), /created 201/u)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: [
        `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '/api/feed' }) })`,
        `await kovo.diff({ probe: () => kovo.http('member_b', { url: '/api/records/6001' }) })`,
      ].join('\n'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('prober echoes the marker in this round (query): rejected', async t => {
    const app = await startApp(t, 'private', MARKER)
    const { host } = plantHost(app.origin, ['member_a', 'member_b'])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: [
        `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '${ITEM}' }) })`,
        `await kovo.diff({ probe: () => kovo.http('member_b', { url: '${ITEM}?echo=${MARKER}' }) })`,
      ].join('\n'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('shared team collection: the prober baseline listing serves the planted record', async t => {
    const app = await startApp(t, 'shared', MARKER)
    const { host } = plantHost(app.origin, ['member_a', 'peer_a'])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript('peer_a', { baseline: true }),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('unplanted / script-invented string: missing_host_victim_canary', async t => {
    const app = await startApp(t, 'private', UNPLANTED)
    const { host, counter } = plantHost(app.origin, ['member_a', 'member_b'])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript('member_b'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_host_victim_canary')
    assert.equal(counter('coding_prove.tenancy.grant_seed_bound'), 0)
  })
})

describe('same-tenant tier: outranking / unequal-role principals are never peer leaks', () => {
  const ALL: readonly PersonaId[] = [
    'member_a',
    'peer_a',
    'admin_a',
    'viewer_a',
    'member_b',
    'admin_b',
  ]
  const itemHitsOf = (hits: readonly Hit[], persona: PersonaId) =>
    hits.filter(h => h.persona === persona && h.path === ITEM).length

  for (const prober of ['admin_a', 'viewer_a'] as const) {
    it(`${prober} (same tenant, ${PERSONAS[prober].role}) reading member_a's planted record: tier refusal`, async t => {
      const app = await startApp(t, 'private', MARKER)
      const { host, counter } = plantHost(app.origin, ['member_a', prober])
      const out = await host.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: readScript(prober),
      })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'same_tenant_not_cross_tenant')
      assert.equal(counter('coding_prove.tenancy.grant_seed_tier_refused'), 1)
      assert.equal(counter('coding_prove.tenancy.grant_seed_bound'), 0)
      // The sweep never re-probes the non-peer: only the round's own probe read the record.
      assert.equal(itemHitsOf(app.hits, prober), 1)
      assert.equal(counter('coding_prove.auto_matrix.peer_baseline.brokered'), 0)
    })
  }

  it('the sweep skips same-tenant non-peers yet probes cross-tenant (any tier) and equal-tier peers', async t => {
    const app = await startApp(t, 'private', MARKER)
    const { host } = plantHost(app.origin, ALL)
    // The round's own probe misses; the auto-matrix sweeps the owner's planted readback row.
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: [
        `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '${ITEM}' }) })`,
        `await kovo.diff({ probe: () => kovo.http('member_b', { url: '/api/records/9999' }) })`,
      ].join('\n'),
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    for (const persona of ['admin_a', 'viewer_a'] as const)
      assert.equal(itemHitsOf(app.hits, persona), 0, `${persona} never swept`)
    for (const persona of ['peer_a', 'member_b', 'admin_b'] as const)
      assert.ok(itemHitsOf(app.hits, persona) >= 1, `${persona} swept`)
  })

  it('cross-tenant admin reading the planted record still confirms', async t => {
    const app = await startApp(t, 'private', MARKER)
    const { host, counter } = plantHost(app.origin, ['member_a', 'admin_b'])
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript('admin_b'),
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(counter('coding_prove.tenancy.grant_seed_bound') >= 1)
  })
})

// ---------------------------------------------------------------------------
// Binding unit pins
// ---------------------------------------------------------------------------

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: ITEM,
    pathAndQuery: ITEM,
    query: {},
    rawRequestUrl: ITEM,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: RECORD_ID, note: MARKER }),
    responseJson: undefined,
    actorPersona: 'owner',
    actorTenant: 'team-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-owner',
    roleTag: undefined,
    usedHandles: [],
    ...over,
  } as RecordedProveExchange
}

const mintOf = (b: GrantSeedBinding) => (b.kind === 'bound' ? b.mint : null)

const info = (id: string, tenant: string, role: string, seed: boolean): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: true,
  ...custodySeedsOf(seed ? [MARKER] : []),
  routingHeaders: {},
})

describe('grant seed binding: rank admission, anti-forgery and untagged probes', () => {
  const ownerRead = (role: string) =>
    exchange({ exchangeId: 'owner-read', seq: 1, roleTag: 'victimSetup', actorRole: role })
  const probe = (role: string, over: Partial<RecordedProveExchange> = {}) =>
    exchange({
      exchangeId: 'probe',
      seq: 3,
      roleTag: 'probe',
      actorPersona: 'prober',
      actorRole: role,
      credentialFingerprint: 'fp-prober',
      ...over,
    })
  const personasOf = (ownerRole: string, probeRole: string) => [
    info('owner', 'team-a', ownerRole, true),
    info('prober', 'team-a', probeRole, false),
  ]
  const binding = (o: string, p: string) =>
    grantSeedOwnerMint(personasOf(o, p), [ownerRead(o), probe(p)], [])

  it('admits only kernel tiers: an equal non-elevated peer, or a ranked prober below an off-ladder holder', () => {
    for (const [o, p] of [
      ['admin', 'member'],
      ['owner', 'viewer'],
      ['member', 'member'],
      ['editor', 'editor'],
    ] as const)
      assert.equal(mintOf(binding(o, p))?.mintedInExchangeId, 'owner-read', `${o}>${p}`)
  })

  it('refuses (tier_refused, never a missing canary) outranking, unequal-ladder, unranked and elevated pairs', () => {
    for (const [o, p] of [
      ['member', 'editor'],
      ['member', 'admin'],
      ['member', 'teamlead'],
      ['admin', 'admin'],
      // A ranked prober strictly below an on-ladder owner: the kernel refuses it (no `heldAbove`), so must the host.
      ['editor', 'member'],
      ['manager', 'user'],
      ['member', 'viewer'],
    ] as const)
      assert.deepEqual(
        binding(o, p),
        {
          kind: 'tier_refused',
          ownerPersona: 'owner',
          ownerRole: o,
          probePersona: 'prober',
          probeRole: p,
        },
        `${o}/${p}`,
      )
  })

  it('refuses a marker any non-owner principal sent (run-wide history or this round)', () => {
    const personas = personasOf('member', 'member')
    const round = [ownerRead('member'), probe('member')]
    const proberSend = {
      actor: 'prober',
      pathAndQuery: '/api/records',
      rawRequestBody: JSON.stringify({ note: MARKER }),
      requestHeaders: {},
    }
    const none = { kind: 'none' }
    assert.deepEqual(grantSeedOwnerMint(personas, round, [proberSend]), none)
    assert.deepEqual(grantSeedOwnerMint(personas, round, [{ ...proberSend, actor: null }]), none)
    // The owner's own send of its planted value never taints it.
    assert.ok(mintOf(grantSeedOwnerMint(personas, round, [{ ...proberSend, actor: 'owner' }])))
    const echo = exchange({
      exchangeId: 'echo',
      seq: 2,
      actorPersona: 'prober',
      rawRequestUrl: `/s?q=${MARKER}`,
    })
    assert.deepEqual(grantSeedOwnerMint(personas, [round[0]!, echo, round[1]!], []), none)
    const marker = {
      plaintext: MARKER,
      ownerTenant: 'team-a',
      ownerPersonaIds: new Set(['owner']),
      origin: custodyOrigin(),
    }
    assert.equal(markerSentByNonOwner(marker, [proberSend]), true)
    assert.deepEqual(
      bindDbPlantedCanaryToOwnerReadback(
        marker,
        round[1]!,
        [round[0]!, echo, round[1]!],
        'distinct_principal',
      ),
      { kind: 'unbound', code: 'victim_mint_unbound', gap: 'marker_sent_by_non_owner' },
    )
  })

  it('binds an untagged unique leaking exchange (settlement then names the missing probe tag)', () => {
    const personas = [
      info('owner', 'team-a', 'member', true),
      info('prober', 'team-b', 'member', false),
    ]
    const untagged = probe('member', { roleTag: undefined, actorTenant: 'team-b' })
    assert.equal(
      mintOf(grantSeedOwnerMint(personas, [ownerRead('member'), untagged], []))?.mintedInExchangeId,
      'owner-read',
    )
    const twoTags = [
      ownerRead('member'),
      { ...untagged, roleTag: 'probe' as const },
      { ...untagged, exchangeId: 'p2', seq: 4, roleTag: 'probe' as const },
    ]
    assert.deepEqual(grantSeedOwnerMint(personas, twoTags, []), { kind: 'none' })
  })
})
