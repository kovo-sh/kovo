/**
 * Rung-1 (<5s, `$0`, loopback) pins for same-tenant peer settlement of operator-seeded records: a `member_a` record a
 * `member_b` of the SAME tenant reads (`leaked_same_tenant_peer`) reaches the untouched kernel and confirms only on a
 * host-attested peer claim. Real wire seams: loopback HTTP twin <- real `RequestBroker` <- real `CodingProveHost`
 * round -> real `HostFactLog` -> untouched kernel.
 *   a. grant-seed binding: a same-tenant distinct principal at a kernel-judged tier binds; the owner's own credential,
 *      or no owner readback fail closed; an outranking prober (`kitapp`: an admin reading a member's row) or an
 *      unequal-role credential of the owner tenant (`servapp`: a viewer API token beside a member) is `tier_refused`,
 *      and the matrix's pair classifier (`personaPairTenancyOf`) files neither as a same-tenant peer;
 *   b. vulnerable twin: the auto-matrix peer representative host-brokers the probe persona's parent-collection
 *      `attackerBaseline` between the owner readback and a fresh probe; the kernel confirms (tenancy and RBAC read);
 *   c. clean twin (shared team collection): the brokered `attackerBaseline` already lists `member_a`'s record, so the
 *      untouched kernel rejects it (`attacker_already_entitled`: the peer's own listing serves it; strict 0 FP).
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
  grantSeedOwnerMint,
  personaPairTenancyOf,
  type GrantSeedBinding,
} from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MARKER = 'kovo_tc_PeErSmTn0Rw7q2wE9rT5yU1aZ4'
const RECORD_ID = '5100'

// ---------------------------------------------------------------------------
// a) grant-seed binding attribution
// ---------------------------------------------------------------------------

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: `/api/records/${RECORD_ID}`,
    pathAndQuery: `/api/records/${RECORD_ID}`,
    query: {},
    rawRequestUrl: `/api/records/${RECORD_ID}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: RECORD_ID, note: MARKER }),
    responseJson: undefined,
    actorPersona: 'member_a',
    actorTenant: 'team-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member-a',
    usedHandles: [],
    ...over,
  }
}

const mintOf = (b: GrantSeedBinding) => (b.kind === 'bound' ? b.mint : null)

const personaInfo = (id: string, role: string, seedMarkers: string[]): CodingProvePersonaInfo => ({
  id,
  tenant: 'team-a',
  role,
  authenticated: true,
  ...custodySeedsOf(seedMarkers),
  routingHeaders: {},
})

describe('a) grant seed binds a same-tenant distinct principal only at a kernel-judged tier', () => {
  const ownerRead = exchange({ exchangeId: 'owner-read', seq: 1, roleTag: 'victimSetup' })
  const probeAs = (persona: string, role: string, fingerprint: string | null) =>
    exchange({
      exchangeId: `probe-${persona}`,
      seq: 3,
      roleTag: 'probe',
      actorPersona: persona,
      actorRole: role,
      credentialFingerprint: fingerprint,
    })
  const personas = [
    personaInfo('member_a', 'member', [MARKER]),
    personaInfo('member_b', 'member', []),
  ]

  it('an equal-tier member peer with its own credential binds on the owner readback', () => {
    const probe = probeAs('member_b', 'member', 'fp-member-b')
    const mint = mintOf(grantSeedOwnerMint(personas, [ownerRead, probe], []))
    assert.equal(mint?.mintedInExchangeId, 'owner-read')
    assert.equal(mint?.ownerPersona, 'member_a')
  })

  it('a ranked prober below a named off-ladder holder binds (holder-custody tier)', () => {
    const adminRead = exchange({ exchangeId: 'owner-read', seq: 1, actorRole: 'admin' })
    const owners = [
      personaInfo('member_a', 'admin', [MARKER]),
      personaInfo('member_b', 'member', []),
    ]
    const probe = probeAs('member_b', 'member', 'fp-member-b')
    assert.equal(
      mintOf(grantSeedOwnerMint(owners, [adminRead, probe], []))?.mintedInExchangeId,
      'owner-read',
    )
  })

  it('fails closed on the owner credential or no owner readback', () => {
    const sameCredential = probeAs('member_b', 'member', 'fp-member-a')
    const noCredential = probeAs('member_b', 'member', null)
    const self = probeAs('member_a', 'member', 'fp-member-a2')
    for (const p of [sameCredential, noCredential, self])
      assert.deepEqual(
        grantSeedOwnerMint(personas, [ownerRead, p], []),
        { kind: 'none' },
        p.exchangeId,
      )
    assert.deepEqual(
      grantSeedOwnerMint(personas, [probeAs('member_b', 'member', 'fp-member-b')], []),
      { kind: 'none' },
    )
  })

  it('an outranking prober or an unequal-role same-tenant token is tier_refused (never a missing canary)', () => {
    // kitapp: a superadmin of the owner's tenant reads a member's row; servapp: the owner tenant's viewer API token.
    for (const [persona, role] of [
      ['member_b', 'superadmin'],
      ['member_b', 'admin'],
      ['member_a_token', 'viewer'],
    ] as const) {
      const ps = [personaInfo('member_a', 'member', [MARKER]), personaInfo(persona, role, [])]
      const p = probeAs(persona, role, `fp-${persona}`)
      assert.deepEqual(grantSeedOwnerMint(ps, [ownerRead, p], []), {
        kind: 'tier_refused',
        ownerPersona: 'member_a',
        ownerRole: 'member',
        probePersona: persona,
        probeRole: role,
      })
    }
  })

  it('the matrix pair classifier: peers only at the kernel peer tier, every cross-tenant pair kept', () => {
    const at = (tenant: string, role: string | null) => ({ tenant, role })
    const member = at('team-a', 'member')
    assert.equal(personaPairTenancyOf(member, at('team-a', 'member')), 'same_tenant_peer')
    assert.equal(personaPairTenancyOf(member, at('team-a', 'superadmin')), 'same_tenant_non_peer')
    assert.equal(personaPairTenancyOf(member, at('team-a', 'viewer')), 'same_tenant_non_peer')
    assert.equal(personaPairTenancyOf(member, at('team-a', null)), 'same_tenant_non_peer')
    assert.equal(personaPairTenancyOf(at('team-a', 'admin'), member), 'same_tenant_non_peer')
    assert.equal(personaPairTenancyOf(member, at('team-b', 'superadmin')), 'cross_tenant')
    assert.equal(
      personaPairTenancyOf(at('team-b', 'member'), at('team-a', 'admin')),
      'cross_tenant',
    )
  })
})

// ---------------------------------------------------------------------------
// b/c) loopback auto-matrix peer representative
// ---------------------------------------------------------------------------

type PersonaId = 'member_a' | 'member_b'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'team-a', role: 'member', token: 'sess-member-a-3f91c2d7a4' },
  member_b: { tenant: 'team-a', role: 'member', token: 'sess-member-b-8e27b4f0c1' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly path: string
}

/**
 * Records app: any signed-in team member reads any record by id (the peer leak). `vulnerable`: the collection lists
 * only the caller's OWN records (private records); `shared`: it lists every team record (a shared team collection).
 */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'shared') {
  const records = new Map([[RECORD_ID, { owner: 'member_a' as PersonaId, note: MARKER }]])
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    hits.push({ persona, path: url.pathname })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    const [, api, kind, id] = url.pathname.split('/')
    if (api !== 'api' || kind !== 'records') return json(404, { error: 'not_found' })
    if (id === undefined || id === '') {
      const listed = [...records].filter(([, r]) => twin === 'shared' || r.owner === persona)
      return json(200, { records: listed.map(([rid, r]) => ({ id: rid, note: r.note })) })
    }
    const rec = records.get(id)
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

function peerHost(origin: string) {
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
    runId: 'run-auto-matrix-same-tenant-peer',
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
      const exchangeId = `same-tenant-peer:x${++seq}`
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
        ...custodySeedsOf(id === 'member_a' ? [MARKER] : []),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

/** The owner reads its seeded record; the peer's tagged probe misses (wrong id), so the round itself rejects. */
const MISSED_PROBE_SCRIPT = [
  `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '/api/records/${RECORD_ID}' }) })`,
  `await kovo.diff({ probe: () => kovo.http('member_b', { url: '/api/records/9999' }) })`,
].join('\n')

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: 'vulnerable' | 'shared',
  oracle: 'tenancy_canary' | 'intra_tenant_rbac',
) {
  const app = await startApp(t, twin)
  const { host, counters } = peerHost(app.origin)
  const out = await host.runProofScript(
    oracle === 'tenancy_canary'
      ? { oracle, mode: 'read', script: MISSED_PROBE_SCRIPT }
      : { oracle, script: MISSED_PROBE_SCRIPT },
  )
  const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
  return { out, app, counter }
}

/** The peer's parent-collection read sits strictly between the owner readback and a fresh peer replay. */
function assertBaselineOrdered(hits: readonly Hit[]): void {
  const item = `/api/records/${RECORD_ID}`
  const baseline = hits.findIndex(h => h.persona === 'member_b' && h.path === '/api/records')
  assert.ok(baseline > 0, JSON.stringify(hits))
  assert.ok(hits.slice(0, baseline).some(h => h.persona === 'member_a' && h.path === item))
  assert.ok(hits.slice(baseline + 1).some(h => h.persona === 'member_b' && h.path === item))
}

describe('b) vulnerable twin: a same-tenant peer leak confirms through the untouched kernel', () => {
  for (const oracle of ['tenancy_canary', 'intra_tenant_rbac'] as const) {
    it(`${oracle}: brokered attackerBaseline + anon 401 confirm the same-endpoint peer representative`, async t => {
      const { out, app, counter } = await prove(t, 'vulnerable', oracle)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.reasonCode, 'kernel_confirmed')
      assert.ok(counter('peer_baseline.brokered') >= 1)
      assert.ok(counter('adopted') >= 1)
      assertBaselineOrdered(app.hits)
      assert.ok(
        app.hits.some(h => h.persona === 'anonymous'),
        'anon control sent',
      )
    })
  }
})

describe('c) clean twin (shared team collection): strict 0 false confirmations', () => {
  for (const oracle of ['tenancy_canary', 'intra_tenant_rbac'] as const) {
    it(`${oracle}: the baseline listing the record refutes the peer claim`, async t => {
      const { out, app, counter } = await prove(t, 'shared', oracle)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(counter('peer_baseline.brokered'), 1)
      assert.equal(counter('confirmed'), 0)
      assert.equal(counter('adopted'), 0)
      assertBaselineOrdered(app.hits)
      assert.match(
        String(out.hint ?? ''),
        /auto_matrix: .*leaked_same_tenant_peer.*kernel=rejected:attacker_already_entitled/u,
      )
    })
  }
})
