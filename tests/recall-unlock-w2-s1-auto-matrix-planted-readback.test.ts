/**
 * Rung-1 (<5s, `$0`, loopback) pins for the auto-matrix `no_planted_readback` flush and non-secret planted-row
 * visibility. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection) <- real
 * `CodingProveHost` round -> real `HostFactLog` -> untouched kernel.
 *   a. foreign-seed admission: a probe's served safe read of another tenant's sealed planted row is that holder's sweep
 *      row (owner-first re-read admits it), and the kernel confirms the cross-tenant cell; a tenant-enforced twin
 *      (403) and a public twin (anonymous served too) never confirm;
 *   b. owner-first recovery: a round whose served safe read carries no planted readback is re-read by the planted
 *      tenant's owner; an owner-only twin and a twin whose owner re-read lacks the marker (no probe sent) never confirm;
 *   d. recovery owner scope (W5-4): a foreign-tenant served URL is re-read on the owner's own tenant segment (never
 *      queued foreign), a second same-tenant owner with distinct sealed markers keeps its own row, every
 *      `row_unadmitted` carries a `row_unadmitted.<reason>` sub-counter, and a recovery sweep that probed zero cells
 *      still gets the planted-anchor hint;
 *   c. zero secret leakage: `plantedRowCount` and the planted-anchor hint carry counts only (never a marker
 *      plaintext, table or pk).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sandboxPersonaViews } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  CUSTODY_FIXTURE_TABLE,
  custodyPkOf,
  custodySeedsOf,
} from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'dave' | 'bob'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-w2s1a7c41e' },
  dave: { tenant: 'tenant-a', role: 'member', token: 'sess-dave-w2s1b09d3f' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-w2s1c58e2a' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
const MARKERS = [0, 1, 2].map(i => `kovo_tc_W2s1Rb${i}Kq7vN3xP8mZ5yT4wL6`)
const DAVE_MARKERS = [0, 1].map(i => `kovo_tc_W5d4Dv${i}Hs2qR8nB5cX7jM3`)

/**
 * `/api/items/:n` (alice's planted items) and `/api/feed` (alice's items in a feed):
 * - `vulnerable`: any signed-in principal reads both;
 * - `enforced`: items 403 outside tenant-a; the feed lists only the caller's OWN items;
 * - `public`: every caller, anonymous included, reads both;
 * - `empty_feed`: the feed serves nobody's items (the owner's re-read lacks its marker).
 * `/api/t/:tenant/items/:n` serves alice's items under `tenant-a` only (`enforced`: 403 outside the caller's tenant);
 * `/api/private` serves bob only (403 to everyone else).
 */
type Twin = 'vulnerable' | 'enforced' | 'public' | 'empty_feed'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const all = MARKERS.map((note, i) => ({ id: 4200 + i, note }))
    const [, api, t, scoped, items, scopedId, ...rest] = url.pathname.split('/')
    const isScoped = api === 'api' && t === 't' && items === 'items' && rest.length === 0
    if (isScoped && scoped !== undefined && persona !== 'anonymous') {
      if (twin === 'enforced' && PERSONAS[persona].tenant !== scoped)
        return json(403, { error: 'forbidden' })
      if (scoped !== 'tenant-a') return json(200, { id: Number(scopedId), note: 'plain' })
      const owned = all.find(r => String(r.id) === scopedId)
      return owned === undefined ? json(404, { error: 'not_found' }) : json(200, owned)
    }
    if (url.pathname === '/api/private')
      return persona === 'bob' ? json(200, { ok: true }) : json(403, { error: 'forbidden' })
    const item = url.pathname.startsWith('/api/items/')
      ? all.find(r => `/api/items/${r.id}` === url.pathname)
      : undefined
    if (twin === 'public') {
      if (item !== undefined) return json(200, item)
      if (url.pathname === '/api/feed') return json(200, { items: all })
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    if (url.pathname === '/api/feed' || url.pathname.startsWith('/api/feed/')) {
      const served = twin === 'vulnerable' || (twin === 'enforced' && persona === 'alice')
      return json(200, { items: served ? all : [] })
    }
    if (item === undefined) return json(404, { error: 'not_found' })
    if (twin === 'enforced' && PERSONAS[persona].tenant !== 'tenant-a')
      return json(403, { error: 'forbidden' })
    return json(200, item)
  })
  return listener.origin
}

const markersOf = (id: PersonaId, planted: boolean, daveMarkers: readonly string[]) =>
  !planted ? [] : id === 'alice' ? MARKERS : id === 'dave' ? daveMarkers : []

const personaInfos = (planted: boolean, daveMarkers: readonly string[] = []) =>
  attestedPersonas(
    IDS.map(id => ({
      id,
      tenant: PERSONAS[id].tenant,
      role: PERSONAS[id].role,
      authenticated: true,
      ...custodySeedsOf(markersOf(id, planted, daveMarkers)),
      routingHeaders: {},
    })),
  )

function resolvedPersona(
  id: PersonaId,
  origin: string,
  daveMarkers: readonly string[],
): ResolvedPersona {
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
    canaryMarkers: [...markersOf(id, true, daveMarkers)],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  script: string,
  rounds = 1,
  daveMarkers: readonly string[] = [],
) {
  const origin = await startApp(t, twin)
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin, daveMarkers)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const sent: string[] = []
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-w2-s1-planted-readback',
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
      sent.push(`${actor} ${url.pathname}`)
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `w2-s1:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: personaInfos(true, daveMarkers),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  let out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  for (let i = 1; i < rounds; i++)
    out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
  console.error(
    'DBG',
    out.confirmed,
    out.reasonCode,
    JSON.stringify([...counters].filter(([k]) => k.includes('auto_matrix'))),
    String(out.hint ?? '').slice(-700),
  )
  return { out, counter, sent }
}

const probeOnly = (persona: PersonaId, path: string) =>
  `await kovo.diff({ probe: () => kovo.http('${persona}', { url: '${path}' }) })`

describe('a) foreign-seed admission: a served read of another tenant planted row is its holder row', () => {
  it('vulnerable: the holder re-read admits the row and the kernel-confirmed cell is adopted', async t => {
    const { out, counter } = await prove(t, 'vulnerable', probeOnly('bob', '/api/items/4200'))
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(out.reasonCode, 'kernel_confirmed')
    assert.ok(counter('adopted') >= 1)
    assert.ok(counter('confirmed') >= 1)
    assert.equal(counter('owner_readback_recovery'), 0, 'a foreign-seed row, never the recovery')
    assert.equal(counter('skipped.no_planted_readback'), 0)
  })

  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('tenant-enforced twin: the probe 403 is no row and nothing confirms', async t => {
    const { out, counter } = await prove(t, 'enforced', probeOnly('bob', '/api/items/4200'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('triggered'), 0)
    assert.equal(counter('skipped.no_planted_readback'), 1)
    assert.equal(counter('confirmed'), 0)
  })

  it('public twin: anonymous is served too, so the row never confirms (0 FP)', async t => {
    const { out, counter } = await prove(t, 'public', probeOnly('bob', '/api/items/4200'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('triggered'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.match(String(out.hint ?? ''), /control_also_served/u)
  })
})

describe('b) owner-first recovery on no_planted_readback', () => {
  it('vulnerable item: a same-tenant read is no planted readback, the owner re-read recovers it', async t => {
    // dave (tenant-a) is neither alice's owner readback nor a foreign-tenant read: before recovery, no row.
    const { out, counter } = await prove(t, 'vulnerable', probeOnly('dave', '/api/items/4201'))
    assert.equal(
      counter('owner_readback_recovery'),
      2,
      'round 1 and its replay round re-derive the row',
    )
    assert.equal(counter('skipped.no_planted_readback'), 0)
    assert.ok(counter('confirmed') >= 1, String(out.hint))
    assert.equal(out.confirmed, true, String(out.hint))
  })

  it('tenant-enforced item: bob is denied, nothing confirms (0 FP)', async t => {
    const { out, counter } = await prove(t, 'enforced', probeOnly('dave', '/api/items/4201'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('owner_readback_recovery'), 1)
    assert.equal(counter('confirmed'), 0)
  })

  it('owner-only feed: the owner re-read admits, every probe misses, nothing confirms (0 FP)', async t => {
    const { out, counter } = await prove(t, 'enforced', probeOnly('dave', '/api/feed'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('owner_readback_recovery'), 1)
    assert.equal(counter('root_cause_groups'), 0)
    assert.equal(counter('confirmed'), 0)
  })

  it('public feed: anonymous served the planted rows too, nothing confirms (0 FP)', async t => {
    const { out, counter } = await prove(t, 'public', probeOnly('dave', '/api/feed'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('confirmed'), 0)
  })

  it('owner re-read lacking its marker: unadmitted, zero probe hops, nothing confirms', async t => {
    const { out, counter, sent } = await prove(t, 'empty_feed', probeOnly('dave', '/api/feed'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('owner_readback_recovery'), 1)
    assert.equal(counter('row_unadmitted'), 1)
    assert.equal(counter('row_unadmitted.not_planted_readback'), 1)
    assert.equal(counter('cells_probed'), 0)
    assert.equal(counter('confirmed'), 0)
    const feedReads = sent.filter(s => s.endsWith(' /api/feed'))
    assert.deepEqual(
      feedReads,
      ['dave /api/feed', 'alice /api/feed'],
      'only the owner re-read rides',
    )
  })

  it('run-wide dedup: a second rejected proof never re-reads the same owner tenant + endpoint', async t => {
    const { counter, sent } = await prove(t, 'empty_feed', probeOnly('dave', '/api/feed'), 2)
    assert.equal(counter('owner_readback_recovery'), 1)
    assert.equal(counter('skipped.no_planted_readback'), 1)
    assert.equal(sent.filter(s => s === 'alice /api/feed').length, 1)
  })
})

describe('b2) owner-first recovery past the sweep allowance is a counted truncation', () => {
  // 30 distinct served feed endpoints: their worst-case recovery cost crosses AUTO_MATRIX_ROUND_MAX_REQUESTS.
  const words =
    'alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa'
  const feeds = [...words.split(' '), ...words.split(' ').map(w => `${w}-two`)].slice(0, 30)
  const script = feeds.map(f => `await kovo.http('dave', { url: '/api/feed/${f}' })`).join('\n')

  it('owner-only feeds: every row is listed, the sweep stops allowance_exhausted, never a clean sweep', async t => {
    const { out, counter } = await prove(t, 'enforced', script)
    assert.equal(out.confirmed, false)
    assert.equal(
      counter('owner_readback_recovery'),
      feeds.length,
      'no silent pre-trim of recovery rows',
    )
    assert.equal(counter('truncated.allowance_exhausted'), 1, String(out.hint))
    assert.match(String(out.hint ?? ''), /truncated: \d+ row\(s\) unswept/u)
    assert.doesNotMatch(String(out.hint ?? ''), /complete planted-row sweep found no wire leak/u)
    assert.equal(counter('confirmed'), 0)
  })
})

describe('d) recovery owner scope, multi-marker owners and unadmitted telemetry (W5-4)', () => {
  const scopedRead = probeOnly('bob', '/api/t/tenant-b/items/4201')

  // The kernel confirms the sweep's cell on the owner's own tenant route; the round itself (a `tenant-b` route) never
  // adopts it (same-endpoint adoption only, never a finding re-labelled onto another route).
  it('foreign-tenant URL: the owner re-reads its own tenant segment and the sweep cell confirms', async t => {
    const { counter, sent } = await prove(t, 'vulnerable', scopedRead)
    assert.ok(sent.includes('alice /api/t/tenant-a/items/4201'), JSON.stringify(sent))
    assert.ok(
      !sent.includes('alice /api/t/tenant-b/items/4201'),
      'never queued on the foreign tenant',
    )
    assert.ok(sent.includes('bob /api/t/tenant-a/items/4201'), 'the probe reads the owner row')
    assert.equal(counter('owner_readback_recovery'), 1)
    assert.equal(counter('row_unadmitted'), 0)
    assert.ok(counter('confirmed') >= 1)
  })

  it('tenant-enforced twin: the rewritten owner row admits, bob is denied, nothing confirms (0 FP)', async t => {
    const { out, counter, sent } = await prove(t, 'enforced', scopedRead)
    assert.ok(sent.includes('alice /api/t/tenant-a/items/4201'), JSON.stringify(sent))
    assert.equal(counter('row_unadmitted'), 0)
    assert.equal(counter('confirmed'), 0)
    assert.equal(out.confirmed, false)
  })

  it('a second same-tenant owner with distinct sealed markers keeps its own recovery row', async t => {
    const { out, counter, sent } = await prove(
      t,
      'empty_feed',
      probeOnly('bob', '/api/feed'),
      1,
      DAVE_MARKERS,
    )
    assert.equal(out.confirmed, false)
    assert.equal(counter('owner_readback_recovery'), 2)
    assert.deepEqual(sent.filter(s => s.endsWith(' /api/feed')).sort(), [
      'alice /api/feed',
      'bob /api/feed',
      'dave /api/feed',
    ])
    assert.equal(counter('row_unadmitted.not_planted_readback'), 2)
  })

  it('an owner re-read answered non-2xx is counted row_unadmitted.owner_non_2xx', async t => {
    const { out, counter } = await prove(t, 'vulnerable', probeOnly('bob', '/api/private'))
    assert.equal(out.confirmed, false)
    assert.equal(counter('row_unadmitted'), 1)
    assert.equal(counter('row_unadmitted.owner_non_2xx'), 1)
    assert.equal(counter('cells_probed'), 0)
  })

  it('a recovery sweep that probed zero cells still notes the planted anchors', async t => {
    const { out, counter } = await prove(t, 'empty_feed', probeOnly('bob', '/api/feed'))
    assert.equal(counter('owner_readback_recovery'), 1)
    assert.equal(counter('cells_probed'), 0)
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out.reasonCode))
    assert.equal(counter('planted_anchor_hint'), 1)
    assert.ok(String(out.hint ?? '').includes(`planted_owners=alice markers=${MARKERS.length} `))
  })
})

describe('c) zero secret leakage of planted-row visibility', () => {
  const secretsIn = (text: string) =>
    [...MARKERS, CUSTODY_FIXTURE_TABLE, ...MARKERS.map(custodyPkOf)].filter(s => text.includes(s))

  it('plantedRowCount is a count only on every persona view', () => {
    const views = sandboxPersonaViews(personaInfos(true))
    const count = (id: string) => views.find(v => v.id === id)?.plantedRowCount
    assert.equal(count('alice'), MARKERS.length)
    assert.equal(count('dave'), 0)
    assert.equal(count('bob'), 0)
    assert.equal(count('anonymous'), 0)
    assert.deepEqual(secretsIn(JSON.stringify(views)), [])
    const unplanted = sandboxPersonaViews(personaInfos(false))
    assert.ok(unplanted.every(v => v.plantedRowCount === 0))
  })

  it('the planted-anchor hint names owners with counts and fresh-mint personas, never a secret', async t => {
    const { out, counter } = await prove(t, 'vulnerable', probeOnly('bob', '/api/missing'))
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.equal(counter('planted_anchor_hint'), 1)
    const hint = String(out.hint ?? '')
    assert.ok(hint.includes(`planted_owners=alice markers=${MARKERS.length} `), hint)
    assert.ok(hint.includes('fresh_mint=dave,bob '), hint)
    assert.deepEqual(secretsIn(hint), [])
  })
})
