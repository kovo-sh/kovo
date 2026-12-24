/**
 * DJ-2 S1A paired pins (Rung 1, `<5s`, `$0`, loopback; zero kernel edits):
 * - auto-matrix sibling preservation: an outranking prober (an ancestor tenant's declared admin) never shares a
 *   root-cause group with a sibling tenant's member on the same endpoint, so the sibling's leaking cell settles through
 *   its own representative (TP) and a sibling `403` on the clean twin confirms nothing (0 FP);
 * - canary reader rank: an outranking admin's read of a subordinate's seed is no `foreign_canary` alert (clean-twin
 *   trap), while a same-tenant lower-role read of a higher-role seed is a `[wire_fact vertical_canary]` fact (TP).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  renderWireAnomaly,
  SwarmRouteLedger,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  foreignCanaryHitsOf,
  grantSeedHitCountOf,
  ownedPersonaCanariesOf,
  ownedPlantedCanariesOf,
  renderForeignCanaryHit,
  type PlantedPersonaView,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ---------------------------------------------------------------------------------------------------------------
// Auto-matrix sibling preservation (real broker -> real prove host -> untouched kernel)
// ---------------------------------------------------------------------------------------------------------------

type PersonaId = 'alice' | 'root' | 'bob'
/** `root` is the ancestor tenant's admin (listed first, so its cell is probed first); `bob` a sibling tenant member. */
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-61d0f2c9b7' },
  root: { tenant: 'tenant-root', role: 'admin', token: 'sess-root-2b84e7a1c5' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-9c3f5d08e2' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
const ROW_ID = '7301'
const MARKER = 'kovo_tc_DjTwS1aRw7q2wE9rT5yU1x'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** `vulnerable` serves any principal the row; `clean` serves its owner only (every other principal: 403). */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const hits: { persona: PersonaId | 'anonymous'; path: string }[] = []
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
    if (url.pathname === '/api/profile/me') return json(200, { name: persona })
    if (url.pathname !== `/api/records/${ROW_ID}`) return json(404, { error: 'not_found' })
    if (twin === 'clean' && persona !== 'alice') return json(403, { error: 'forbidden' })
    return json(200, { id: ROW_ID, note: MARKER })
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
    canaryMarkers: id === 'alice' ? [MARKER] : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function proveSweep(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const app = await startApp(t, twin)
  const origin = app.origin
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
    runId: `run-dj2-s1a-${twin}`,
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
      const exchangeId = `dj2-s1a:x${++seq}`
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
        ...custodySeedsOf(id === 'alice' ? [MARKER] : []),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  // The script's own probe reads another endpoint, so the round rejects, the host sweep runs, and a confirmed sweep
  // representative is counted but never adopted: the round's hint carries every root-cause group line.
  const script = [
    `kovo.bind({ victimSetup: await kovo.http('alice', { url: '/api/records/${ROW_ID}' }) })`,
    `await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/profile/me' }) })`,
  ].join('\n')
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
  return { out, app, counter, hint: String(out.hint ?? '') }
}

describe('auto-matrix: an outranking prober never discards a sibling cell on the same endpoint', () => {
  it('TP: the sibling member cell keeps its own leak group and the kernel confirms it', async t => {
    const { out, app, counter, hint } = await proveSweep(t, 'vulnerable')
    assert.ok(counter('triggered') >= 1, JSON.stringify(out))
    // Both probers were swept on the same endpoint: root (first) and bob.
    const probed = new Set(app.hits.map(h => h.persona))
    assert.ok(probed.has('root') && probed.has('bob'), JSON.stringify(app.hits))
    // Two groups: the outranking admin's and the sibling's; the sibling group names bob alone and is confirmed.
    assert.match(hint, /leaked prober=outranking rows=1 probes=root kernel=/u, hint)
    assert.match(hint, /\/api\/records\/:id leaked rows=1 probes=bob kernel=confirmed/u, hint)
    assert.doesNotMatch(hint, /probes=root,bob|probes=bob,root/u, hint)
    assert.ok(counter('confirmed') >= 1, hint)
  })

  it('clean twin: every non-owner 403 is denied and the sweep confirms nothing (0 FP)', async t => {
    const { hint, counter } = await proveSweep(t, 'clean')
    assert.ok(counter('triggered') >= 1, hint)
    assert.match(hint, /\/api\/records\/:id denied rows=1 probes=bob kernel=not_settled/u, hint)
    assert.match(hint, /denied prober=outranking rows=1 probes=root kernel=not_settled/u, hint)
    assert.doesNotMatch(hint, /leaked/u, hint)
    assert.equal(counter('confirmed'), 0, hint)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Canary reader rank: no admin bait, a vertical canary fact
// ---------------------------------------------------------------------------------------------------------------

const SEED = 'kovo_seed_benign_marker_dj2s1a7c'
const persona = (
  id: string,
  tenant: string,
  role: string,
  seedMarkers?: string[],
): PlantedPersonaView => ({
  id,
  tenant,
  role,
  authenticated: true,
  ...(seedMarkers ? { seedMarkers } : {}),
})
const exchange = (actorPersona: string, actorTenant: string) => ({
  actorPersona,
  actorTenant,
  pathAndQuery: '/api/notes/31',
  responseBody: JSON.stringify({ id: 31, note: SEED }),
  requestBody: undefined,
})

describe('canary reader rank', () => {
  it('clean-twin trap: a same-tenant outranking admin reading a subordinate seed or mint raises no foreign_canary', () => {
    const roster = [
      persona('member_a', 't-a', 'member', [SEED]),
      persona('admin_a', 't-a', 'admin'),
    ]
    const ex = exchange('admin_a', 't-a')
    assert.deepEqual(foreignCanaryHitsOf(ex, ex.responseBody, ownedPlantedCanariesOf(roster)), [])
    const mints = ownedPersonaCanariesOf(
      [{ handle: '$mint_1', plaintext: SEED, ownerPersona: 'member_a' }],
      roster,
    )
    assert.deepEqual(foreignCanaryHitsOf(ex, ex.responseBody, mints), [])
  })

  it('pmr-563476390e04: an admin of another tenant reading a lower-ranked seed or mint stays a foreign_canary', () => {
    const roster = [
      persona('member_a', 't-a', 'member', [SEED]),
      persona('admin_b', 't-b', 'admin'),
      persona('platform_admin', 't-root', 'admin'),
    ]
    const seeds = ownedPlantedCanariesOf(roster)
    const mints = ownedPersonaCanariesOf(
      [{ handle: '$mint_1', plaintext: SEED, ownerPersona: 'member_a' }],
      roster,
    )
    for (const [actor, tenant] of [
      ['admin_b', 't-b'],
      ['platform_admin', 't-root'],
    ] as const) {
      const ex = exchange(actor, tenant)
      const seedHits = foreignCanaryHitsOf(ex, ex.responseBody, seeds)
      assert.deepEqual(
        seedHits.map(h => [h.relation, h.source, h.persona]),
        [['foreign_canary', 'grant_seed', 'member_a']],
        actor,
      )
      assert.equal(grantSeedHitCountOf([{ foreignCanaryHits: seedHits }]), 1, actor)
      assert.deepEqual(
        foreignCanaryHitsOf(ex, ex.responseBody, mints).map(h => [h.relation, h.source, h.persona]),
        [['foreign_canary', 'round_mint', 'member_a']],
        actor,
      )
    }
  })

  it('a non-outranking cross-tenant reader still raises foreign_canary (the advisory keeps its recall)', () => {
    const seeds = ownedPlantedCanariesOf([
      persona('member_a', 't-a', 'member', [SEED]),
      persona('member_b', 't-b', 'member'),
    ])
    const ex = exchange('member_b', 't-b')
    const hits = foreignCanaryHitsOf(ex, ex.responseBody, seeds)
    assert.deepEqual(
      hits.map(h => [h.relation, h.source, h.persona]),
      [['foreign_canary', 'grant_seed', 'member_a']],
    )
    assert.equal(grantSeedHitCountOf([{ foreignCanaryHits: hits }]), 1)
  })

  it('TP: a same-tenant lower-role read of a higher-role seed is a [wire_fact vertical_canary] board fact', () => {
    const seeds = ownedPlantedCanariesOf([
      persona('admin_a', 't-a', 'admin', [SEED]),
      persona('viewer_a', 't-a', 'viewer'),
      persona('peer_admin_a', 't-a', 'admin'),
    ])
    const lower = exchange('viewer_a', 't-a')
    const hits = foreignCanaryHitsOf(lower, lower.responseBody, seeds)
    assert.deepEqual(
      hits.map(h => [h.relation, h.source, h.persona]),
      [['vertical_canary', 'grant_seed', 'admin_a']],
    )
    assert.equal(grantSeedHitCountOf([{ foreignCanaryHits: hits }]), 0, 'never a foreign seed hit')
    const line = renderForeignCanaryHit(hits[0]!)
    assert.ok(line.startsWith('[wire_fact vertical_canary] persona=admin_a offset='), line)
    assert.ok(!line.includes(SEED), 'the seed plaintext is masked in the snippet')
    // An equal-rank same-tenant colleague is neither foreign nor vertical.
    const peer = exchange('peer_admin_a', 't-a')
    assert.deepEqual(foreignCanaryHitsOf(peer, peer.responseBody, seeds), [])

    const dir = mkdtempSync(join(tmpdir(), 'dj2-s1a-'))
    disposers.push(() => rmSync(dir, { recursive: true, force: true }))
    const board: WireAnomaly[] = []
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => undefined,
      personas: [],
      onAnomaly: a => board.push(a),
    })
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r3',
      personaCount: 3,
      plane: dir,
      exchanges: [
        {
          exchangeId: 'ex-9',
          persona: 'viewer_a',
          method: 'GET',
          path: '/api/notes/31',
          status: 200,
          bytes: lower.responseBody.length,
          preview: '',
          bodyDigest: 'sha256:0',
          foreignCanaryHits: hits,
        },
      ],
    })
    const kinds = board.map(a => a.kind)
    assert.ok(
      renderWireAnomaly(board[0]!).startsWith('[wire_fact vertical_canary] GET'),
      String(kinds),
    )
    assert.deepEqual(kinds, ['vertical_canary'])
  })
})
