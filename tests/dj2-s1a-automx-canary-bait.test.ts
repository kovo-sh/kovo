/**
 * DJ-2 S1A paired pins (Rung 1, `<5s`, `$0`; zero kernel edits), canary reader rank: an outranking admin's read of a
 * subordinate's seed is no `foreign_canary` alert (clean-twin trap), while a same-tenant lower-role read of a higher-role
 * seed is a `[wire_fact vertical_canary]` fact (TP).
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  renderWireAnomaly,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import {
  foreignCanaryHitsOf,
  grantSeedHitCountOf,
  ownedPersonaCanariesOf,
  ownedPlantedCanariesOf,
  renderForeignCanaryHit,
  type PlantedPersonaView,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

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
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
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
