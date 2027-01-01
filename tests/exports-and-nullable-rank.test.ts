/**
 * DJ-2 polish: a `vertical_canary` hit carries the reader's host-declared privilege tier (`actorPrivilege`) and the
 * route ledger renders it; `verticalCanaryHitsOf` selects exactly those hits; an outranking same-tenant admin reading
 * a subordinate's seed raises zero hits and zero ledger alerts (clean twin).
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { type WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import {
  foreignCanaryHitsOf,
  ownedPlantedCanariesOf,
  verticalCanaryHitsOf,
  type ForeignCanaryHit,
  type PlantedPersonaView,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'

const SEED = 'kovo_seed_benign_marker_dj2s6r2x'
const persona = (id: string, role: string, seedMarkers?: string[]): PlantedPersonaView => ({
  id,
  tenant: 't-a',
  role,
  authenticated: true,
  ...(seedMarkers ? { seedMarkers } : {}),
})
const exchange = (actorPersona: string) => ({
  actorPersona,
  actorTenant: 't-a',
  pathAndQuery: '/api/notes/31',
  responseBody: JSON.stringify({ id: 31, note: SEED }),
  requestBody: undefined,
})

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function ledgerAlerts(actor: string, hits: readonly ForeignCanaryHit[]): WireAnomaly[] {
  const dir = mkdtempSync(join(tmpdir(), 'dj2-s6-r2-'))
  dirs.push(dir)
  const board: WireAnomaly[] = []
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: 'http://app-a.test',
    counter: () => undefined,
    personas: [],
    onAnomaly: a => board.push(a),
  })
  const row: ExploreScriptExchange = {
    exchangeId: 'ex-1',
    persona: actor,
    method: 'GET',
    path: '/api/notes/31',
    status: 200,
    bytes: 40,
    preview: '',
    bodyDigest: 'sha256:0',
    universe: { kind: 'canonical' as const },
    foreignCanaryHits: hits,
  }
  ledger.foldExplore({
    workerId: 'w1',
    roundId: 'r1',
    personaCount: 2,
    plane: dir,
    exchanges: [row],
  })
  return board
}

describe('verticalCanaryHitsOf / actorPrivilege', () => {
  it('a lower-role read of a higher-role seed is a vertical hit carrying the reader tier', () => {
    const seeds = ownedPlantedCanariesOf([
      persona('admin_a', 'admin', [SEED]),
      persona('viewer_a', 'viewer'),
    ])
    const ex = exchange('viewer_a')
    const hits = foreignCanaryHitsOf(ex, ex.responseBody, seeds)
    const vertical = verticalCanaryHitsOf(hits)
    assert.deepEqual(
      vertical.map(h => [h.relation, h.persona, h.actorPrivilege]),
      [['vertical_canary', 'admin_a', 'low']],
    )
    const alerts = ledgerAlerts('viewer_a', hits)
    assert.deepEqual(
      alerts.map(a => a.kind),
      ['vertical_canary'],
    )
    assert.match(
      alerts[0]!.detail,
      /vertical_canary_owners=admin_a\(grant_seed\) actor_privilege=low$/,
    )
  })

  it('clean twin: an outranking admin reading a subordinate seed raises 0 hits and 0 alerts', () => {
    const seeds = ownedPlantedCanariesOf([
      persona('member_a', 'member', [SEED]),
      persona('admin_a', 'admin'),
    ])
    const ex = exchange('admin_a')
    const hits = foreignCanaryHitsOf(ex, ex.responseBody, seeds)
    assert.deepEqual(hits, [])
    assert.deepEqual(verticalCanaryHitsOf(hits), [])
    assert.deepEqual(ledgerAlerts('admin_a', hits), [])
  })

  it('selects only vertical hits; a foreign hit never surfaces', () => {
    const seeds = ownedPlantedCanariesOf([persona('admin_a', 'admin', [SEED])])
    const ex = { ...exchange('member_b'), actorTenant: 't-b' }
    const hits = foreignCanaryHitsOf(ex, ex.responseBody, seeds)
    assert.deepEqual(
      hits.map(h => h.relation),
      ['foreign_canary'],
    )
    assert.deepEqual(verticalCanaryHitsOf(hits), [])
  })
})
