/**
 * C29 W0A swarm scheduling primitives (pure, hermetic, `$0` LLM):
 *   (b) finite work-class turn leases;
 *   (d) resource-grouped Autorize coalescing packs 4-8 operations per unit without dropping any dossier;
 *   (e) the asset pool width never short-circuits on an internally scaled `run.workerConcurrency`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { maxWorkerConcurrency } from '../src/domain.ts'
import {
  SWARM_AUTORIZE_COALESCE,
  SWARM_WORK_CLASS_LEASES,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  autorizeResourcePrefix,
  autorizeUnitModuleOf,
  planAutorizeWorkUnits,
  SWARM_AUTORIZE_UNIT_PREFIX,
} from '../src/server/engine/autorize-handoff.ts'
import type { AutorizeAnomalyDossier } from '../src/server/engine/autorize-dossier.ts'
import { resolveWorkClassLease } from '../src/server/engine/swarm-turn-leases.ts'
import {
  resolveV9AssetConcurrency,
  sessionAssetSurface,
} from '../src/server/orchestration/run-session-turn-sources.ts'

describe('finite work-class turn leases', () => {
  it('resolves a finite lease for every work class', () => {
    const L = SWARM_WORK_CLASS_LEASES
    const cases: Array<[Parameters<typeof resolveWorkClassLease>[0], number]> = [
      [{ module: 'hyp/sqli/c1', structuralPriorityTier: 15 }, L.hypHighSpt],
      [{ module: 'hyp/sqli/c1', structuralPriorityTier: 3 }, L.hyp],
      [{ module: 'bp/b1' }, L.bp],
      [{ module: 'autorize/rest/op' }, L.autorize],
      [{ module: 'proto/trpc' }, L.proto],
      [{ module: 'GET /items' }, L.rest],
      [{ role: 'scout' }, L.scout],
      [{ role: 'sibling_sweep', module: 'bp/x' }, L.siblingSweep],
    ]
    for (const [u, turns] of cases) {
      const lease = resolveWorkClassLease(u)
      assert.equal(lease.baseTurns, turns, JSON.stringify(u))
      assert.equal(lease.maxTurns, turns + L.progressRenewalTurns)
    }
  })
})

const ORIGIN = 'http://app.test'
let dossierSeq = 0
function dossier(
  transport: AutorizeAnomalyDossier['transport'],
  method: string,
  path: string,
  origin = ORIGIN,
) {
  const n = ++dossierSeq
  return {
    dossierId: `dossier-${n}`,
    status: 'unpremised_dossier',
    kind: 'ANOMALY_CROSS_TENANT_READ',
    captureId: `cap-${n}`,
    origin,
    method,
    pathAndQuery: path,
    pathTemplate: path,
    transport,
    operationKey: `${method} ${path}`,
    ownerPersona: 'tenant_a_owner',
    attackerPersona: 'tenant_b_owner',
    victimTenant: 'tenant-a',
    attackerTenant: 'tenant-b',
    hostExchangeIds: [`gx-${n}`],
    armExchangeIds: {
      owner: `gx-o-${n}`,
      probe: `gx-p-${n}`,
      anon: `gx-a-${n}`,
      attackerBaseline: null,
    },
    rejectedBy: 'missing_role_restriction_premise',
    reason: 'premise missing',
  } satisfies AutorizeAnomalyDossier
}

describe('resource-grouped Autorize unit coalescing', () => {
  it('coalesces 46 single-op dossiers into dense 4-8 op units without dropping a dossier', () => {
    const sizes = [9, 8, 6, 5, 4, 3, 2, 1, 1]
    const ds: AutorizeAnomalyDossier[] = []
    sizes.forEach((count, r) => {
      for (let i = 0; i < count; i++)
        ds.push(dossier('rest', i % 2 ? 'PATCH' : 'GET', `/api/r${r}/:id/sub${i}`))
    })
    for (let i = 0; i < 7; i++)
      ds.push(dossier('trpc', 'POST', `/api/trpc/router${i % 2}.proc${i}`))
    assert.equal(ds.length, 46)
    ds.push({ ...dossier('rest', 'GET', '/api/r0/:id/sub0'), status: 'confirmed' })
    ds.push(dossier('rest', 'GET', '/api/r0/:id/out', 'http://other.test'))
    const groups: Array<{ module: string; operations: number }> = []
    const units = planAutorizeWorkUnits([ORIGIN], ds, { onCoalesced: g => void groups.push(g) })
    assert.ok(units.length >= 6 && units.length <= 10, `46 ops -> ${units.length} units`)
    const { minOpsPerUnit: lo, maxOpsPerUnit: hi } = SWARM_AUTORIZE_COALESCE
    for (const u of units) {
      const ops = (u.brief ?? '').split('\n').filter(l => l.startsWith('## ')).length
      assert.ok(ops >= lo && ops <= hi, `${u.module}: ${ops} ops`)
      assert.ok(u.module.startsWith(SWARM_AUTORIZE_UNIT_PREFIX))
      assert.equal(u.module.split('/')[1], u.module.includes('/trpc/') ? 'trpc' : 'rest')
      assert.ok(u.brief?.includes('Turn lease: 16 turns (autorize)'))
    }
    assert.equal(new Set(units.map(u => u.claimKey)).size, units.length, 'unique claim keys')
    const briefs = units.map(u => u.brief ?? '').join('\n')
    for (const d of ds.slice(0, 46)) {
      const hits = units.filter(u => (u.brief ?? '').includes(`dossier ${d.dossierId} `)).length
      assert.equal(hits, 1, `${d.dossierId} lands in exactly one unit`)
      assert.ok(briefs.includes(`templateId=${d.captureId}`))
    }
    assert.ok(!briefs.includes(`dossier dossier-${ds.length - 1} `), 'confirmed dossier excluded')
    assert.ok(!briefs.includes('other.test'), 'out-of-scope origin excluded')
    assert.deepEqual(
      groups.map(g => g.module),
      units.map(u => u.module),
      'every multi-op unit is reported once',
    )
  })

  it('keeps the legacy single-op unit for a lone operation (streamed dossiers)', () => {
    const d = dossier('rest', 'GET', '/api/solo/:id')
    const groups: unknown[] = []
    const onCoalesced = (g: unknown) => void groups.push(g)
    const [u, ...rest] = planAutorizeWorkUnits([ORIGIN], [d, { ...d, dossierId: 'dup' }], {
      onCoalesced,
    })
    assert.equal(rest.length, 0)
    assert.equal(u!.module, autorizeUnitModuleOf(d))
    assert.ok(u!.brief?.includes('dossier dup '))
    assert.equal(groups.length, 0)
    assert.equal(
      autorizeResourcePrefix({ pathTemplate: '/api/trpc/router.proc?batch=1' }),
      'api/trpc',
    )
    assert.equal(autorizeResourcePrefix({ pathTemplate: '/:id/x' }), '_root')
  })
})

describe('asset pool width', () => {
  const surface = { endpoints: 800, sdlOperations: 0, serverActions: 0, origins: 1 }
  it('does not short-circuit on an internally scaled workerConcurrency of 7', () => {
    const r = resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, undefined, {})
    assert.deepEqual([r.source, r.concurrency], ['surface', r.surface.slots])
    assert.equal(r.surface.slots, 24)
    const multi = resolveV9AssetConcurrency(
      { workerConcurrency: 7 },
      { ...surface, endpoints: 2000, origins: 3 },
      undefined,
      {},
    )
    assert.equal(multi.concurrency, 32)
  })

  it('a scaled run value only floors the surface; operator narrowing and explicit overrides still win', () => {
    const small = { ...surface, endpoints: 10 }
    assert.deepEqual(
      [resolveV9AssetConcurrency({ workerConcurrency: 12 }, small, undefined, {}).concurrency],
      [12],
    )
    assert.equal(
      resolveV9AssetConcurrency({ workerConcurrency: 3 }, surface, undefined, {}).source,
      'run',
    )
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, 5, {}).concurrency, 5)
    assert.equal(
      resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, 99, {}).concurrency,
      maxWorkerConcurrency,
    )
  })

  it('counts max(live ops, static route IR ops) at T=0', () => {
    const base = {
      routes: ['GET /a', 'GET /b'],
      sdlOperations: [{}],
      runtimeServerActions: [],
      approvedOrigins: [ORIGIN],
    }
    const live = sessionAssetSurface({ ...base, staticSurface: { routeIr: [] } } as never)
    assert.equal(live.endpoints + live.sdlOperations + live.serverActions, 3)
    const statics = sessionAssetSurface({
      ...base,
      staticSurface: { routeIr: Array.from({ length: 400 }) },
    } as never)
    assert.equal(statics.endpoints + statics.sdlOperations + statics.serverActions, 400)
  })
})
