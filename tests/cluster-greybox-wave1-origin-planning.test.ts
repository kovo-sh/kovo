
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { confirmedCategoryFamily } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { canonicalPlannerDedupeFamily, classifyRepoDirTier, resolveWave1MultiOriginFallback, selectBalancedRepoSourceCandidates } from '../src/server/orchestration/planner/exec-recon-multiorigin.ts'
import { classifyHostTier } from '../src/server/runtime/agent/agent-session.ts'

// Consolidated from tests/m2-planner-origin-dedup.test.ts.
describe('planner origin affinity, confirmed-step dedup, and stem balance', () => {

  describe('2. Multi-origin / multi-hop / authz-alias confirmed-step dedup suppression', () => {
    test('canonicalPlannerDedupeFamily unifies all authz aliases without colliding with non-authz classes', () => {
      const authzAliases = [
        'bola',
        'bfla',
        'idor',
        'broken-access-control',
        'broken_access_control',
        'dual_tenant_abac',
        'cross_tenant_read',
        'cross_tenant_write',
        'cross_tenant_chain',
        'rbac_bypass',
        'privilege_escalation',
        'auth_bypass',
      ]
      for (const alias of authzAliases) {
        assert.equal(
          canonicalPlannerDedupeFamily(alias, confirmedCategoryFamily),
          'authz',
          `authz alias "${alias}" must normalize to "authz"`,
        )
      }

      for (const nonAuthz of ['injection-input', 'sqli_boolean', 'cors-client-side', 'stored_xss', 'ssrf', 'misconfig-exposure', 'auth-identity']) {
        assert.notEqual(
          canonicalPlannerDedupeFamily(nonAuthz, confirmedCategoryFamily),
          'authz',
          `non-authz class "${nonAuthz}" must remain distinct from "authz"`,
        )
      }
    })
  })

  describe('3. Flat src/<service>* branch splitting, route-verified Wave-1 floor & per-origin grey-box fallback', () => {
    test('selectBalancedRepoSourceCandidates splits flat src/<stem>.ts files by service stem while keeping nested service subdirs grouped', () => {
      const candidates: Array<{ full: string; relPath: string; depth: number }> = []
      // 30 flat files under src/service-a* (would starve service-b & service-c if collapsed to "src")
      candidates.push({ full: '/r/src/service-a.ts', relPath: 'src/service-a.ts', depth: 1 })
      candidates.push({ full: '/r/src/service-a-routes.ts', relPath: 'src/service-a-routes.ts', depth: 1 })
      candidates.push({ full: '/r/src/service-a-handlers.ts', relPath: 'src/service-a-handlers.ts', depth: 1 })
      for (let i = 1; i <= 25; i += 1) {
        const name = `src/service-a_${String(i).padStart(2, '0')}.ts`
        candidates.push({ full: `/r/${name}`, relPath: name, depth: 1 })
      }
      // Flat sibling services
      candidates.push({ full: '/r/src/service-b.ts', relPath: 'src/service-b.ts', depth: 1 })
      candidates.push({ full: '/r/src/service-b-routes.ts', relPath: 'src/service-b-routes.ts', depth: 1 })
      candidates.push({ full: '/r/src/service-c.ts', relPath: 'src/service-c.ts', depth: 1 })
      // Nested service subdirs
      candidates.push({ full: '/r/src/billing/routes.ts', relPath: 'src/billing/routes.ts', depth: 2 })
      candidates.push({ full: '/r/src/billing/handlers.ts', relPath: 'src/billing/handlers.ts', depth: 2 })

      const picked = selectBalancedRepoSourceCandidates(candidates, 8)
      assert.equal(picked.length, 8)
      const rels = new Set(picked.map(p => p.relPath))
      const serviceACount = [...rels].filter(r => r.startsWith('src/service-a')).length
      assert.ok(serviceACount >= 2 && serviceACount <= 3, `service-a bucket must get fair share (2-3), got ${serviceACount}`)
      assert.ok(rels.has('src/service-b.ts') || rels.has('src/service-b-routes.ts'), 'flat src/service-b* must NOT be starved by src/service-a*')
      assert.ok(rels.has('src/service-c.ts'), 'flat src/service-c.ts must NOT be starved by src/service-a*')
      assert.ok(rels.has('src/billing/routes.ts'), 'nested src/billing/* must remain grouped as a distinct branch')
    })
  })
})

// Consolidated from tests/m2-wave1-multiorigin.test.ts.
describe('multi-origin Wave-1 planning and source walk', () => {

  describe('1. Multi-origin Grey-Box & monorepo Wave-1 hypothesis preservation', () => {

    test('resolveWave1MultiOriginFallback keeps empty approvedList unmapped and isolates explicitly unmapped multi-repo mounts', () => {
      const emptyRes = resolveWave1MultiOriginFallback({
        hypEntity: 'invoice',
        candidateRouteRefs: ['/api/invoices'],
        approvedList: [],
        activeOrigins: new Set(),
        storedEndpoints: [],
        staticOnlySources: new Set(['repo_ast']),
        explicitlyUnmappedMountedRepo: false,
        normalizeRoute: r => r,
        classifyTier: classifyHostTier,
      })
      assert.deepEqual(emptyRes, { origins: [], unmapped: true })

      const unmappedMultiRepo = resolveWave1MultiOriginFallback({
        hypEntity: 'cronjob',
        candidateRouteRefs: ['/internal/cron/sync'],
        approvedList: ['https://a.example', 'https://b.example'],
        activeOrigins: new Set(['https://a.example', 'https://b.example']),
        storedEndpoints: [],
        staticOnlySources: new Set(['repo_ast']),
        explicitlyUnmappedMountedRepo: true,
        normalizeRoute: r => r,
        classifyTier: classifyHostTier,
      })
      assert.deepEqual(unmappedMultiRepo, { origins: [], unmapped: true })

      // Single-monorepo (explicitlyUnmappedMountedRepo=false) with a quarantined origin excludes the quarantined host
      const monorepoRes = resolveWave1MultiOriginFallback({
        hypEntity: 'boundary',
        candidateRouteRefs: [],
        approvedList: ['https://gated.example', 'https://api.example', 'https://portal.example'],
        activeOrigins: new Set(['https://api.example', 'https://portal.example']),
        storedEndpoints: [
          { origin: 'https://portal.example', pathTemplate: '/home', riskScore: 40, source: 'spa_crawl' },
          { origin: 'https://api.example', pathTemplate: '/api/admin/roles', riskScore: 95, source: 'spa_crawl' },
        ],
        staticOnlySources: new Set(['repo_ast']),
        explicitlyUnmappedMountedRepo: false,
        normalizeRoute: r => r,
        classifyTier: classifyHostTier,
      })
      assert.equal(monorepoRes.unmapped, false)
      assert.deepEqual(monorepoRes.origins, ['https://api.example', 'https://portal.example'])
    })
  })

  describe('2. Service-balanced BFS & round-robin repo source walk', () => {
    test('selectBalancedRepoSourceCandidates prioritizes runtime source dirs over docs/tests/fixtures/migrations and balances across sibling services', () => {
      assert.equal(classifyRepoDirTier('src', 1), 0)
      assert.equal(classifyRepoDirTier('handlers', 1), 0)
      assert.equal(classifyRepoDirTier('docs', 0), 2)
      assert.equal(classifyRepoDirTier('__tests__', 0), 2)
      assert.equal(classifyRepoDirTier('fixtures', 0), 2)
      assert.equal(classifyRepoDirTier('migrations', 0), 2)
      assert.equal(classifyRepoDirTier('src', 2), 2, 'deprioritized subtree must stay deprioritized')

      const candidates: Array<{ full: string; relPath: string; depth: number }> = []
      // Pollute early directories with 60 docs/tests/fixtures/migrations files
      for (let i = 0; i < 20; i += 1) {
        candidates.push({ full: `/r/docs/doc_${i}.ts`, relPath: `docs/doc_${i}.ts`, depth: 1 })
        candidates.push({ full: `/r/__tests__/spec_${i}.ts`, relPath: `__tests__/spec_${i}.ts`, depth: 1 })
        candidates.push({ full: `/r/fixtures/fix_${i}.ts`, relPath: `fixtures/fix_${i}.ts`, depth: 1 })
        candidates.push({ full: `/r/migrations/mig_${i}.ts`, relPath: `migrations/mig_${i}.ts`, depth: 1 })
      }
      // Four sibling services where alpha alone has 60 files (would starve beta/gamma/delta under DFS)
      for (const svc of ['alpha', 'beta', 'gamma', 'delta']) {
        const count = svc === 'alpha' ? 60 : 12
        for (let i = 0; i < count; i += 1) {
          const relPath = `services/${svc}/src/routes/route_${String(i).padStart(2, '0')}.ts`
          candidates.push({ full: `/r/${relPath}`, relPath, depth: 4 })
        }
      }

      const picked = selectBalancedRepoSourceCandidates(candidates, 24)
      assert.equal(picked.length, 24)

      const counts = new Map<string, number>()
      for (const p of picked) {
        const top = p.relPath.startsWith('services/') ? p.relPath.split('/').slice(0, 2).join('/') : p.relPath.split('/')[0]!
        counts.set(top, (counts.get(top) ?? 0) + 1)
      }
      assert.equal(counts.get('docs') ?? 0, 0, 'docs must receive 0 slots while runtime services have files')
      assert.equal(counts.get('__tests__') ?? 0, 0, '__tests__ must receive 0 slots while runtime services have files')
      assert.equal(counts.get('fixtures') ?? 0, 0, 'fixtures must receive 0 slots while runtime services have files')
      assert.equal(counts.get('migrations') ?? 0, 0, 'migrations must receive 0 slots while runtime services have files')
      assert.equal(counts.get('services/alpha'), 6)
      assert.equal(counts.get('services/beta'), 6)
      assert.equal(counts.get('services/gamma'), 6)
      assert.equal(counts.get('services/delta'), 6)
    })
  })
})
