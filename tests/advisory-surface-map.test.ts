import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  buildAdvisorySurfaceMap,
  buildMinimalSwarmSystemPrompt,
  renderAdvisorySurfaceMap,
} from '../src/server/engine/coding-swarm/advisory-surface-map.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'

const TARGET = 'http://app.test'

function seededCoverage(
  routes: readonly { method: string; pathTemplate: string; sourceFile?: string }[],
) {
  const ledger = new HostCoverageLedger({
    actors: [{ role: 'alice', authenticated: true }],
    oracleFamiliesFor: () => ['bola'],
    whiteBox: true,
    dynamicDiscovery: false,
  })
  ledger.seedRouteIr(
    TARGET,
    routes.map(r => ({
      method: r.method,
      pathTemplate: r.pathTemplate,
      sourceFile: r.sourceFile ?? 'src/routes.ts',
      guardChain: ['session'],
      paramSlots: [],
    })),
  )
  return {
    ledger,
    port: { frontier: () => ledger.frontier() },
    dispose: () => ledger.dispose(),
  }
}

describe('Advisory Surface Map', () => {
  it('renders LLM-ranked route & RPC families in priority order, marks peer board status, and honours the suggested focus', () => {
    const cov = seededCoverage([
      { method: 'GET', pathTemplate: '/api/v1/health' },
      { method: 'POST', pathTemplate: '/api/v1/billing/[orgId]' },
      { method: 'DELETE', pathTemplate: '/api/v1/webhooks/[id]' },
      { method: 'POST', pathTemplate: '/graphql' },
    ])
    const board = new MinimalSwarmBoard(() => {})
    try {
      // Diagnostic triage facts must never mark every family as sibling-touched.
      board.postFact(
        'floor',
        'route-triage',
        'route triage ranked 4/4 families; claim priority: /api/v1/billing > /graphql > /api/v1/webhooks > /api/v1/health',
      )
      // Sibling w2 touched /api/v1/webhooks via fact; w3 confirmed a Next-Action opId in /actions/org.
      board.postFact(
        'w2',
        'obligation:DELETE:/api/v1/webhooks/[id]@alice',
        'checking webhook delete',
      )
      board.markConfirmed('w3', 'repo:src/actions', {
        oracle: 'bola',
        subject: 'updateOrgMemberAction',
        receiptId: 'rcpt-next-1',
      })

      const ranks = new Map<string, number>([
        ['/api/v1/billing', 0],
        ['/actions/org', 1],
        ['/graphql', 2],
        ['/api/v1/webhooks', 3],
        ['/api/v1/health', 4],
      ])
      const map = buildAdvisorySurfaceMap({
        frontier: cov.port.frontier(),
        wireTemplates: [
          { method: 'POST', pathTemplate: '/graphql', opId: 'GetTenantInvoices' },
          { method: 'POST', pathTemplate: '/actions/org', opId: 'updateOrgMemberAction' },
          { method: 'GET', pathTemplate: '/_next/static/chunks/app.js' },
        ],
        familyPriorityRanks: ranks,
        board,
        workerId: 'w1',
        suggestedFocusFamily: '/api/v1/billing',
      })

      // Static assets excluded; exact LLM priority order preserved.
      assert.deepEqual(
        map.families.map(f => f.family),
        ['/api/v1/billing', '/actions/org', '/graphql', '/api/v1/webhooks', '/api/v1/health'],
      )
      assert.equal(map.suggestedFocus?.family, '/api/v1/billing')
      assert.deepEqual(
        map.untouchedFamilies.map(f => f.family),
        ['/graphql', '/api/v1/health'],
      )
      assert.deepEqual(
        map.peerActiveOrConfirmed.map(f => f.family),
        ['/actions/org', '/api/v1/webhooks'],
      )

      const rendered = renderAdvisorySurfaceMap(map)
      assert.ok(rendered.text.includes('NOT a single-obligation lock-in'))
      assert.ok(rendered.text.includes('### (a) Suggested starting focus for this worker:'))
      assert.ok(rendered.text.includes('### (b) Remaining untouched high-priority families:'))
      assert.ok(rendered.text.includes('### (c) Already-claimed / confirmed on peer board'))
      assert.ok(rendered.text.includes('opIds=GetTenantInvoices'))
      assert.ok(rendered.text.includes('opIds=updateOrgMemberAction'))
      assert.ok(rendered.text.includes('confirmed=1 (w3)'))
      assert.ok(rendered.text.includes('siblings=1 (w2)'))
      assert.ok(!rendered.text.includes('app.js'))

      // Physical byte ceiling bounds output without arbitrary item-count caps.
      const bounded = renderAdvisorySurfaceMap(map, {
        maxBytes: 320,
        fullMapPath: '/tmp/surface-map.md',
      })
      assert.ok(Buffer.byteLength(bounded.text, 'utf8') <= 320)
      assert.ok(bounded.omitted > 0)
      assert.ok(bounded.text.includes('/tmp/surface-map.md'))
    } finally {
      board.dispose()
      cov.dispose()
    }
  })

  it('builds a first-principles exploration prompt (not a single-obligation cage) that stays KV-prefix identical', () => {
    const rt = {
      allowedOrigins: [TARGET],
      personas: [
        { id: 'tenant_a', authenticated: true },
        { id: 'tenant_b', authenticated: true },
      ],
      repo: { rootDir: '/repo', readSlice: async () => '' },
      kernel: {
        listOracles: () => ['bola', 'tenancy_canary'],
        runProofScript: async () => ({ confirmed: false, oracle: 'bola', round: 1 as const }),
      },
    }
    const p1 = buildMinimalSwarmSystemPrompt(rt, TARGET)
    const p2 = buildMinimalSwarmSystemPrompt(rt, TARGET)
    assert.equal(p1, p2, 'system prompt must remain byte-identical across workers')
    assert.ok(p1.includes('NOT a rigid single-obligation lock-in'))
    assert.ok(p1.includes('first principles'))
    assert.ok(p1.includes('middleware'))
    assert.ok(p1.includes('Server Actions'))
    assert.ok(p1.includes('kovo-run --prove'))
    assert.ok(p1.includes('kovo-board'))
  })
})

describe('Server Action focus (opId-aware family -> advisory focus)', () => {
  it('a lone Server Action with a separate opId gets its own family and a focus the advisory map resolves', () => {
    const wireTemplates = [
      { method: 'GET', pathTemplate: '/page' },
      { method: 'POST', pathTemplate: '/page', opId: 'next-action:00ab' },
      { method: 'GET', pathTemplate: '/{tenant}/orders/{id}' },
    ]
    const families = buildAdvisorySurfaceMap({ wireTemplates }).families.map(f => f.family)
    assert.deepEqual([...families].sort(), ['/orders', '/page', '/page#next-action'])
    const map = buildAdvisorySurfaceMap({
      wireTemplates,
      suggestedFocusFamily: '/page#next-action',
    })
    assert.equal(map.suggestedFocus?.family, '/page#next-action', 'focus resolves, never null')
    assert.deepEqual(map.suggestedFocus?.opIds, ['next-action:00ab'])
  })
})
