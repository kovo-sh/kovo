import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  HostCompletionGate,
  HostCoverageLedger,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  buildAdvisorySurfaceMap,
  buildMinimalSwarmSystemPrompt,
  renderAdvisorySurfaceMap,
  selectBackstopUntouchedFamilies,
} from '../src/server/engine/coding-swarm/advisory-surface-map.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'
import {
  yieldToCoverage,
  type SwarmCoveragePort,
} from '../src/server/engine/coding-swarm/coverage-yield.ts'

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
  const gate = new HostCompletionGate(ledger)
  const port: SwarmCoveragePort & { setFamilyPriorityRanks: typeof gate.setFamilyPriorityRanks } = {
    register: ledger.register.bind(ledger),
    settle: ledger.settle.bind(ledger),
    frontier: () => ledger.frontier(),
    yieldDecision: () => ledger.yieldDecision(),
    requestYieldOrComplete: id => gate.requestYieldOrComplete(id),
    claimNextObligation: id => gate.claim(id),
    setFamilyPriorityRanks: gate.setFamilyPriorityRanks.bind(gate),
  }
  return {
    ledger,
    gate,
    port,
    dispose: () => {
      gate.dispose()
      ledger.dispose()
    },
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

  it('steers early-stopping workers toward untouched high-ranked families via the non-idle backstop', async () => {
    const cov = seededCoverage([
      { method: 'POST', pathTemplate: '/api/v1/alpha' },
      { method: 'POST', pathTemplate: '/api/v1/bravo' },
      { method: 'POST', pathTemplate: '/api/v1/charlie' },
      { method: 'POST', pathTemplate: '/api/v1/delta' },
    ])
    const board = new MinimalSwarmBoard(() => {})
    const counters = new Map<string, number>()
    try {
      const ranks = new Map<string, number>([
        ['/api/v1/delta', 0],
        ['/api/v1/charlie', 1],
        ['/api/v1/bravo', 2],
        ['/api/v1/alpha', 3],
      ])
      cov.port.setFamilyPriorityRanks(ranks)

      // w1 starts on /api/v1/delta; w2 already confirmed /api/v1/charlie on the peer board.
      const first = cov.port.claimNextObligation('w1')
      assert.equal(first?.kind, 'obligation')
      board.touchFamily('w1', '/api/v1/delta')
      board.markConfirmed('w2', 'obligation:POST:/api/v1/charlie@alice', {
        oracle: 'bola',
        subject: 'POST /api/v1/charlie',
        receiptId: 'rcpt-charlie-1',
      })

      const preMap = buildAdvisorySurfaceMap({
        frontier: cov.port.frontier(),
        familyPriorityRanks: ranks,
        board,
      })
      assert.deepEqual(
        selectBackstopUntouchedFamilies(preMap).map(f => f.family),
        ['/api/v1/bravo', '/api/v1/alpha'],
      )

      // w1 tries to exit early -> non-idle backstop steers it to /api/v1/bravo and /api/v1/alpha,
      // skipping already-touched /api/v1/delta and already-confirmed /api/v1/charlie.
      const next = await yieldToCoverage(
        {
          coverage: cov.port,
          workerId: 'w1',
          signal: new AbortController().signal,
          board,
          familyPriorityRanks: ranks,
        },
        (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
      )
      assert.equal(next.kind, 'work')
      const backstopIdx = next.content.indexOf('untouched high-priority families remaining')
      assert.ok(backstopIdx > 0, 'backstop nudge must include untouched families section')
      const backstopSection = next.content.slice(backstopIdx)
      const bravoPos = backstopSection.indexOf('/api/v1/bravo')
      const alphaPos = backstopSection.indexOf('/api/v1/alpha')
      assert.ok(bravoPos > 0 && alphaPos > bravoPos, 'untouched families stay in ranked order')
      assert.ok(!backstopSection.includes('/api/v1/delta'), 'already-touched family skipped')
      assert.ok(!backstopSection.includes('/api/v1/charlie'), 'already-confirmed family skipped')
      assert.equal(counters.get('coverage.backstop_nudge'), 1)

      // w1 was only SUGGESTED /api/v1/bravo (it claimed /api/v1/charlie): a suggestion never marks a family touched,
      // so w2's early stop still sees /api/v1/bravo (now its own claim) and /api/v1/alpha as untouched.
      const nextW2 = await yieldToCoverage(
        {
          coverage: cov.port,
          workerId: 'w2',
          signal: new AbortController().signal,
          board,
          familyPriorityRanks: ranks,
        },
        (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
      )
      assert.equal(nextW2.kind, 'work')
      const w2Section = nextW2.content.slice(
        nextW2.content.indexOf('untouched high-priority families remaining'),
      )
      assert.ok(w2Section.includes('/api/v1/alpha'))
      assert.ok(
        w2Section.includes('/api/v1/bravo'),
        'suggested-but-unprobed family stays untouched',
      )
      assert.equal(nextW2.metadata.coverageWork, 'obligation:POST:/api/v1/bravo@alice')
    } finally {
      board.dispose()
      cov.dispose()
    }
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
