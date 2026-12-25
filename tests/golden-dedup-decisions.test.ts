/**
 * Golden characterization suite for `src/server/core/dedup/composite-chain-dedup.ts`.
 *
 * Locks in the CURRENT deterministic dedup decisions for multi-step composite
 * chains (control vs. variant chain pairs). This is characterization, not a spec: if a decision
 * here changes, the change must be intentional and the golden updated in the same diff.
 *
 * All endpoints are neutral synthetic placeholders; the suite is hermetic (no I/O, no timers).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { Finding } from '../src/domain.ts'
import { mergeChainFindings } from '../src/findings-view.ts'
import {
  compositeChainRichnessScore,
  extractCompositeChainDedupSignature,
  isGenericSharedAuthOrUtilityEndpoint,
  mergeChainFindingWithCompositeUpgrade,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import type { CompositeChainDedupSignature } from '../src/server/core/dedup/composite-chain-dedup.ts'
import type { RawCompositeReceiptLike } from '../src/server/core/dedup/composite-chain-dedup-signature.ts'
import { DEFAULT_ORIGIN_POLICY } from '../src/server/core/dedup/origin-policy.ts'

const originsEquivalent = (a: string | null | undefined, b: string | null | undefined): boolean =>
  DEFAULT_ORIGIN_POLICY.equivalent(a, b)

// The raw receipt shape is module-private; derive it from an exported signature.
type Receipt = RawCompositeReceiptLike
type Hop = NonNullable<Receipt['hops']>[number]
type FindingWithEvidence = Finding & { evidence?: Record<string, unknown> }

const ORIGIN = 'http://localhost:3000'

function hop(hopId: string, method: string | null, pathAndQuery: string, extra: Partial<Hop> = {}): Hop {
  return { hopId, target: { method, pathAndQuery }, ...extra }
}

function receipt(hops: Hop[], extra: Partial<Receipt> = {}): Receipt {
  return { hops, ...extra }
}

function sigOf(r: Receipt, origin: string = ORIGIN): CompositeChainDedupSignature {
  const s = extractCompositeChainDedupSignature({ origin, compositeReceipt: r })
  assert.ok(s, 'expected a non-null signature')
  return s
}

function finding(overrides: Partial<FindingWithEvidence>): FindingWithEvidence {
  return {
    id: 'f-1',
    origin: ORIGIN,
    title: 'Composite chain',
    status: 'confirmed',
    severity: 'high',
    reason: 'reason',
    remediation: 'remediation',
    evidenceIds: [],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
    ...overrides,
  }
}

// Reusable chains.
const checkout2 = receipt([hop('h1', 'POST', '/api/carts'), hop('h2', 'POST', '/api/checkout')], { chainId: 'c-checkout' })
const checkout4 = receipt([
  hop('h1', 'POST', '/api/carts'),
  hop('h2', 'POST', '/api/checkout'),
  hop('h3', 'POST', '/api/payments'),
  hop('h4', 'POST', '/api/refunds'),
])

describe('golden: endpoint and origin primitives', () => {
  it('isGenericSharedAuthOrUtilityEndpoint classification table', () => {
    const table: Array<[string, boolean]> = [
      ['', false],
      ['   ', false],
      // Exact-endpoint layer of the one shared vocabulary: open subtrees and resource instances are never generic.
      ['/', true],
      ['/api/status', true],
      ['/metrics', true],
      ['/auth/callback', false],
      ['/oauth/authorize', false],
      ['/.well-known/jwks.json', false],
      ['/api/public/invoices/:id', false],
      ['/static/reports/:id', false],
      ['/auth/callback/extra', false],
      ['/login', true],
      ['/login/', true],
      ['/LOGIN', true],
      ['/api/login', true],
      ['/api/v1/me', true],
      ['/v2/token', true],
      ['/health', true],
      ['/healthz', true],
      ['/oauth/token', true],
      ['/auth', true],
      ['/auth/refresh', false],
      ['/api/session', true],
      ['/auth/session', true],
      ['/api/public/invoices', false],
      ['/api/login/history', false],
      ['/api/users/me', false],
      ['/api/orders/:id', false],
    ]
    assert.deepEqual(table.map(([p]) => [p, isGenericSharedAuthOrUtilityEndpoint(p)]), table)
  })

  it('originsEquivalent: exact scheme+port, loopback aliasing only', () => {
    const table: Array<[string | null | undefined, string | null | undefined, boolean]> = [
      ['http://localhost:3000', 'http://localhost:3000', true],
      ['HTTP://LOCALHOST:3000/', 'http://localhost:3000', true],
      ['http://localhost:3000', 'http://127.0.0.1:3000', true],
      ['http://[::1]:3000', 'http://localhost:3000', true],
      ['http://localhost:3000', 'http://localhost:3001', false],
      ['http://localhost:3000', 'https://localhost:3000', false],
      ['http://app:3000', 'http://localhost:3000', false],
      ['https://a.example.test', 'https://b.example.test', false],
      [null, 'http://localhost:3000', false],
      ['', '', false],
      [undefined, undefined, false],
    ]
    assert.deepEqual(table.map(([a, b]) => [a, b, originsEquivalent(a, b)]), table)
  })
})

describe('golden: extractCompositeChainDedupSignature', () => {
  it('returns null for degenerate inputs', () => {
    assert.equal(extractCompositeChainDedupSignature({}), null)
    assert.equal(extractCompositeChainDedupSignature({ evidence: null }), null)
    assert.equal(extractCompositeChainDedupSignature({ compositeReceipt: receipt([]) }), null)
    assert.equal(extractCompositeChainDedupSignature({ compositeReceipt: { hops: 'x' } }), null)
    assert.equal(extractCompositeChainDedupSignature({ compositeReceipt: 'not-an-object' }), null)
  })

  it('3-hop mutate-then-read chain: generic login hop is dropped and the read terminal is normalized', () => {
    const r = receipt(
      [hop('h1', 'POST', '/api/login'), hop('h2', 'POST', '/api/orders'), hop('h3', 'GET', '/api/orders/42')],
      { chainId: '  c-1  ', replayMode: 'fresh_clean_replay', causalEdges: [{}, {}] },
    )
    assert.deepEqual(extractCompositeChainDedupSignature({ origin: '  http://localhost:3000 ', compositeReceipt: r }), {
      chainId: 'c-1',
      hopCount: 3,
      verifiedEdgeCount: 2,
      isModeA: true,
      origin: 'http://localhost:3000',
      terminalMethod: 'GET',
      terminalNormalizedEndpoint: '/api/orders/:id',
      terminalKey: 'GET /api/orders/:id',
      nonGenericHopKeys: new Set(['POST /api/orders', 'GET /api/orders/:id']),
    })
  })

  it('verification terminalEndpoint (leading verb) and verifiedEdges override receipt data', () => {
    const r = receipt([hop('h1', 'POST', '/api/orders'), hop('h2', 'GET', '/api/orders/{id}')], { causalEdges: [{}] })
    const s = extractCompositeChainDedupSignature({
      evidence: { compositeReceipt: r, compositeVerification: { terminalEndpoint: 'patch /api/orders/{id}', verifiedEdges: [{}, {}, {}] } },
    })
    assert.deepEqual(s, {
      chainId: null,
      hopCount: 2,
      verifiedEdgeCount: 3,
      isModeA: false,
      origin: null,
      terminalMethod: 'PATCH',
      terminalNormalizedEndpoint: '/api/orders/:id',
      terminalKey: 'PATCH /api/orders/:id',
      nonGenericHopKeys: new Set(['POST /api/orders', 'GET /api/orders/:id', 'PATCH /api/orders/:id']),
    })
  })

  it('generic terminal is never a non-generic hop key; ANY method becomes wildcard', () => {
    const r = receipt([hop('h1', 'ANY', '/api/projects/7'), hop('h2', 'POST', '/api/session')])
    const s = sigOf(r)
    assert.deepEqual(
      [s.terminalKey, [...s.nonGenericHopKeys]],
      ['POST /api/session', ['* /api/projects/:id']],
    )
  })

  it('hostExchanges override hop targets; terminalHopId selects a non-last terminal', () => {
    const r = receipt(
      [
        hop('h1', 'GET', '/placeholder-a', { exchangeIds: ['ex-1'] }),
        hop('h2', 'GET', '/api/reports/9'),
        hop('h3', 'GET', '/api/audit'),
      ],
      { terminalImpact: { terminalHopId: 'h2' } },
    )
    const hostExchanges = new Map([['ex-1', { method: 'PUT', pathAndQuery: '/api/reports/9?draft=1' }]])
    const s = extractCompositeChainDedupSignature({ origin: ORIGIN, compositeReceipt: r, hostExchanges })
    assert.ok(s)
    assert.deepEqual(
      [s.terminalKey, [...s.nonGenericHopKeys].sort()],
      ['GET /api/reports/:id', ['GET /api/audit', 'GET /api/reports/:id', 'PUT /api/reports/:id']],
    )
  })

  it('compositeChainRichnessScore = hops*100 + edges*10 + modeA*5', () => {
    const rich = sigOf(receipt([hop('a', 'POST', '/api/x'), hop('b', 'POST', '/api/y'), hop('c', 'GET', '/api/z')], {
      replayMode: 'fresh_clean_replay',
      causalEdges: [{}, {}],
    }))
    assert.deepEqual(
      [compositeChainRichnessScore(null), compositeChainRichnessScore(undefined), compositeChainRichnessScore(rich), compositeChainRichnessScore(sigOf(checkout2))],
      [0, 0, 325, 200],
    )
  })
})

describe('golden: merge upgrade', () => {
  it('mergeChainFindingWithCompositeUpgrade upgrades only confirmed+confirmed with strictly richer incoming', () => {
    const exEv = { compositeReceipt: checkout2 }
    const inEv = { compositeReceipt: checkout4 }
    const existing = finding({ id: 'ex', reason: 'ex-reason', verification: 'ex-ver', impact: 'ex-impact', replaySpecId: 'spec-ex', evidence: exEv })
    const incoming = finding({ id: 'in', reason: 'in-reason', verification: 'in-ver', impact: 'in-impact', replaySpecId: 'spec-in', evidence: inEv })
    const up = mergeChainFindingWithCompositeUpgrade(existing, incoming) as FindingWithEvidence
    assert.deepEqual(
      { id: up.id, reason: up.reason, verification: up.verification, impact: up.impact, replaySpecId: up.replaySpecId, evidence: up.evidence },
      { id: 'ex', reason: 'in-reason', verification: 'in-ver', impact: 'in-impact', replaySpecId: 'spec-in', evidence: inEv },
    )
    // Poorer incoming, or a non-confirmed side: identical to the plain chain merge.
    assert.deepEqual(mergeChainFindingWithCompositeUpgrade(incoming, existing), mergeChainFindings(incoming, existing))
    const pendingIncoming = { ...incoming, status: 'pending' as const }
    assert.deepEqual(mergeChainFindingWithCompositeUpgrade(existing, pendingIncoming), mergeChainFindings(existing, pendingIncoming))
    // Equal richness does not upgrade.
    const twin = finding({ id: 'twin', reason: 'twin-reason', evidence: { compositeReceipt: checkout2 } })
    assert.equal(mergeChainFindingWithCompositeUpgrade(existing, twin).reason, mergeChainFindings(existing, twin).reason)
  })

  it('mergeChainFindingWithCompositeUpgrade preserves every distinct secondary composite receipt', () => {
    const secondaries = Array.from({ length: 17 }, (_, i) => ({
      chainSignature: `sig-${String(i).padStart(2, '0')}`, chainId: null, hopCount: 2, compositeReceipt: checkout2,
    }))
    const existing = finding({ id: 'ex', evidence: { compositeReceipt: checkout4, secondaryCompositeReceipts: secondaries.slice(0, 9) } })
    const incoming = finding({ id: 'in', evidence: { compositeReceipt: checkout4, secondaryCompositeReceipts: secondaries.slice(8) } })
    const merged = mergeChainFindingWithCompositeUpgrade(existing, incoming) as FindingWithEvidence
    assert.deepEqual(merged.evidence?.secondaryCompositeReceipts, secondaries)
  })
})
