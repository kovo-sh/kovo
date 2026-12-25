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
import { findingStatusOrder, mergeChainFindings } from '../src/findings-view.ts'
import {
  classifyCompositeChainOverlap,
  compositeChainRichnessScore,
  extractCompositeChainDedupSignature,
  extractRowCompositeSignature,
  isGenericSharedAuthOrUtilityEndpoint,
  isSameTerminalCompositeClassCompatible,
  matchesSameClassCompositeDuplicateRow,
  mergeChainFindingWithCompositeUpgrade,
  sortChainDuplicateRows,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import type {
  CompositeChainDedupSignature,
  CompositeChainOverlapDecision,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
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
const checkout3 = receipt([hop('h1', 'POST', '/api/carts'), hop('h2', 'POST', '/api/checkout'), hop('h3', 'POST', '/api/refunds')])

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

  it('3-hop mutate-then-read chain: effective action key is the mutating penultimate hop', () => {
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
      effectiveActionTerminalKey: 'POST /api/orders',
      nonGenericHopKeys: new Set(['POST /api/orders', 'GET /api/orders/:id']),
      upstreamNonGenericKeys: new Set(['POST /api/orders']),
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
      effectiveActionTerminalKey: 'PATCH /api/orders/:id',
      nonGenericHopKeys: new Set(['POST /api/orders', 'GET /api/orders/:id', 'PATCH /api/orders/:id']),
      upstreamNonGenericKeys: new Set(['POST /api/orders', 'GET /api/orders/:id']),
    })
  })

  it('generic terminal falls back to last non-generic hop; ANY method becomes wildcard', () => {
    const r = receipt([hop('h1', 'ANY', '/api/projects/7'), hop('h2', 'POST', '/api/session')])
    const s = sigOf(r)
    assert.deepEqual(
      [s.terminalKey, s.effectiveActionTerminalKey, [...s.nonGenericHopKeys], [...s.upstreamNonGenericKeys]],
      ['POST /api/session', '* /api/projects/:id', ['* /api/projects/:id'], ['* /api/projects/:id']],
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
      [s.terminalKey, s.effectiveActionTerminalKey, [...s.nonGenericHopKeys].sort(), [...s.upstreamNonGenericKeys].sort()],
      [
        'GET /api/reports/:id',
        'GET /api/reports/:id',
        ['GET /api/audit', 'GET /api/reports/:id', 'PUT /api/reports/:id'],
        ['GET /api/audit', 'PUT /api/reports/:id'],
      ],
    )
  })

  it('extractRowCompositeSignature reads evidence, then proofReceipt, then spec', () => {
    const viaProof = extractRowCompositeSignature({ finding: finding({}) }, { proofReceipt: { compositeReceipt: checkout2 } })
    const viaSpec = extractRowCompositeSignature({ finding: finding({}) }, { spec: { compositeReceipt: checkout3 } })
    const none = extractRowCompositeSignature({ finding: finding({}) }, null)
    assert.deepEqual(
      [viaProof?.chainId, viaProof?.terminalKey, viaSpec?.hopCount, viaSpec?.terminalKey, none],
      ['c-checkout', 'POST /api/checkout', 3, 'POST /api/refunds', null],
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

describe('golden: classifyCompositeChainOverlap', () => {
  const both = { originsEquivalent: true, vulnClassesEquivalent: true }
  const diffClass = { originsEquivalent: true, vulnClassesEquivalent: false }

  it('identical chains collapse in place; non-equivalent origins or <2 hops never collapse', () => {
    const a = sigOf(checkout2)
    const single = sigOf(receipt([hop('h1', 'POST', '/api/checkout')]))
    const decisions: CompositeChainOverlapDecision[] = [
      classifyCompositeChainOverlap(a, sigOf(checkout2), both),
      classifyCompositeChainOverlap(a, a, { originsEquivalent: false, vulnClassesEquivalent: true }),
      classifyCompositeChainOverlap(a, single, both),
      classifyCompositeChainOverlap(single, a, both),
    ]
    assert.deepEqual(decisions, ['collapse_in_place', 'none', 'none', 'none'])
  })

  it('same terminal with different vuln class: depends on shared upstream or shared chainId', () => {
    const term = (up: string, chainId?: string) =>
      sigOf(receipt([hop('h1', 'POST', up), hop('h2', 'PATCH', '/api/orders/5')], chainId ? { chainId } : {}))
    assert.deepEqual(
      [
        classifyCompositeChainOverlap(term('/api/coupons'), term('/api/wallets'), diffClass),
        classifyCompositeChainOverlap(term('/api/coupons'), term('/api/coupons'), diffClass),
        classifyCompositeChainOverlap(term('/api/coupons', 'same'), term('/api/wallets', 'same'), diffClass),
        classifyCompositeChainOverlap(term('/api/coupons'), term('/api/wallets'), both),
      ],
      ['none', 'collapse_in_place', 'collapse_in_place', 'collapse_in_place'],
    )
  })

  it('same path with incompatible terminal methods and disjoint hops stays distinct', () => {
    const a = sigOf(receipt([hop('h1', 'POST', '/api/a'), hop('h2', 'PATCH', '/api/orders/5')]))
    const b = sigOf(receipt([hop('h1', 'POST', '/api/b'), hop('h2', 'DELETE', '/api/orders/5')]))
    assert.deepEqual([classifyCompositeChainOverlap(a, b, both), classifyCompositeChainOverlap(b, a, both)], ['none', 'none'])
  })

  it('subset chains: shallower incoming collapses, deeper incoming defers to supersession', () => {
    const shallow = sigOf(checkout2)
    const deep = sigOf(checkout3)
    assert.deepEqual(
      [classifyCompositeChainOverlap(shallow, deep, both), classifyCompositeChainOverlap(deep, shallow, both)],
      ['collapse_in_place', 'defer_to_supersession'],
    )
  })

  it('shared effective action key (mutate-then-read) with >=1 overlap collapses in place', () => {
    const a = sigOf(receipt([hop('h1', 'POST', '/api/login'), hop('h2', 'POST', '/api/invoices'), hop('h3', 'GET', '/api/invoices/9')]))
    const b = sigOf(receipt([hop('h1', 'POST', '/api/teams'), hop('h2', 'POST', '/api/invoices'), hop('h3', 'GET', '/api/invoices/9/summary')]))
    assert.deepEqual(
      [a.effectiveActionTerminalKey, b.effectiveActionTerminalKey, classifyCompositeChainOverlap(a, b, diffClass), classifyCompositeChainOverlap(b, a, diffClass)],
      ['POST /api/invoices', 'POST /api/invoices', 'collapse_in_place', 'collapse_in_place'],
    )
  })

  it('pairwise decision matrix is stable under argument order and hop-list identity', () => {
    const chains: Record<string, CompositeChainDedupSignature> = {
      c2: sigOf(checkout2),
      c3: sigOf(checkout3),
      c4: sigOf(checkout4),
      other: sigOf(receipt([hop('h1', 'POST', '/api/tickets'), hop('h2', 'PUT', '/api/tickets/3')])),
    }
    const names = Object.keys(chains)
    const matrix = names.map(i => names.map(j => classifyCompositeChainOverlap(chains[i]!, chains[j]!, both)))
    assert.deepEqual(matrix, [
      ['collapse_in_place', 'collapse_in_place', 'collapse_in_place', 'none'],
      ['defer_to_supersession', 'collapse_in_place', 'collapse_in_place', 'none'],
      // c4 vs c3 share the exact terminal, so the same-terminal branch collapses before subset/defer logic.
      ['defer_to_supersession', 'collapse_in_place', 'collapse_in_place', 'none'],
      ['none', 'none', 'none', 'collapse_in_place'],
    ])
    // Re-running is deterministic.
    assert.deepEqual(names.map(i => names.map(j => classifyCompositeChainOverlap(chains[i]!, chains[j]!, both))), matrix)
  })
})

describe('golden: row-level duplicate matching, sorting and merge upgrade', () => {
  it('matchesSameClassCompositeDuplicateRow decisions', () => {
    const cand = sigOf(checkout2)
    const sameRow = { finding: finding({ evidence: { compositeReceipt: checkout2 } }) }
    const aliasRow = { finding: finding({ origin: 'http://other:9000', evidence: { compositeReceipt: checkout2 } }), sourceOrigins: ['http://127.0.0.1:3000'] }
    const otherPortRow = { finding: finding({ origin: 'http://localhost:4000', evidence: { compositeReceipt: checkout2 } }) }
    const singleRow = { finding: finding({ evidence: { compositeReceipt: receipt([hop('h1', 'POST', '/api/checkout')]) } }) }
    const same = matchesSameClassCompositeDuplicateRow(ORIGIN, cand, sameRow)
    assert.deepEqual(same, { matched: true, rowSig: sigOf(checkout2) })
    assert.deepEqual(
      [
        matchesSameClassCompositeDuplicateRow(ORIGIN, null, sameRow),
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, aliasRow).matched,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, otherPortRow).matched,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, singleRow).matched,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, singleRow).rowSig?.hopCount,
        matchesSameClassCompositeDuplicateRow(ORIGIN, cand, { finding: finding({}) }),
      ],
      [{ matched: false, rowSig: null }, true, false, false, 1, { matched: false, rowSig: null }],
    )
  })

  it('sortChainDuplicateRows: status rank first, then richer chain first (in place)', () => {
    const sigs: Record<string, CompositeChainDedupSignature | null> = {
      pendingRich: sigOf(checkout4),
      confirmedPoor: sigOf(checkout2),
      confirmedRich: sigOf(checkout3),
      confirmedNone: null,
    }
    const rows = [
      { id: 'pendingRich', finding: finding({ status: 'pending' }) },
      { id: 'confirmedNone', finding: finding({}) },
      { id: 'confirmedPoor', finding: finding({}) },
      { id: 'confirmedRich', finding: finding({}) },
    ]
    const out = sortChainDuplicateRows(rows, findingStatusOrder, r => sigs[r.id] ?? null)
    assert.equal(out, rows)
    assert.deepEqual(out.map(r => r.id), ['confirmedRich', 'confirmedPoor', 'confirmedNone', 'pendingRich'])
  })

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

describe('golden: class compatibility gates', () => {

  it('isSameTerminalCompositeClassCompatible table', () => {
    type Side = Parameters<typeof isSameTerminalCompositeClassCompatible>[0]
    const table: Array<[Side, Side, boolean]> = [
      [{ cwe: 'CWE-362' }, { cwe: 'CWE-639' }, true],
      [{ cwe: 'cwe-840' }, { cwe: ' CWE-362 ' }, true],
      [{ cwe: 'CWE-345' }, { cwe: 'CWE-841' }, true],
      [{ cwe: 'CWE-347' }, { cwe: 'CWE-639' }, false],
      [{ cwe: 'CWE-79' }, { cwe: 'CWE-639' }, false],
      [{ cwe: null }, { cwe: 'CWE-639' }, false],
      [{}, {}, false],
    ]
    assert.deepEqual(table.map(([a, b]) => [a, b, isSameTerminalCompositeClassCompatible(a, b)]), table)
  })
})
