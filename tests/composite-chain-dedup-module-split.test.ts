/**
 * Composite chain dedup is a facade over cohesive `composite-chain-dedup-*.ts` sub-modules. These tests pin the
 * production-live public surface (same runtime keys, identical bindings), guard that the retired prod-dead
 * supersession cascade (and its single-label host-alias collapse) stays deleted, and walk the secondary
 * composite receipt merge through the live store-chokepoint merge path.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { existsSync } from 'node:fs'
import type { Finding } from '../src/domain.ts'
import * as classCompat from '../src/server/core/dedup/composite-chain-dedup-class-compat.ts'
import * as rootViolation from '../src/server/core/dedup/composite-chain-dedup-root-violation.ts'
import * as signature from '../src/server/core/dedup/composite-chain-dedup-signature.ts'
import * as facade from '../src/server/core/dedup/composite-chain-dedup.ts'
import * as originPolicy from '../src/server/core/dedup/origin-policy.ts'
import { DEFAULT_ORIGIN_POLICY } from '../src/server/core/dedup/origin-policy.ts'
import * as rootViolationEdge from '../src/server/core/dedup/root-violation-edge.ts'

const originsEquivalent = (a: string, b: string): boolean => DEFAULT_ORIGIN_POLICY.equivalent(a, b)

const ORIGIN = 'https://app.example.test'

type Hop = { hopId: string; target: { origin: string; method: string; pathAndQuery: string } }
const hop = (hopId: string, method: string, pathAndQuery: string): Hop => ({
  hopId,
  target: { origin: ORIGIN, method, pathAndQuery },
})
const receipt = (chainId: string, hops: Hop[]) => ({
  chainId,
  hops,
  causalEdges: [],
  terminalImpact: { terminalHopId: hops[hops.length - 1]!.hopId },
})
const chainFinding = (id: string, evidence: Record<string, unknown>): Finding =>
  ({
    id,
    origin: ORIGIN,
    title: 'Composite chain',
    status: 'confirmed',
    severity: 'high',
    reason: id,
    remediation: 'remediation',
    evidenceIds: [],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
    evidence,
  }) as Finding

describe('composite-chain-dedup facade surface', () => {
  test('exports exactly the production-live runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'brokerOriginExchangesOf',
      'canonicalAliasOrigin',
      'chainFindingRootViolationKey',
      'classifyCompositeChainOverlap',
      'classifyRootViolationQuotientPair',
      'compositeChainRichnessScore',
      'compositeChainSignatureKey',
      'extractCompositeChainDedupSignature',
      'extractRowCompositeSignature',
      'isGenericSharedAuthOrUtilityEndpoint',
      'isSameTerminalCompositeClassCompatible',
      'matchesSameClassCompositeDuplicateRow',
      'matchesSameTerminalCrossClassCompositeRow',
      'mergeChainFindingWithCompositeUpgrade',
      'originPolicyFromBrokerExchanges',
      'planRestoredChainRededup',
      'rollupRootViolationBlastRadius',
      'sortChainDuplicateRows',
    ])
  })

  test('re-exported bindings are the sub-module originals', () => {
    const pairs: Array<[unknown, unknown]> = [
      [facade.classifyCompositeChainOverlap, signature.classifyCompositeChainOverlap],
      [facade.compositeChainRichnessScore, signature.compositeChainRichnessScore],
      [facade.extractCompositeChainDedupSignature, signature.extractCompositeChainDedupSignature],
      [facade.extractRowCompositeSignature, signature.extractRowCompositeSignature],
      [facade.classifyRootViolationQuotientPair, rootViolation.classifyRootViolationQuotientPair],
      [facade.planRestoredChainRededup, rootViolation.planRestoredChainRededup],
      [facade.rollupRootViolationBlastRadius, rootViolation.rollupRootViolationBlastRadius],
      [
        facade.isSameTerminalCompositeClassCompatible,
        classCompat.isSameTerminalCompositeClassCompatible,
      ],
    ]
    for (const [viaFacade, original] of pairs) assert.strictEqual(viaFacade, original)
  })
})

describe('retired supersession cascade stays deleted', () => {
  test('no sub-module re-grows the prod-dead resolver or the single-label host-alias collapse', () => {
    for (const retiredModule of ['supersession', 'terminal']) {
      const path = `../src/server/core/dedup/composite-chain-dedup-${retiredModule}.ts`
      assert.equal(existsSync(new URL(path, import.meta.url)), false, path)
    }
    const surfaces: Array<Record<string, unknown>> = [facade, signature, rootViolation, classCompat]
    for (const retired of [
      'resolveCompositeSupersessionMatch',
      'matchCausalPrefixPartialChainSupersession',
      'matchSameTerminalCompositeDedup',
      'compositeOriginsHostAliasEquivalent',
      'compositeChainOriginsEquivalent',
      'matchSubstantialUpstreamCompositeOverlap',
      'evidenceOf',
      'isAuthzPrivescClassSupersessionCompatible',
      'withSecondaryConfirmedCompositeReceipt',
    ]) {
      for (const mod of surfaces) assert.equal(retired in mod, false, retired)
    }
  })

  test('retired verify-transcript dedup adapters stay deleted', () => {
    const surfaces: Array<Record<string, unknown>> = [facade, originPolicy, rootViolationEdge]
    for (const retired of [
      'withCallerDenials',
      'originPolicyFromVerifyTranscript',
      'transcriptOriginExchangesOf',
      'isCredentiallessExchange',
    ]) {
      for (const mod of surfaces) assert.equal(retired in mod, false, retired)
    }
  })

  test('clean twin: two distinct single-label hosts on one port are never origin-equivalent', () => {
    assert.equal(originsEquivalent('http://app:4800', 'http://billing:4800'), false)
    assert.equal(originsEquivalent('http://app:4800', 'http://127.0.0.1:4800'), false)
    assert.equal(originsEquivalent('http://localhost:4800', 'http://127.0.0.1:4800'), true)
  })
})

describe('secondary composite receipts through the live chain-finding merge', () => {
  const evA = {
    compositeReceipt: receipt('c-a', [
      hop('h1', 'POST', '/api/projects/7/share'),
      hop('h2', 'PATCH', '/api/projects/7/owner'),
    ]),
  }
  const evB = {
    compositeReceipt: receipt('c-b', [
      hop('h1', 'POST', '/api/teams/3/join'),
      hop('h2', 'GET', '/api/teams/3/keys'),
      hop('h3', 'PUT', '/api/teams/3/keys'),
    ]),
  }
  const sigB = facade.compositeChainSignatureKey(evB)!
  const secondaryB = {
    chainSignature: sigB,
    chainId: 'c-b',
    hopCount: 3,
    compositeReceipt: evB.compositeReceipt,
  }

  test('a secondary receipt on the existing finding survives a richer incoming upgrade exactly once', () => {
    assert.ok(sigB)
    const existing = chainFinding('f-a', { ...evA, secondaryCompositeReceipts: [secondaryB] })
    const merged = facade.mergeChainFindingWithCompositeUpgrade(
      existing,
      chainFinding('f-b2', { ...evB }),
    )
    const ev = (merged as Finding & { evidence?: Record<string, unknown> }).evidence!
    assert.equal(ev.compositeReceipt, evB.compositeReceipt, 'richer incoming composite is promoted')
    assert.equal(
      ev.secondaryCompositeReceipts,
      undefined,
      'the promoted primary chain is never duplicated as a secondary',
    )

    const kept = facade.mergeChainFindingWithCompositeUpgrade(
      existing,
      chainFinding('f-a2', { ...evA }),
    )
    const keptEv = (kept as Finding & { evidence?: Record<string, unknown> }).evidence!
    const secondary = keptEv.secondaryCompositeReceipts as Array<{ chainSignature: string }>
    assert.deepEqual(
      secondary.map(r => r.chainSignature),
      [sigB],
    )
  })

  test('root-violation projection of a restored chain finding stays null without an anchored edge', () => {
    const finding = { origin: ORIGIN, evidence: { ...evA, hopActors: { h1: 'alice', h2: null } } }
    assert.equal(facade.planRestoredChainRededup(finding, null, 'f-1'), null)
  })
})
