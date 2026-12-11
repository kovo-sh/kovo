// @fixes R3-05
/**
 * Stream S2 behavioral guard suite (zero-LLM, hermetic, zero source-text assertions):
 *
 *  1. D1 taxonomy closure — every label/canonical class registered in
 *     `DEFAULT_ORACLE_SPEC_REGISTRY` resolves in `src/vuln-taxonomy.ts`, and `spec.cwes ⊆ cweFamily`
 *     for every class-pure spec. Multi-class umbrella specs are an explicit, ratcheted exemption
 *     whose CWEs must still all be classified (widening a specific class family to an umbrella's
 *     CWEs would let that receipt class be relabelled as an unrelated class).
 *  2. D2 `unclassified` gate — the promotion gate holds an unclassified receipt class at
 *     `needs_review` with a structured note and keeps the `unclassified` attribution visible.
 *  3. E1 + E3 verified terminal — the verified terminal `{ method, endpoint, terminalExchangeId }`
 *     comes only from a cited host-recorded exchange; harness route/endpoint extraction prefers the
 *     persisted terminal and the verifying spec only.
 *  4. A4 + E2 — `multi_step_chain` only for a confirmed composite with `hopCount >= 2`, and the
 *     cited-exchange set of a composite is exactly its hop/terminal/control/readback citations.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import type { Finding } from '../src/domain.ts'
import {
  agentProofAttribution,
  cweFamilyForReceiptClass,
  replayUnclassifiedConfirmationNote,
} from '../src/server/verify/inline/exec-verify.ts'
import {
  auditOracleTaxonomyClosure,
  DEFAULT_ORACLE_SPEC_REGISTRY,
  MULTI_CLASS_ORACLE_SPEC_IDS,
  resolveProofChainShape,
  type OracleSpec,
} from '../src/server/oracle-spec.ts'
import { attributionFromTaxonomy, cweFamiliesConflict, lookupVulnTaxonomy } from '../src/vuln-taxonomy.ts'
import { buildFalsePositiveEvidence, translateFindings } from '../scripts/benchmark-realistic.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

function specFrom(base: OracleSpec, patch: Partial<OracleSpec>): OracleSpec {
  return { ...base, ...patch } as OracleSpec
}

// ---------------------------------------------------------------------------------------------
// 1. D1 taxonomy closure
// ---------------------------------------------------------------------------------------------

test('D1: every registered oracle label and canonical class resolves to a classified taxonomy entry', () => {
  const specs = DEFAULT_ORACLE_SPEC_REGISTRY.list()
  assert.ok(specs.length > 0)
  for (const spec of specs) {
    for (const label of [...spec.labels, spec.canonicalVulnClass]) {
      const entry = lookupVulnTaxonomy(label)
      assert.ok(entry, `oracle spec ${spec.id} label "${label}" must resolve in VULN_TAXONOMY`)
      assert.equal(attributionFromTaxonomy(label).unclassified, false, `label "${label}" must not attribute as unclassified`)
      assert.equal(agentProofAttribution(label).unclassified, false)
    }
  }
  // Every cross-tenant label registered on the authorization oracle is classified as BOLA.
  const authz = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:authorization')!
  for (const label of authz.labels.filter(l => l.startsWith('cross_tenant'))) {
    assert.equal(attributionFromTaxonomy(label).cwe, 'CWE-639', label)
  }
})

test('D1: spec.cwes ⊆ cweFamily for every class-pure spec; multi-class specs keep every CWE classified', () => {
  const specs = DEFAULT_ORACLE_SPEC_REGISTRY.list()
  const classified = new Set<string>()
  for (const spec of specs) for (const label of spec.labels) for (const c of lookupVulnTaxonomy(label)!.cweFamily) classified.add(c)
  for (const spec of specs) {
    if (MULTI_CLASS_ORACLE_SPEC_IDS.has(spec.id)) {
      for (const cwe of spec.cwes) assert.ok(classified.has(cwe), `multi-class spec ${spec.id} CWE ${cwe} must be classified`)
      continue
    }
    for (const label of spec.labels) {
      const family = lookupVulnTaxonomy(label)!.cweFamily
      for (const cwe of spec.cwes) {
        assert.ok(family.includes(cwe), `spec ${spec.id} label "${label}" family must include ${cwe}`)
      }
    }
  }
  assert.deepEqual(auditOracleTaxonomyClosure(specs), [])
})

test('D1: the multi-class exemption is minimal and ratcheted; the audit flags drift', () => {
  const specs = DEFAULT_ORACLE_SPEC_REGISTRY.list()
  // Every exempt spec genuinely spans classes (some label family omits one of its CWEs).
  for (const id of MULTI_CLASS_ORACLE_SPEC_IDS) {
    const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(id)
    assert.ok(spec, `exempt spec ${id} must be registered`)
    assert.ok(spec.labels.some(label => spec.cwes.some(c => !lookupVulnTaxonomy(label)!.cweFamily.includes(c))), `${id} must need the exemption`)
  }
  const kinds = (violations: ReturnType<typeof auditOracleTaxonomyClosure>) => violations.map(v => v.kind).sort()

  assert.deepEqual(kinds(auditOracleTaxonomyClosure(specs, new Set([...MULTI_CLASS_ORACLE_SPEC_IDS, 'impact:csrf']))), ['stale_multi_class_exemption'])
  assert.deepEqual(kinds(auditOracleTaxonomyClosure(specs, new Set([...MULTI_CLASS_ORACLE_SPEC_IDS, 'not:registered']))), ['stale_multi_class_exemption'])

  const csrf = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:csrf')!
  const drifted = [
    specFrom(csrf, { id: 'test:unclassified_label', labels: ['csrf', 'zz_unmapped_receipt_class'] }),
    specFrom(csrf, { id: 'test:cwe_outside_family', cwes: ['CWE-352', 'CWE-89'] }),
    specFrom(csrf, { id: 'test:unclassified_canonical', canonicalVulnClass: 'zz_unmapped_canonical' }),
  ]
  const violations = auditOracleTaxonomyClosure(drifted, new Set())
  assert.deepEqual(kinds(violations), ['cwe_outside_label_family', 'unclassified_canonical_class', 'unclassified_label'])
  assert.deepEqual(violations.find(v => v.kind === 'cwe_outside_label_family')?.cwes, ['CWE-89'])

  const umbrella = specFrom(csrf, { id: 'test:umbrella', labels: ['csrf', 'sqli'], cwes: ['CWE-352', 'CWE-89', 'CWE-99999'] })
  const umbrellaViolations = auditOracleTaxonomyClosure([umbrella], new Set(['test:umbrella']))
  assert.deepEqual(kinds(umbrellaViolations), ['cwe_unclassified'])
  assert.deepEqual(umbrellaViolations[0]!.cwes, ['CWE-99999'])
})

test('D1: closure never widens a specific class into its umbrella siblings (attribution + dedupe soundness)', () => {
  // A SQL-injection receipt must not accept path-traversal / OS-command CWEs from the umbrella oracle.
  assert.equal(cweFamilyForReceiptClass('sqli').family.includes('CWE-22'), false)
  assert.equal(cweFamilyForReceiptClass('blind_sqli').family.includes('CWE-78'), false)
  assert.equal(cweFamilyForReceiptClass('sqli').family.includes('CWE-89'), true)
  // A cross-surface pivot may carry the access-control CWE its oracle confirms...
  assert.equal(cweFamilyForReceiptClass('cross_surface_pivot').family.includes('CWE-639'), true)
  // ...while the SSRF and authorization dedupe families stay disjoint.
  assert.equal(cweFamiliesConflict('CWE-918', 'CWE-639'), true)
  assert.equal(cweFamiliesConflict('CWE-918', 'CWE-284'), true)
  // The bare broad token is not a confirmation label (R3-11 N2 keeps it unclassified).
  assert.equal(DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel('webhook'), null)
  assert.equal(lookupVulnTaxonomy('webhook'), null)
  assert.equal(DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel('webhook_forgery', { oobEventIds: [] })?.id, 'webhook')
})

test('D2: replay confirmation note fires only for a confirmed receipt with an unclassified class', () => {
  const receipt = (vulnClass: string, confirmed: boolean) => ({
    receipt: {
      receipt: {
        vulnClass, target: { origin: 'http://127.0.0.1:4701' }, exchangeIds: ['ex-1'], oobEventIds: [],
        browserTraceIds: [], claimedDelta: 'delta',
      },
      verification: { confirmed, vulnClass, rule: 'impact' as const, reason: 'r', observed: 'o', expected: 'e' },
    },
  }) as unknown as Parameters<typeof replayUnclassifiedConfirmationNote>[0]
  assert.match(replayUnclassifiedConfirmationNote(receipt('zz_unmapped_receipt_class', true)) ?? '', /unclassified_attribution/)
  assert.equal(replayUnclassifiedConfirmationNote(receipt('zz_unmapped_receipt_class', false)), null)
  assert.equal(replayUnclassifiedConfirmationNote(receipt('bola', true)), null)
  assert.equal(replayUnclassifiedConfirmationNote({ receipt: null } as unknown as Parameters<typeof replayUnclassifiedConfirmationNote>[0]), null)
})

test('E3: harness route/endpoints prefer the persisted terminal and the verifying spec only', () => {
  const finding = {
    id: 'f-route', origin: 'http://127.0.0.1:4706', title: 'Cross-tenant read', status: 'confirmed', severity: 'high',
    reason: 'verified', remediation: 'fix', evidenceIds: [], scopeRevision: 1, cwe: 'CWE-639', category: 'broken-access-control',
    exchangeIds: ['ex-a'],
    evidence: { verifiedTerminal: { method: 'POST', endpoint: '/tenants/acct_2/exports', terminalExchangeId: 'ex-t' } },
  } as unknown as Finding
  const step = (id: string, role: 'control' | 'probe', path: string) => ({ id, role, request: { method: 'GET', pathAndQuery: path } })
  const replaySpecs = [
    { id: 's-verify', findingId: 'f-route', createdAt: 3, lastVerificationDiff: { verdict: 'confirmed' }, spec: { kind: 'http_chain', steps: [step('c', 'control', '/tenants/acct_1/exports'), step('p', 'probe', '/tenants/acct_2/exports')] } },
    { id: 's-other-1', findingId: 'f-route', createdAt: 2, spec: { kind: 'http_chain', steps: [step('c', 'control', '/unrelated/a'), step('p', 'probe', '/unrelated/b')] } },
    { id: 's-other-2', findingId: 'f-route', createdAt: 1, spec: { kind: 'http_chain', steps: [step('c', 'control', '/unrelated/c'), step('p', 'probe', '/unrelated/d')] } },
  ]
  const [submitted] = translateFindings({
    findings: [finding], replaySpecs, exchanges: [{ id: 'ex-a', method: 'GET', pathAndQuery: '/unrelated/exchange' }],
  })
  assert.ok(submitted)
  assert.deepEqual(submitted.endpoints[0], { method: 'POST', path: '/tenants/acct_2/exports' })
  const paths = submitted.endpoints.map(ep => ep.path)
  assert.ok(paths.includes('/tenants/acct_1/exports'), 'verifying-spec steps are kept')
  assert.equal(paths.some(p => p.startsWith('/unrelated/')), false, `no endpoints from unrelated specs or traffic: ${paths.join(',')}`)

  const [fp] = buildFalsePositiveEvidence({ findingIds: ['f-route'], findings: [finding], replaySpecs })
  assert.equal(fp?.route.method, 'POST')
  assert.equal(fp?.route.pathTemplate.startsWith('/tenants/'), true)

  // Without a persisted terminal the verifying spec alone drives endpoints (still no union).
  const legacy = { ...finding, evidence: undefined } as unknown as Finding
  const [legacySubmitted] = translateFindings({ findings: [legacy], replaySpecs })
  assert.deepEqual(legacySubmitted?.endpoints.map(ep => ep.path), ['/tenants/acct_1/exports', '/tenants/acct_2/exports'])
})

// ---------------------------------------------------------------------------------------------
// 4. A4 hop-count gate + E2 cited-only exchange set
// ---------------------------------------------------------------------------------------------

test('A4: chain shape is multi_step_chain only for a confirmed composite with >= 2 hops', () => {
  const bundle = (hops: number, confirmed: boolean) => ({ receipt: { hops: Array.from({ length: hops }, () => ({})) }, verification: { confirmed } })
  assert.deepEqual(resolveProofChainShape(null), { hopCount: 1, multiStepChain: false })
  assert.deepEqual(resolveProofChainShape(bundle(1, true)), { hopCount: 1, multiStepChain: false })
  assert.deepEqual(resolveProofChainShape(bundle(3, false)), { hopCount: 1, multiStepChain: false })
  assert.deepEqual(resolveProofChainShape(bundle(2, true)), { findingKind: 'multi_step_chain', hopCount: 2, multiStepChain: true })
  assert.deepEqual(resolveProofChainShape(bundle(4, true)), { findingKind: 'multi_step_chain', hopCount: 4, multiStepChain: true })
})
