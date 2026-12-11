/**
 * BL-ORACLE-INVARIANTS-DEAD-AND-PROSE guard: the oracle-invariants kernel keeps no dead global canary
 * registry, no prose boundary/boolean helpers, no v8 barrel, and classifies impact only from typed labels.
 * Behavioral only (module namespaces + verdicts); no source-text reads.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as oracleInvariants from '../src/server/oracle-invariants.ts'
import * as oracleSpec from '../src/server/oracle-spec.ts'

test('dead helpers, the global canary registry and the v8/boolean barrels are gone from the kernel surface', () => {
  const removed = [
    'classifyBoundaryClaim',
    'booleanPredicateTruth',
    'RuntimeCanaryStore',
    'registerCanaryMarker',
    'registerCanaryMarkers',
    'clearRegisteredCanaryMarkers',
    'assessBooleanDifferential',
    'canonicalPredicateSkeleton',
    'normalizeCarrierForAntiReflection',
    'parseBooleanPredicate',
    'verifyBooleanTriangleBinding',
    'evaluateV8OracleFamily',
    'evaluateDualTenantAbac',
    'evaluateTemporalRevocation',
    'evaluateEconomicConservation',
    'evaluateCryptographicScopeReplay',
    'evaluateParserCacheDifferential',
    'resolveTenantRole',
    'hasTenantRoleAtLeast',
  ]
  for (const name of removed)
    assert.equal(name in oracleInvariants, false, `${name} must not be exported`)
  for (const name of ['resolveBoundaryClassForLabel', 'resolveBoundaryClassForCwe'])
    assert.equal(name in oracleSpec, false, `${name} lost its only caller and must be gone`)
  // Live members stay.
  assert.equal(typeof oracleInvariants.flattenJson, 'function')
  assert.equal(typeof oracleInvariants.matchRegisteredCanary, 'function')
})

test('canary matching is per-call only: nothing leaks between calls', () => {
  const marker = { value: 'kovo-cnry-guard-51c2', tenant: 'tenant-a' }
  assert.equal(
    oracleInvariants.matchRegisteredCanary(`x ${marker.value} y`, [marker])?.tenant,
    'tenant-a',
  )
  assert.equal(oracleInvariants.matchRegisteredCanary(`x ${marker.value} y`), null)
  assert.equal(oracleInvariants.matchRegisteredCanary(`x ${marker.value} y`, null), null)
})

test('classifyImpactDescriptor ignores narrative prose; typed labels still classify', () => {
  const prose = [
    'CSRF: cross-site request forgery on settings',
    'Mass assignment over-post of role',
    'Cross-tenant IDOR broken access control',
    'Invoice workflow step-skip breaks a business invariant',
    'Stored XSS scripting in the card',
    'Open redirect via next parameter',
    'Sensitive data exposure leak',
    'Vertical privilege escalation',
  ]
  for (const title of prose) {
    const parts = { title, impact: title, description: title } as Parameters<
      typeof oracleInvariants.classifyImpactDescriptor
    >[0]
    assert.equal(oracleInvariants.classifyImpactDescriptor(parts), 'other', title)
  }
  assert.equal(oracleInvariants.classifyImpactDescriptor({ vulnClass: 'bola' }), 'authorization')
  assert.equal(oracleInvariants.classifyImpactDescriptor({ cwe: 'CWE-841' }), 'business_logic')
  assert.equal(oracleInvariants.classifyImpactDescriptor({ category: 'sqli' }), 'injection')
})

test('a vulnClass resolving to other never shadows the typed CWE gate (label downgrade)', () => {
  const { classifyImpactDescriptor } = oracleInvariants
  assert.equal(classifyImpactDescriptor({ vulnClass: 'ssrf', cwe: 'CWE-639' }), 'authorization')
  assert.equal(classifyImpactDescriptor({ vulnClass: 'ssrf' }), 'other')
  assert.equal(classifyImpactDescriptor({ vulnClass: 'bola', cwe: 'CWE-918' }), 'authorization')
})
