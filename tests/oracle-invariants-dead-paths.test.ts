/**
 * BL-ORACLE-INVARIANTS-DEAD-AND-PROSE guard: the oracle-invariants kernel keeps no dead global canary
 * registry, no prose boundary/boolean helpers, no v8 barrel, and no prod-dead impact descriptor classifier.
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
    'classifyImpactDescriptor',
    'ACTIVE_MARKUP_RE',
    'assessBoundary',
    'assessMfaBypass',
  ]
  for (const name of removed)
    assert.equal(name in oracleInvariants, false, `${name} must not be exported`)
  for (const name of [
    'resolveBoundaryClassForLabel',
    'resolveBoundaryClassForCwe',
    'resolveDescriptorImpactClass',
    'registerOracleClaimEvaluator',
    'sealOracleClaimEvaluators',
    'evaluateRegisteredOracleClaim',
  ])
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
