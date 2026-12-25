/**
 * BL-ORACLE-INVARIANTS-DEAD-AND-PROSE guard: the oracle-invariants kernel keeps no dead global canary
 * registry, no prose boundary/boolean helpers, no v8 barrel, and no prod-dead impact descriptor classifier.
 * Behavioral only (module namespaces + verdicts); no source-text reads.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import * as oracleInvariants from '../src/server/oracle-invariants.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'
import * as oracleSpec from '../src/server/oracle-spec.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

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
    // S4-N02: the claim-evaluator registry store had no registrar left (permanently empty).
    'listRegisteredClaimEvaluatorKinds',
    'getRegisteredClaimEvaluatorSpecs',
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

test('S4-N02: the terminal registry exposes no dead claim-evaluator projections', () => {
  for (const name of ['listRegisteredClaimKinds', 'claimEvaluatorSpecsFor'])
    assert.equal(name in TerminalOracleRegistry.prototype, false, `${name} must be gone`)
})

// S4-N04 clean-twin FP pin: `recordBrokerExchange` once kept only the first 16 broker secret matches, so an anonymous
// control serving the victim digest at index 16+ lost its public-value veto. Every recorded digest now reaches the kernel.
const owner: ActorIdentity = {
  handle: 'owner_a',
  role: 'owner',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const digestAt = (i: number): string => `a0b1c2d3e4${i.toString(16).padStart(2, '0')}`
const VICTIM_INDEX = 18
const victimFingerprint = {
  sha256Prefix: digestAt(VICTIM_INDEX),
  kind: 'named_secret',
  fieldPath: 'body.items[0].apiKey',
  ownerPersona: 'owner_a',
}

function anonymousControlStep(secretDigestCount: number): ImpactStep {
  const log = new HostFactLog({ signingKey: 'dead-paths-secret-veto-key' })
  const origin = 'http://127.0.0.1:4100'
  log.recordBrokerExchange(
    'ex-anon',
    { origin, method: 'GET', pathAndQuery: '/api/keys' },
    {
      origin,
      method: 'GET',
      pathAndQuery: '/api/keys',
      personaHandle: null,
      status: 200,
      reqHeaders: {},
      respHeaders: { 'content-type': 'application/json' },
      body: '{"items":[{"id":"k1"}]}',
      durationMs: 3,
      secretMatches: Array.from({ length: secretDigestCount }, (_, i) => ({
        sha256Prefix: digestAt(i),
      })),
      bodyTruncated: false,
    },
    { arm: 'control' },
  )
  const step = log.toImpactStep('ex-anon')
  assert.ok(step, 'the recorded anonymous control projects onto an ImpactStep')
  assert.equal(step.actor.handle, null)
  return step
}

const step = (
  overrides: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'actor'>,
): ImpactStep => ({
  method: 'GET',
  route: '/api/keys',
  pathAndQuery: '/api/keys',
  status: 200,
  ...overrides,
})
const entitledControl = step({
  id: 'c-owner',
  arm: 'control',
  actor: owner,
  structuredSecretMatches: [victimFingerprint],
})
const probe = step({
  id: 'p1',
  arm: 'probe',
  actor: member,
  structuredSecretMatches: [victimFingerprint],
})

test('@kernel FP S4-N04: an anonymous control serving the victim digest past index 16 still vetoes it', () => {
  const anon = anonymousControlStep(24)
  assert.equal(
    anon.secretMatches?.length,
    24,
    'every broker secret match is recorded, none sliced away',
  )
  assert.equal(anon.secretMatches?.[VICTIM_INDEX], digestAt(VICTIM_INDEX))
  const disclosed = oracleInvariants.findVictimDisclosedFingerprints({
    probe,
    controls: [entitledControl, anon],
  })
  assert.deepEqual(disclosed, [], 'a publicly served digest is never a victim secret')
})

test('@kernel TP S4-N04: the same disclosure without the public twin still confirms', () => {
  const anon = anonymousControlStep(VICTIM_INDEX)
  assert.equal(anon.secretMatches?.includes(digestAt(VICTIM_INDEX)), false)
  const disclosed = oracleInvariants.findVictimDisclosedFingerprints({
    probe,
    controls: [entitledControl, anon],
  })
  assert.equal(disclosed.length, 1)
  assert.equal(disclosed[0]?.sha256Prefix, digestAt(VICTIM_INDEX))
})
