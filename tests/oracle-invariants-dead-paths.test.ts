/**
 * BL-ORACLE-INVARIANTS-DEAD-AND-PROSE guard: the oracle-invariants kernel keeps no dead global canary
 * registry, no prose boundary/boolean helpers, no v8 barrel, and classifies impact only from typed labels.
 * Behavioral only (module namespaces + verdicts); no source-text reads.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import * as oracleInvariants from '../src/server/oracle-invariants.ts'
import * as oracleSpec from '../src/server/oracle-spec.ts'
import {
  TranscriptStore,
  evaluateClaims,
  type VerifyClaim,
  type VerifyOracleResult,
} from '../src/server/verify-claims.ts'

const ORIGIN = 'http://127.0.0.1:4417'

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

// --- evaluateClaims: a typed BOLA claim titled with business-logic words is judged as authorization ---

const sha256 = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex')
const PERSONAS: Record<string, { header: string; role: string }> = {
  owner_a: { header: 'Bearer guard-owner-a', role: 'owner (tenant-a)' },
  member_b: { header: 'Bearer guard-member-b', role: 'member (tenant-b)' },
  viewer_b: { header: 'Bearer guard-viewer-b', role: 'viewer (tenant-b)' },
}
const INV = '/api/invoices/inv_Gd7Lq2Vx9KpR'
const INVOICE = {
  id: 'inv_Gd7Lq2Vx9KpR',
  tenant_id: 'tenant-a',
  owner_id: 'owner_a',
  amount_cents: 42000,
}
const OWN_INVOICE = {
  id: 'inv_Gd7Lq2Vx9KpR',
  tenant_id: 'tenant-b',
  owner_id: 'member_b',
  amount_cents: 42000,
}
type Ex = readonly [id: string, arm: string, persona: string, status: number, body: unknown]

function run(
  exchanges: readonly Ex[],
  claimExtra: Record<string, unknown>,
  label: { title: string; cwe?: string },
): VerifyOracleResult {
  const store = new TranscriptStore(Buffer.alloc(32, 9))
  const ids = new Map<string, string>()
  exchanges.forEach(([id, arm, persona, status, body], i) => {
    const text = JSON.stringify(body)
    const rec = store.record({
      op: 'http',
      startedAt: 1_700_000_000_000 + i * 100,
      durationMs: 10,
      request: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: INV,
        headers: { authorization: PERSONAS[persona]!.header },
        bodyBytes: 0,
        bodySha256: sha256(''),
        personaHandle: persona,
        sessionRole: arm,
        actorRoleLabel: PERSONAS[persona]!.role,
        nonce: 'guard-nonce',
      },
      response: {
        status,
        headers: { 'content-type': 'application/json' },
        bodyBytes: Buffer.byteLength(text),
        bodySha256: sha256(text),
        mediaType: 'application/json',
      },
      body: text,
    })
    ids.set(id, rec.exchangeId)
  })
  const claim = {
    kind: 'impact',
    impactClass: 'authorization',
    probeExchangeId: ids.get('prb'),
    controlExchangeIds: ['entitled', 'denied'].map(id => ids.get(id)),
    resourceTenant: 'tenant-a',
    ...claimExtra,
  } as unknown as VerifyClaim
  return evaluateClaims(store, [claim], {
    factLog: HostFactLog.fromTranscriptStore(store),
    allowedExchangeIds: new Set(store.list().map(r => r.exchangeId)),
    cwe: label.cwe ?? null,
    category: null,
    title: label.title,
    description: `${label.title}: the request crossed a business invariant.`,
  })
}

const PROSE_TITLES = ['Invoice workflow invariant bypass', 'Business-logic state-transition flaw']

test('vulnerable twin: a typed BOLA claim whose title says workflow/invariant confirms as authorization', () => {
  for (const title of PROSE_TITLES) {
    const res = run(
      [
        ['entitled', 'control', 'owner_a', 200, INVOICE],
        ['denied', 'control', 'viewer_b', 403, { error: 'forbidden' }],
        ['prb', 'probe', 'member_b', 200, INVOICE],
      ],
      { vulnClass: 'bola' },
      { title },
    )
    assert.equal(res.passed, true, `${title}: ${res.failures.join(' | ')}`)
  }
})

test('clean twins: unbacked claims still reject under the same prose titles', () => {
  for (const title of PROSE_TITLES) {
    // Self-read: the probe is served its own tenant's record, so no victim is bound.
    const selfRead = run(
      [
        ['entitled', 'control', 'owner_a', 200, INVOICE],
        ['denied', 'control', 'viewer_b', 403, { error: 'forbidden' }],
        ['prb', 'probe', 'member_b', 200, OWN_INVOICE],
      ],
      { vulnClass: 'bola' },
      { title },
    )
    assert.equal(selfRead.passed, false, `${title}: self-read must reject`)
    // Denied probe: no crossing at all, under a typed label and with no typed label.
    for (const extra of [{ vulnClass: 'bola' }, {}]) {
      const denied = run(
        [
          ['entitled', 'control', 'owner_a', 200, INVOICE],
          ['denied', 'control', 'viewer_b', 403, { error: 'forbidden' }],
          ['prb', 'probe', 'member_b', 403, { error: 'forbidden' }],
        ],
        extra,
        { title },
      )
      assert.equal(denied.passed, false, `${title}: denied probe must reject`)
    }
  }
})

test('a claim-borne vulnClass resolving to other never shadows the typed CWE gate (label downgrade)', () => {
  const { classifyImpactDescriptor } = oracleInvariants
  assert.equal(classifyImpactDescriptor({ vulnClass: 'ssrf', cwe: 'CWE-639' }), 'authorization')
  assert.equal(classifyImpactDescriptor({ vulnClass: 'ssrf' }), 'other')
  assert.equal(classifyImpactDescriptor({ vulnClass: 'bola', cwe: 'CWE-918' }), 'authorization')
  // End to end: a lone self-read under a typed CWE-639 finding stays rejected when a body_contains
  // claim downgrades itself to an 'other'-class label.
  const store = new TranscriptStore(Buffer.alloc(32, 9))
  const text = JSON.stringify(OWN_INVOICE)
  const prb = store.record({
    op: 'http',
    startedAt: 1_700_000_000_000,
    durationMs: 10,
    request: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: INV,
      headers: { authorization: PERSONAS.member_b!.header },
      bodyBytes: 0,
      bodySha256: sha256(''),
      personaHandle: 'member_b',
      sessionRole: 'probe',
      actorRoleLabel: PERSONAS.member_b!.role,
      nonce: 'guard-nonce',
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(text),
      bodySha256: sha256(text),
      mediaType: 'application/json',
    },
    body: text,
  }).exchangeId
  const claims = [
    { kind: 'status', exchangeId: prb, expected: 200 },
    { kind: 'body_contains', exchangeId: prb, text: 'amount_cents', vulnClass: 'ssrf' },
  ] as VerifyClaim[]
  const res = evaluateClaims(store, claims, {
    factLog: HostFactLog.fromTranscriptStore(store),
    allowedExchangeIds: new Set([prb]),
    cwe: 'CWE-639',
    category: null,
    title: 'Security finding',
    description: null,
  })
  assert.equal(
    res.passed,
    false,
    'typed CWE-639 self-read must reject despite an other-class claim label',
  )
})
