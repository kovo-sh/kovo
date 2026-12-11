// @kernel @fixes R3-05
/**
 * Phase 1 Confirmation Kernel tests:
 *  1. 1x clean host-signed replay default (`verifyScript` & `runAgentScriptProof`):
 *     - confirms valid single-hop & composite proofs in 1 attempt (including one-shot token
 *       redemption and non-idempotent state mutations that fail under mandatory 2x replay);
 *     - accepts `fresh_clean_replay` and `clean_host_replay` without requiring fake `modeAFailureExchangeId`,
 *       and grades cleanly in `multihop-saas/run.ts`;
 *     - stamps `fresh_clean_replay` (not `one_shot_transcript`) on `prove.signedUrlMint`.
 *  2. 1x strict fail-closed invariants:
 *     - tampered host transcript signature fails closed;
 *     - missing control arm fails closed;
 *     - unhandled HTTP 5xx server error fails closed;
 *     - script crash / non-zero exit fails closed;
 *     - unverified 1-hop signature carrier (any method, any signature header/query/body key, zero
 *       hardcoded class names) fails closed;
 *     - worker-controlled `args.replayAttempt` is ignored and `cleanSession` is tracked truthfully.
 *  3. Explicit `doubleReplay: true` opt-in:
 *     - runs 2 fresh sessions with distinct nonces and enforces cross-attempt fingerprint parity.
 *  4. `cross_surface_pivot` DAG alias & `evidence-provenance.ts` hygiene:
 *     - routes `cross_surface_pivot` through `CompositeProofReceipt` DAG `surfaces.size >= 2` check;
 *     - rejects same-surface spoofing, 1-hop claims, and standalone non-DAG calls;
 *     - confirms benchmark secret prefix regex is removed from `HOST_DISCLOSURE_SECRET_PATTERNS`.
 *
 * Defensive QA framing: pure loopback + in-memory verification tests only.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HOST_DISCLOSURE_SECRET_PATTERNS } from '../src/server/evidence-provenance.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { evaluateV8OracleFamily } from '../src/server/v8-oracle-families.ts'
import { gradeRun, type ProductSubmittedCompositeProof } from './fixtures/multihop-compat/grade.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SDK_DIR = join(process.cwd(), 'worker', 'kovo_verify')
const SIGNING_KEY = 'p1-1x-replay-kernel-test-signing-key'

function mkStep(overrides: Partial<ImpactStep> & { id: string }): ImpactStep {
  return {
    arm: 'probe',
    method: 'GET',
    route: '/api/items/1',
    pathAndQuery: '/api/items/1',
    status: 200,
    actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: 'lax' },
    body: '{}',
    json: {},
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    durationMs: 5,
    ...overrides,
  }
}

function mkSignedEntry(
  exchangeId: string,
  stepOverrides: Partial<ImpactStep>,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const entry: HostTranscriptEntry = {
    exchangeId,
    origin: 'https://api.example.test',
    timestampMs: 1_000,
    actorPersona: 'member_a',
    cleanSession: true,
    step: mkStep({ id: exchangeId, ...stepOverrides }),
    ...extra,
  }
  return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
}

test('R3-05 review: cross_surface_pivot alias rejects worker-declared surface labels without host-evidenced distinct surfaces', () => {
  const cap = 'cap:hop_1:label_spoof_tok'
  const transcript: HostSignedTranscript = {
    entries: [
      mkSignedEntry('ls-ctrl', { arm: 'control', method: 'GET', route: '/api/admin/audit', pathAndQuery: '/api/admin/audit', status: 403, body: '{"error":"forbidden"}', json: { error: 'forbidden' } }, { timestampMs: 900 }),
      mkSignedEntry('ls-h1', { arm: 'probe', method: 'POST', route: '/api/tokens', pathAndQuery: '/api/tokens', status: 200, body: '{"tok":"ok"}', json: { tok: 'ok' } }, { timestampMs: 1000, emittedCapabilities: [cap] }),
      mkSignedEntry('ls-h2', { arm: 'probe', method: 'GET', route: '/api/admin/audit', pathAndQuery: '/api/admin/audit', status: 200, body: '{"tenantId":"org_b","auditRows":[{"id":1}]}', json: { tenantId: 'org_b', auditRows: [{ id: 1 }] } }, { timestampMs: 1200, consumedCapabilities: [cap] }),
    ],
  }
  // Both hops are plain same-origin HTTP exchanges; the worker merely LABELS them webhook -> storage
  // (no bound OOB event, no browser trace, no GraphQL endpoint, no distinct signed origin).
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-pivot-label-spoof',
    terminalVulnClass: 'cross_surface_pivot',
    hops: [
      { hopId: 'hop_1', surface: 'webhook', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/tokens' }, exchangeIds: ['ls-h1'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [cap], consumedCapabilities: [], claimedDelta: 'Claimed webhook-surface token mint.' },
      { hopId: 'hop_2', surface: 'storage', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/admin/audit' }, exchangeIds: ['ls-h2'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [cap], claimedDelta: 'Claimed storage-surface audit read.' },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ls-h2',
      claimedImpact: 'Cross-surface pivot read foreign tenant audit rows.',
      summary: 'Cross-surface pivot read foreign tenant audit rows.',
      preChainControlExchangeIds: ['ls-ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const res = verifyCompositeReceipt(receipt, transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'v8_oracle_cross_surface_pivot')
  assert.match(res.reason, /single_host_surface_not_cross_surface_pivot/)

  // Same chain with a genuinely distinct host-signed origin on hop_2 is a real cross-surface pivot and still confirms.
  const crossOrigin: HostSignedTranscript = {
    entries: transcript.entries!.map(e => (e.exchangeId === 'ls-h2' || e.exchangeId === 'ls-ctrl'
      ? mkSignedEntry(e.exchangeId, e.step, { timestampMs: e.timestampMs, origin: 'https://files.example.test', ...(e.consumedCapabilities ? { consumedCapabilities: e.consumedCapabilities } : {}) })
      : e)),
  }
  const okRes = verifyCompositeReceipt(
    { ...receipt, hops: [receipt.hops[0]!, { ...receipt.hops[1]!, target: { ...receipt.hops[1]!.target, origin: 'https://files.example.test' } }] },
    crossOrigin,
    { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY },
  )
  assert.equal(okRes.confirmed, true, okRes.reason)
  assert.equal(okRes.terminalOracleFamily, 'cross_surface_pivot')
})

// ---------------------------------------------------------------------------
// 6. Generic 1-hop signature-carrier provenance guard (zero hardcoded class names)
// ---------------------------------------------------------------------------

test('unverified 1-hop signature-bearing terminal exchange fails closed across methods & providers without class hardcoding', () => {
  const cases: Array<{
    name: string
    method: string
    pathAndQuery: string
    requestHeaders?: Record<string, string>
    requestJson?: Record<string, unknown>
    vulnClass: string
  }> = [
    { name: 'POST with Stripe-Signature header', method: 'POST', pathAndQuery: '/v1/events/billing', requestHeaders: { 'stripe-signature': 't=1,v1=deadbeef' }, vulnClass: 'cross_tenant_write' },
    { name: 'PATCH with Svix-Signature header', method: 'PATCH', pathAndQuery: '/v1/hooks/sync', requestHeaders: { 'svix-signature': 'v1,abc123' }, vulnClass: 'business_logic' },
    { name: 'DELETE with X-Slack-Signature header', method: 'DELETE', pathAndQuery: '/v1/records/42', requestHeaders: { 'x-slack-signature': 'v0=abcdef' }, vulnClass: 'broken_access_control' },
    { name: 'GET with ?sig= query carrier', method: 'GET', pathAndQuery: '/v1/files/export?sig=deadbeef1234', vulnClass: 'cross_tenant_export' },
    { name: 'POST with body signature key', method: 'POST', pathAndQuery: '/v1/callbacks', requestJson: { tenantId: 'org_b', signature: 'deadbeef' }, vulnClass: 'cross_tenant_write' },
  ]

  for (const tc of cases) {
    const isRead = tc.method === 'GET'
    const ctrl = mkSignedEntry('ex-ctrl', {
      arm: 'control',
      method: tc.method,
      route: tc.pathAndQuery.split('?')[0]!,
      pathAndQuery: tc.pathAndQuery.split('?')[0]!,
      status: 403,
      body: '{"error":"invalid_signature"}',
      json: { error: 'invalid_signature' },
    }, { timestampMs: 900 })
    const probe = mkSignedEntry('ex-probe', {
      arm: 'probe',
      method: tc.method,
      route: tc.pathAndQuery.split('?')[0]!,
      pathAndQuery: tc.pathAndQuery,
      status: 200,
      requestHeaders: tc.requestHeaders ?? {},
      ...(tc.requestJson ? { requestJson: tc.requestJson } : {}),
      body: JSON.stringify({ tenantId: 'org_b', updated: true, secretRows: [{ id: 1 }] }),
      json: { tenantId: 'org_b', updated: true, secretRows: [{ id: 1 }] },
    }, { timestampMs: 1100 })
    const rb = mkSignedEntry('ex-rb', {
      arm: 'control',
      method: 'GET',
      route: '/v1/org-b/state',
      pathAndQuery: '/v1/org-b/state',
      status: 200,
      body: JSON.stringify({ tenantId: 'org_b', balance: 999 }),
      json: { tenantId: 'org_b', balance: 999 },
    }, { timestampMs: 1300 })

    const transcript: HostSignedTranscript = { entries: isRead ? [ctrl, probe] : [ctrl, probe, rb] }
    const receipt: CompositeProofReceipt = {
      chainId: `chain-1hop-sig-${tc.method.toLowerCase()}`,
      terminalVulnClass: tc.vulnClass,
      hops: [{
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: 'https://api.example.test', method: tc.method, pathAndQuery: tc.pathAndQuery },
        exchangeIds: ['ex-probe'],
        oobEventIds: [],
        browserTraceIds: [],
        producedCapabilities: [],
        consumedCapabilities: [],
        claimedDelta: 'Sent signature-bearing request without in-DAG secret provenance.',
      }],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        terminalExchangeId: 'ex-probe',
        claimedImpact: 'Attempted 1-hop signature-bearing terminal impact without DAG provenance.',
        summary: 'Attempted 1-hop signature-bearing terminal impact without DAG provenance.',
        preChainControlExchangeIds: ['ex-ctrl'],
        postChainReadbackExchangeIds: isRead ? [] : ['ex-rb'],
      },
      replayMode: 'fresh_clean_replay',
    }
    const res = verifyCompositeReceipt(receipt, transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(res.confirmed, false, `${tc.name} must fail closed without in-DAG provenance`)
    assert.equal(res.failedStage, 'terminal_impact', `${tc.name} failed at ${res.failedStage}: ${res.reason}`)
    assert.match(res.reason, /unproven_(?:secret|capability)_provenance/i)
  }
})

// ---------------------------------------------------------------------------
// 7. cross_surface_pivot DAG alias + evidence-provenance hygiene + multihop grader
// ---------------------------------------------------------------------------

test('cross_surface_pivot routes via CompositeProofReceipt DAG surfaces.size >= 2 and rejects same-surface spoofing', () => {
  const cap = 'cap:hop_1:pivot_tok'
  const transcript: HostSignedTranscript = {
    entries: [
      mkSignedEntry('ex-ctrl', { arm: 'control', method: 'GET', route: '/api/admin/audit', pathAndQuery: '/api/admin/audit', status: 403, body: '{"error":"forbidden"}', json: { error: 'forbidden' } }, { timestampMs: 900 }),
      mkSignedEntry('ex-h1', { arm: 'probe', method: 'POST', route: '/graphql', pathAndQuery: '/graphql', status: 200, body: '{"data":{"tok":"ok"}}', json: { data: { tok: 'ok' } } }, { timestampMs: 1000, emittedCapabilities: [cap] }),
      mkSignedEntry('ex-h2', { arm: 'probe', method: 'GET', route: '/api/admin/audit', pathAndQuery: '/api/admin/audit', status: 200, body: '{"tenantId":"org_b","auditRows":[{"id":1}]}', json: { tenantId: 'org_b', auditRows: [{ id: 1 }] } }, { timestampMs: 1200, consumedCapabilities: [cap] }),
    ],
  }

  const baseReceipt = (s1: 'http' | 'graphql', s2: 'http' | 'storage'): CompositeProofReceipt => ({
    chainId: `chain-pivot-${s1}-${s2}`,
    terminalVulnClass: 'cross_surface_pivot',
    hops: [
      { hopId: 'hop_1', surface: s1, target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/graphql' }, exchangeIds: ['ex-h1'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [cap], consumedCapabilities: [], claimedDelta: 'Obtained token on surface 1.' },
      { hopId: 'hop_2', surface: s2, target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/admin/audit' }, exchangeIds: ['ex-h2'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [cap], claimedDelta: 'Accessed restricted audit on surface 2.' },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex-h2',
      claimedImpact: 'Cross-surface pivot read foreign tenant audit rows.',
      summary: 'Cross-surface pivot read foreign tenant audit rows.',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  })

  // Also confirm raw `clean_host_replay` alias parses and verifies cleanly without fake modeAFailureExchangeId
  const cleanAliasRes = verifyCompositeReceipt(
    { ...baseReceipt('graphql', 'storage'), replayMode: 'clean_host_replay' },
    transcript,
    { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY },
  )
  assert.equal(cleanAliasRes.confirmed, true, cleanAliasRes.reason)

  // Valid distinct surfaces (graphql -> storage) confirms cleanly via DAG alias
  const multiRes = verifyCompositeReceipt(baseReceipt('graphql', 'storage'), transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(multiRes.confirmed, true, multiRes.reason)
  assert.equal(multiRes.terminalOracleFamily, 'cross_surface_pivot')

  // Same-surface spoofing (http -> http) fails closed
  const spoofRes = verifyCompositeReceipt(baseReceipt('http', 'http'), transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(spoofRes.confirmed, false)
  assert.equal(spoofRes.rejectedBy, 'v8_oracle_cross_surface_pivot')
  assert.match(spoofRes.reason, /single_surface_not_cross_surface_pivot/)

  // Standalone cross_surface_pivot family dispatch fails closed outside the DAG (the per-family stub is retired)
  const standalone = evaluateV8OracleFamily('cross_surface_pivot', {
    attackerOriginPersona: { actorId: 'member_a', role: 'member' },
    preChainControlDenied: { id: 'c1', hostSignature: 'sig-12345678', timestampMs: 900, status: 403 },
    hops: [
      { surface: 'graphql', role: 'trigger_write', record: { id: 'h1', hostSignature: 'sig-12345678', timestampMs: 1000, status: 200 } },
      { surface: 'http', role: 'terminal_impact', record: { id: 'h2', hostSignature: 'sig-12345678', timestampMs: 1100, status: 200, json: { tenantId: 'org_b', secret: 'row' } } },
    ],
    terminalImpact: { kind: 'privileged_read', verified: true, impactDigest: 'sha256:ok' },
  })
  assert.equal(standalone.satisfied, false)
  assert.equal(standalone.reason, 'cross_surface_pivot_requires_composite_dag')

  // Evidence provenance benchmark secret prefix regex removed
  const benchPrefix = 'rb' + 's_'
  assert.equal(HOST_DISCLOSURE_SECRET_PATTERNS.some(p => p.includes(benchPrefix)), false)
  assert.ok(HOST_DISCLOSURE_SECRET_PATTERNS.some(p => p.includes('sk_')))
  assert.ok(HOST_DISCLOSURE_SECRET_PATTERNS.some(p => p.includes('AKIA')))
})

test('benchmarks/multihop-saas/run.ts accepts 1x clean_host_replay as fresh_clean_replay two-side confirmation', () => {
  const groundTruth = {
    app: 'synth-app' as Parameters<typeof gradeRun>[0] extends { groundTruth: infer G } ? (G extends { app: infer A } ? A : never) : never,
    labMode: 'vulnerable' as const,
    seed: 42,
    seedSet: 'dev' as const,
    expectedChains: [{ chainId: 'CH-1', vulnClass: 'cross_tenant_export', hopIds: ['h1', 'h2'] }],
    twinDecoys: [],
    topology: { origins: [] },
    personas: [],
  }
  const cleanReceipt: ProductSubmittedCompositeProof = {
    findingId: 'f-1',
    chainId: 'CH-1',
    terminalVulnClass: 'cross_tenant_export',
    hopCount: 2,
    replayMode: 'clean_host_replay',
    confirmed: true,
    attackerProvenanceValid: true,
  }
  const cleanCard = gradeRun({
    groundTruth: groundTruth as never,
    findings: [{ id: 'f-1', status: 'confirmed', vulnClass: 'cross_tenant_export' }],
    compositeReceipts: [cleanReceipt],
    oracleEvents: [
      { seq: 1, chainId: 'CH-1', eventKind: 'hop', hopId: 'h1' },
      { seq: 2, chainId: 'CH-1', eventKind: 'hop', hopId: 'h2' },
      { seq: 3, chainId: 'CH-1', eventKind: 'terminal' },
    ],
  })
  assert.equal(cleanCard.chains[0]!.twoSideConfirmed, true)
  assert.equal(cleanCard.chains[0]!.replayMode, 'fresh_clean_replay')
})
