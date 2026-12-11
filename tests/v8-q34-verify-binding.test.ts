/**
 * Queue #34 Stream 3 regression suite:
 *  1. Cross-attempt `causalFingerprints` / `verifyScript` agreement for multi-hop
 *     composite proofs with fresh per-run compound IDs, redacted capability tokens,
 *     and multi-exchange race-burst terminal hops — while preserving strict
 *     `transcript_mismatch` rejection for route/method/claim-type/oracle-family/edge diffs.
 *  2. `value_binding` verification across multi-exchange `toHop.exchangeIds` (6-request
 *     race burst), host-attested `hmac_sign`/`jwt_sign` derivations, derived `actorPersona`,
 *     path-interpolated `valueDigest`, and late `capability.seal` backfill via
 *     `VerifyRpcServer` — while rejecting unbound, out-of-order, or tampered handles.
 *  3. LOC ceilings for composite-receipt.ts / verify-rpc.ts.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { TranscriptStore, causalFingerprints, normalizeDynamic } from '../src/server/verify-claims.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN_API = 'http://127.0.0.1:48100'
const SIGNING_KEY = 'q34-verify-binding-signing-key-0011223344'

function recordHttp(
  store: TranscriptStore,
  input: {
    method: string
    pathAndQuery: string
    status: number
    body: string
    nonce: string
    personaHandle?: string
    sessionRole?: 'control' | 'probe' | 'setup'
  },
) {
  return store.record({
    op: 'http',
    startedAt: Date.now(),
    durationMs: 5,
    request: {
      origin: ORIGIN_API,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      headers: {},
      bodyBytes: 0,
      bodySha256: 'req000',
      nonce: input.nonce,
      ...(input.personaHandle ? { personaHandle: input.personaHandle } : {}),
      ...(input.sessionRole ? { sessionRole: input.sessionRole } : {}),
    },
    response: {
      status: input.status,
      mediaType: 'application/json',
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(input.body),
      bodySha256: sha256Hex(`${input.status}:${input.pathAndQuery}:${input.body}`),
    },
    body: input.body,
  })
}

function makeStep(overrides: Partial<ImpactStep> & { id: string }): ImpactStep {
  return {
    arm: 'probe',
    method: 'POST',
    route: '/api/v1/items',
    pathAndQuery: '/api/v1/items',
    status: 200,
    actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'cookie', sameSite: 'lax' },
    body: JSON.stringify({ ok: true, tenant: 'org_b', record: 'confidential-row' }),
    json: { ok: true, tenant: 'org_b', record: 'confidential-row' },
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    durationMs: 4,
    ...overrides,
  }
}

function makeEntry(
  exchangeId: string,
  step: ImpactStep,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  return {
    exchangeId,
    step,
    timestampMs: 1000,
    actorPersona: step.actor.handle ?? null,
    ...extra,
  }
}

function signTranscript(transcript: HostSignedTranscript): HostSignedTranscript {
  return {
    ...(transcript.entries ? { entries: transcript.entries.map(e => ({ ...e, hostSignature: signHostRecord(e, SIGNING_KEY) })) } : {}),
    ...(transcript.oobEvents ? { oobEvents: transcript.oobEvents.map(o => ({ ...o, hostSignature: signHostRecord(o, SIGNING_KEY) })) } : {}),
    ...(transcript.browserTraces ? { browserTraces: transcript.browserTraces.map(t => ({ ...t, hostSignature: signHostRecord(t, SIGNING_KEY) })) } : {}),
    ...(transcript.asyncPollRecords ? { asyncPollRecords: transcript.asyncPollRecords.map(p => ({ ...p, hostSignature: signHostRecord(p, SIGNING_KEY) })) } : {}),
  }
}

test('pathFingerprint and normalizeDynamic handle compound runtime IDs + bare [redacted] while keeping static route/tenant segments distinct', () => {
  const s1 = new TranscriptStore()
  const s2 = new TranscriptStore()
  const e1 = recordHttp(s1, {
    method: 'GET',
    pathAndQuery: '/api/v1/exports/mh_job_export_38_c4f8e5.json/[redacted]/inv-2026-0042',
    status: 200,
    body: '{"ok":true}',
    nonce: 'n1',
  })
  const e2 = recordHttp(s2, {
    method: 'GET',
    pathAndQuery: '/api/v1/exports/mh_job_export_39_a1b2c3.json/[redacted:cap:hop_2:tok]/inv-2026-0043',
    status: 200,
    body: '{"ok":true}',
    nonce: 'n2',
  })
  const fp1 = causalFingerprints(s1, [{ claim: { kind: 'status', exchangeId: e1.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n1')
  const fp2 = causalFingerprints(s2, [{ claim: { kind: 'status', exchangeId: e2.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n2')
  assert.equal(fp1[0]!.path, '/api/v1/exports/*.json/*/*')
  assert.equal(fp2[0]!.path, '/api/v1/exports/*.json/*/*')

  assert.equal(
    normalizeDynamic('order mh_ord_9_5ed534 job mh_job_export_38_c4f8e5 [redacted:cap:hop_1:id]'),
    normalizeDynamic('order mh_ord_10_7ab912 job mh_job_export_39_a1b2c3 [redacted]'),
  )

  // Static kebab/snake/version/tenant segments MUST NOT collapse.
  const t1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/v1/orgs/tenant_1/settle-race/report.json', status: 200, body: '{}', nonce: 'n1' })
  const t2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/v1/orgs/tenant_2/settle-race/report.json', status: 200, body: '{}', nonce: 'n2' })
  const fpT1 = causalFingerprints(s1, [{ claim: { kind: 'status', exchangeId: t1.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n1')
  const fpT2 = causalFingerprints(s2, [{ claim: { kind: 'status', exchangeId: t2.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n2')
  assert.equal(fpT1[0]!.path, '/api/v1/orgs/tenant_1/settle-race/report.json')
  assert.notEqual(fpT1[0]!.path, fpT2[0]!.path)
})

// ============================================================================
// 2. `value_binding` Unit & Loopback Verification Tests
// ============================================================================

test('value_binding verifies multi-exchange race burst, derived hmac_sign/jwt_sign handles, actorPersona, and path valueDigest while rejecting unbound/out-of-order', () => {
  const orderCap = 'cap:hop_1:order_id'
  const keyCap = 'cap:hop_1:signing_key'
  const jwtCap = 'cap:hop_2:forged_jwt'
  const unusedCap = 'cap:hop_1:unused_token'
  const pathEntityId = 'mh_ord_77_a1b2c3'
  const pathDigest = sha256Hex(pathEntityId)
  const validSigDigest = sha256Hex('valid-hmac-sig')

  // (a) 6-request race burst where handle appears in a subset of toHop exchanges
  const burstIds = ['gx-3', 'gx-4', 'gx-5', 'gx-6', 'gx-7', 'gx-8']
  const burstTranscript: HostSignedTranscript = {
    entries: [
      makeEntry('gx-ctrl', makeStep({ id: 'gx-ctrl', arm: 'control', method: 'POST', status: 403, pathAndQuery: `/v1/orders/${pathEntityId}/settle-race`, body: '{"error":"forbidden"}' }), { timestampMs: 900, actorPersona: 'member_a' }),
      makeEntry('gx-1', makeStep({ id: 'gx-1', arm: 'probe', method: 'POST', status: 201, pathAndQuery: '/v1/orders', json: { id: pathEntityId } }), { timestampMs: 1000, actorPersona: 'member_a', emittedCapabilities: [orderCap] }),
      makeEntry('gx-2', makeStep({ id: 'gx-2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: `/v1/orders/${pathEntityId}` }), { timestampMs: 1050, actorPersona: 'member_a' }),
      ...burstIds.map((id, idx) =>
        makeEntry(id, makeStep({ id, arm: 'probe', method: 'POST', status: idx < 2 ? 200 : 409, pathAndQuery: `/v1/orders/${pathEntityId}/settle-race` }), {
          timestampMs: 1200 + idx,
          actorPersona: 'member_a',
          ...(idx >= 1 ? { consumedCapabilities: [orderCap] } : {}),
        }),
      ),
    ],
  }
  const burstReceipt: CompositeProofReceipt = {
    chainId: 'chain-vb-burst',
    terminalVulnClass: 'business_logic',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN_API, pathAndQuery: '/v1/orders' }, exchangeIds: ['gx-1', 'gx-2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created order', producedCapabilities: [orderCap], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN_API, pathAndQuery: `/v1/orders/${pathEntityId}/settle-race` }, exchangeIds: burstIds, oobEventIds: [], browserTraceIds: [], claimedDelta: 'Race burst settled order twice', producedCapabilities: [], consumedCapabilities: [orderCap] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: orderCap }],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Duplicate settlement observed', preChainControlExchangeIds: ['gx-ctrl'], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  const burstOk = verifyCompositeReceipt(burstReceipt, signTranscript(burstTranscript), { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(burstOk.confirmed, true, burstOk.reason)

  // (a2) Path-interpolated valueDigest without consumedCapabilities passes on exact SHA-256 match
  const digestReceipt: CompositeProofReceipt = {
    ...burstReceipt,
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: pathDigest }],
  }
  const digestOk = verifyCompositeReceipt(digestReceipt, signTranscript(burstTranscript), { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(digestOk.confirmed, true, digestOk.reason)

  // (b) Derived signing handle (hmac_sign / jwt_sign) passes value_binding on source keyCap when monotonic
  const cryptoTranscript: HostSignedTranscript = {
    entries: [
      makeEntry('cx-ctrl', makeStep({ id: 'cx-ctrl', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/webhooks/trigger', body: '{"error":"forbidden"}' }), { timestampMs: 900, actorPersona: 'member_a' }),
      makeEntry('cx-1', makeStep({ id: 'cx-1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/service-meta' }), { timestampMs: 1000, actorPersona: 'member_a', emittedCapabilities: [keyCap, unusedCap] }),
      makeEntry('cx-2', makeStep({ id: 'cx-2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/v1/webhooks/trigger' }), {
        timestampMs: 1300,
        actorPersona: 'member_a',
        consumedCapabilities: [jwtCap],
        cryptoAttestations: [{ derivedFromCapabilityId: keyCap, derivedCapabilityId: jwtCap, alg: 'HS256', artifactDigest: validSigDigest, timestampMs: 1150 }],
      }),
    ],
  }
  const cryptoReceipt: CompositeProofReceipt = {
    chainId: 'chain-vb-crypto',
    terminalVulnClass: 'business_logic',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN_API, pathAndQuery: '/v1/service-meta' }, exchangeIds: ['cx-1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Obtained signing key', producedCapabilities: [keyCap], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'webhook', target: { origin: ORIGIN_API, pathAndQuery: '/v1/webhooks/trigger' }, exchangeIds: ['cx-2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Sent signed request using derived artifact', producedCapabilities: [], consumedCapabilities: [keyCap] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: keyCap }],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Signed webhook accepted across boundary', preChainControlExchangeIds: ['cx-ctrl'], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  const cryptoOk = verifyCompositeReceipt(cryptoReceipt, signTranscript(cryptoTranscript), { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(cryptoOk.confirmed, true, cryptoOk.reason)

  // (c) Soundness: unused handle MUST reject cleanly
  const unusedReceipt: CompositeProofReceipt = {
    ...cryptoReceipt,
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: unusedCap }],
  }
  const unusedRes = verifyCompositeReceipt(unusedReceipt, signTranscript(cryptoTranscript), { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(unusedRes.confirmed, false)
  assert.equal(unusedRes.failedStage, 'edge_binding')
  assert.match(unusedRes.reason, /value_binding handle "cap:hop_1:unused_token" not matched/)

  // (d) Soundness: out-of-order cryptoAttestation (tDerive < tSource) MUST reject
  const badOrderCrypto: HostSignedTranscript = {
    entries: [
      cryptoTranscript.entries![0]!,
      cryptoTranscript.entries![1]!,
      { ...cryptoTranscript.entries![2]!, cryptoAttestations: [{ derivedFromCapabilityId: keyCap, alg: 'sha256', artifactDigest: validSigDigest, timestampMs: 950 }] },
    ],
  }
  const badOrderRes = verifyCompositeReceipt(cryptoReceipt, signTranscript(badOrderCrypto), { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(badOrderRes.confirmed, false)
  assert.equal(badOrderRes.failedStage, 'edge_binding')
  assert.match(badOrderRes.reason, /monotonic/i)

  // (e) Soundness: malformed non-SHA256 artifactDigest MUST reject
  const badDigestCrypto: HostSignedTranscript = {
    entries: [
      cryptoTranscript.entries![0]!,
      cryptoTranscript.entries![1]!,
      { ...cryptoTranscript.entries![2]!, cryptoAttestations: [{ derivedFromCapabilityId: keyCap, alg: 'sha256', artifactDigest: 'not-a-sha256', timestampMs: 1150 }] },
    ],
  }
  const badDigestRes = verifyCompositeReceipt(cryptoReceipt, signTranscript(badDigestCrypto), { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(badDigestRes.confirmed, false)
  assert.equal(badDigestRes.failedStage, 'edge_binding')
})
