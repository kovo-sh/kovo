/**
 * SL2-01: durable late OOB promotions consume the K4 boundary tier attested from a confirmed causal `oob_custody`
 * settlement (`ExecVerifier.attestOobCustody`), stamp `custodyBoundary` on the receipt event, and emit a typed
 * `oob.receipt_rejected` `rejectedBy` code (never a silent drop) when the callback is blind-only or mis-bound.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { OobReceiptCustodyBoundary } from '../src/server/kernel/causal/adapters/oob-boundary-tier.ts'
import {
  ExecVerifier,
  type ExecVerifyHost,
  type OobCarrierRecord,
  type OobPromotionRejectCode,
} from '../src/server/verify/inline/exec-verify.ts'
import type { OobReceiptFindingInput } from '../src/server/verify/inline/exec-verify-finding-store.ts'

const ORIGIN = 'http://127.0.0.1:4514'
const RUN_ID = 'run-sl2-oob'
const TOKEN = 'kovocanarysl2a0123456789abcdef'
const CANARY_ID = 'canary-sl2-a'
const CARRIER_ID = 'ex-carrier-1'

type Promotions = ReturnType<CanaryBroker['promoteLate']>
type RecordedEvent = { kind: string; meta: Record<string, unknown> }

function harness() {
  const events: RecordedEvent[] = []
  const persisted: OobReceiptFindingInput[] = []
  const canaryRow = {
    id: CANARY_ID,
    runId: RUN_ID,
    token: TOKEN,
    purpose: `ssrf:prove_oob (${ORIGIN})`,
  }
  const storage = {
    db: {
      select: () => ({
        from: () => ({ where: () => ({ get: () => canaryRow, all: () => [canaryRow] }) }),
      }),
    },
    run: (runId: string) => ({ id: runId, status: 'running', candidates: [], approved: [] }),
    event: (_runId: string, kind: string, _message: string, meta: Record<string, unknown>) => {
      events.push({ kind, meta })
    },
    findingsRepo: { findExchangesWithRequestCarrier: () => [] },
    getExchange: () => {
      throw new Error('carrier request body is recorded; exchange lookup must not run')
    },
  }
  const host = { storage, approvedOriginsSet: () => new Set([ORIGIN]) } as unknown as ExecVerifyHost
  const verifier = new ExecVerifier(host)
  verifier.persistReceiptFinding = (_run, input) => {
    persisted.push(input)
    return true
  }
  return { verifier, events, persisted }
}

function carrier(exchangeId: string): OobCarrierRecord {
  return {
    exchangeId,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/webhooks/test',
    status: 202,
    personaHandle: 'member_a',
    assignmentId: 'assign-1',
    reqHeaders: { 'content-type': 'application/json' },
    respHeaders: {},
    requestBody: JSON.stringify({ callbackUrl: `http://127.0.0.1:9999/c/${TOKEN}` }),
    responseBody: '{"queued":true}',
  }
}

function latePromotion(token = TOKEN): Promotions {
  const now = Date.now()
  return [
    {
      stage: 'late',
      latencyMs: 12_500,
      subscription: {
        id: 'sub-sl2-1',
        runId: RUN_ID,
        canaryId: CANARY_ID,
        token,
        artifact: 'ssrf:prove_oob',
        status: 'promoted',
        immediateMs: 3_000,
        windowMs: 60_000,
        createdAt: now - 15_000,
        expiresAt: now + 45_000,
        promotedAt: now,
        callbackId: 'cb-sl2-1',
      },
      callback: {
        callbackId: 'cb-sl2-1',
        token,
        canaryId: CANARY_ID,
        protocol: 'http',
        method: 'GET',
        path: `/c/${token}`,
        remoteAddress: '127.0.0.1',
        headers: {},
        receivedAt: now,
      },
    },
  ] as unknown as Promotions
}

function attest(
  verifier: ExecVerifier,
  runId: string,
  token: string,
  boundary: OobReceiptCustodyBoundary,
  carrierId?: string,
) {
  verifier.attestOobCustody(runId, {
    token,
    boundary,
    carrier: carrier(carrierId ?? boundary.probeExchangeId),
  })
}

function rejections(events: RecordedEvent[]): OobPromotionRejectCode[] {
  return events
    .filter(e => e.kind === 'oob.receipt_rejected')
    .map(e => e.meta.rejectedBy as OobPromotionRejectCode)
}

describe('SL2-01 late OOB promotion threads the K4 custody boundary', () => {
  test('accepted boundary bound to the carrier promotes with custodyBoundary stamped', () => {
    const { verifier, events, persisted } = harness()
    attest(verifier, RUN_ID, TOKEN, {
      tier: 'response_secret_readback',
      probeExchangeId: CARRIER_ID,
    })
    assert.ok(
      verifier.getOobCustodyBoundary(RUN_ID, TOKEN.toUpperCase()),
      'boundary lookup is token-case-insensitive',
    )
    assert.equal(verifier.convertOobPromotions(RUN_ID, latePromotion()), 1)
    assert.deepEqual(rejections(events), [])
    assert.equal(persisted.length, 1)
    const [input] = persisted
    assert.equal(input!.verification.confirmed, true)
    const evidence = input!.verification.evidence as Record<string, unknown>
    assert.equal(evidence.boundaryTier, 'response_secret_readback')
    assert.equal(evidence.carrierExchangeId, CARRIER_ID)
  })

  test('blind-only callback (no attested boundary) emits the typed kernel rejection and is not promoted', () => {
    const { verifier, events, persisted } = harness()
    verifier.recordOobCarrier(RUN_ID, TOKEN, carrier(CARRIER_ID))
    assert.equal(verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.deepEqual(rejections(events), ['oob_external_blind_webhook_only'])
    assert.equal(persisted.length, 0)
  })

  test('clean twin: boundary witnessed on another exchange or another canary never promotes (0 FP)', () => {
    const twin = harness()
    twin.verifier.recordOobCarrier(RUN_ID, TOKEN, carrier(CARRIER_ID))
    // Boundary witnessed on the inert twin exchange, attested with the real carrier: refused at the sink.
    attest(
      twin.verifier,
      RUN_ID,
      TOKEN,
      { tier: 'internal_imds_boundary', probeExchangeId: 'ex-inert-twin' },
      CARRIER_ID,
    )
    assert.equal(twin.verifier.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(twin.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.deepEqual(rejections(twin.events), ['oob_external_blind_webhook_only'])
    assert.equal(twin.persisted.length, 0)

    const otherCanary = harness()
    otherCanary.verifier.recordOobCarrier(RUN_ID, TOKEN, carrier(CARRIER_ID))
    otherCanary.verifier.attestOobCustody(RUN_ID, {
      token: 'kovocanarysl2bfedcba9876543210',
      boundary: { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID },
      carrier: carrier(CARRIER_ID),
    })
    assert.equal(otherCanary.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.deepEqual(rejections(otherCanary.events), ['oob_external_blind_webhook_only'])
    assert.equal(otherCanary.persisted.length, 0)

    const otherRun = harness()
    otherRun.verifier.recordOobCarrier(RUN_ID, TOKEN, carrier(CARRIER_ID))
    attest(otherRun.verifier, 'run-other', TOKEN, {
      tier: 'response_secret_readback',
      probeExchangeId: CARRIER_ID,
    })
    assert.equal(otherRun.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.equal(otherRun.persisted.length, 0)
  })

  test('missing carrier and cleared run state reject with typed codes instead of silent drops', () => {
    // An attested carrier that only echoes the token response-side is refused: no carrier, no boundary.
    const missing = harness()
    missing.verifier.attestOobCustody(RUN_ID, {
      token: TOKEN,
      boundary: { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID },
      carrier: { ...carrier(CARRIER_ID), requestBody: '{}', responseBody: `echo ${TOKEN}` },
    })
    assert.equal(missing.verifier.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(missing.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.deepEqual(rejections(missing.events), ['oob_promotion_carrier_missing'])

    const cleared = harness()
    attest(cleared.verifier, RUN_ID, TOKEN, {
      tier: 'response_secret_readback',
      probeExchangeId: CARRIER_ID,
    })
    cleared.verifier.clearOobCarriers(RUN_ID)
    assert.equal(cleared.verifier.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(cleared.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.deepEqual(rejections(cleared.events), ['oob_promotion_carrier_missing'])
  })
})
