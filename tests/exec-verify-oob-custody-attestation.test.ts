/**
 * SL2-01: `ExecVerifier.attestOobCustody` (the run's `oobCustodySink`) binds the K4 boundary tier a confirmed causal
 * `oob_custody` settlement proved to the exact request-side carrier it was witnessed on, in host memory only: a
 * boundary witnessed on another exchange, a carrier that only echoes the token response-side, another run, or cleared
 * run state never yields a bound boundary.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { OobReceiptCustodyBoundary } from '../src/server/kernel/receipts/proof-receipt-10.ts'
import {
  ExecVerifier,
  type ExecVerifyHost,
  type OobCarrierRecord,
} from '../src/server/verify/inline/exec-verify.ts'

const ORIGIN = 'http://127.0.0.1:4514'
const RUN_ID = 'run-sl2-oob'
const TOKEN = 'kovocanarysl2a0123456789abcdef'
const CARRIER_ID = 'ex-carrier-1'

function verifier(): ExecVerifier {
  const host = {
    storage: {},
    approvedOriginsSet: () => new Set([ORIGIN]),
  } as unknown as ExecVerifyHost
  return new ExecVerifier(host)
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

function attest(
  v: ExecVerifier,
  runId: string,
  token: string,
  boundary: OobReceiptCustodyBoundary,
  carrierId?: string,
) {
  v.attestOobCustody(runId, {
    token,
    boundary,
    carrier: carrier(carrierId ?? boundary.probeExchangeId),
  })
}

describe('SL2-01 OOB custody attestation binds the K4 boundary to its carrier', () => {
  test('a boundary witnessed on the carrier is bound (token lookup is case-insensitive)', () => {
    const v = verifier()
    attest(v, RUN_ID, TOKEN, { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID })
    assert.deepEqual(v.getOobCustodyBoundary(RUN_ID, TOKEN.toUpperCase()), {
      tier: 'response_secret_readback',
      probeExchangeId: CARRIER_ID,
    })
    assert.equal(Object.isFrozen(v.getOobCustodyBoundary(RUN_ID, TOKEN)), true)
    assert.equal(v.getOobCarrier(RUN_ID, TOKEN)?.exchangeId, CARRIER_ID)
  })

  test('clean twin: a boundary witnessed on another exchange, run or canary never binds (0 FP)', () => {
    const twin = verifier()
    attest(
      twin,
      RUN_ID,
      TOKEN,
      { tier: 'internal_imds_boundary', probeExchangeId: 'ex-inert-twin' },
      CARRIER_ID,
    )
    assert.equal(twin.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(twin.getOobCarrier(RUN_ID, TOKEN), undefined)

    const otherRun = verifier()
    attest(otherRun, 'run-other', TOKEN, {
      tier: 'response_secret_readback',
      probeExchangeId: CARRIER_ID,
    })
    assert.equal(otherRun.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)

    const otherCanary = verifier()
    otherCanary.attestOobCustody(RUN_ID, {
      token: 'kovocanarysl2bfedcba9876543210',
      boundary: { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID },
      carrier: carrier(CARRIER_ID),
    })
    assert.equal(otherCanary.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(
      otherCanary.getOobCustodyBoundary(RUN_ID, 'kovocanarysl2bfedcba9876543210'),
      undefined,
    )
  })

  test('a response-echo-only carrier and cleared run state leave no bound boundary', () => {
    const echo = verifier()
    echo.attestOobCustody(RUN_ID, {
      token: TOKEN,
      boundary: { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID },
      carrier: { ...carrier(CARRIER_ID), requestBody: '{}', responseBody: `echo ${TOKEN}` },
    })
    assert.equal(echo.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(echo.getOobCarrier(RUN_ID, TOKEN), undefined)

    const cleared = verifier()
    attest(cleared, RUN_ID, TOKEN, {
      tier: 'response_secret_readback',
      probeExchangeId: CARRIER_ID,
    })
    cleared.clearOobCarriers(RUN_ID)
    assert.equal(cleared.getOobCustodyBoundary(RUN_ID, TOKEN), undefined)
    assert.equal(cleared.getOobCarrier(RUN_ID, TOKEN), undefined)
  })
})
