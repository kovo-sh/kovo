/**
 * SL2-01: durable late OOB promotions consume the K4 boundary tier attested from a confirmed `evaluateOobCustody`
 * verdict (`ExecVerifier.attestOobCustodyBoundary`), stamp `custodyBoundary` on the receipt event, and emit a typed
 * `oob.receipt_rejected` `rejectedBy` code (never a silent drop) when the callback is blind-only or mis-bound.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'

import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { OobReceiptCustodyBoundary } from '../src/server/kernel/oracles/oob-custody.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER } from '../src/server/verify-claims.ts'
import {
  ExecVerifier,
  type ExecVerifyHost,
  type OobCarrierRecord,
  type OobPromotionRejectCode,
} from '../src/server/verify/inline/exec-verify.ts'
import type { OobReceiptFindingInput } from '../src/server/verify/inline/exec-verify-finding-store.ts'
import { VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { withEnv } from './helpers/with-env.ts'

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

/** Exposes the session's real prove-handler host (the seam `prove.oob` attests K4 boundaries through). */
class SeamRpcServer extends VerifyRpcServer {
  attest(token: string, boundary: OobReceiptCustodyBoundary): void {
    const host = this.proveHost()
    assert.ok(
      host.attestOobCustodyBoundary,
      'verify-RPC prove host exposes attestOobCustodyBoundary',
    )
    host.attestOobCustodyBoundary(token, boundary)
  }
}

function rpcHttp(
  server: VerifyRpcServer,
  args: Record<string, unknown>,
): Promise<{ ok: boolean; result?: { exchangeId?: string } }> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ op: 'http', args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => (data += c))
        res.on('end', () => {
          try {
            resolve(JSON.parse(data))
          } catch (error) {
            reject(error)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

describe('SL2-01 verify-RPC oobCustodySink seam (real session -> ExecVerifier -> late promotion)', () => {
  test('a K4 attestation on the session reaches the run verifier and the late callback promotes', async t => {
    using _localLab = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }) // loopback target app
    const app = createServer((req, res) => {
      req.resume()
      req.on('end', () => {
        res.writeHead(202, { 'content-type': 'application/json' })
        res.end('{"queued":true}')
      })
    })
    app.listen(0, '127.0.0.1')
    t.after(async () => {
      app.closeAllConnections()
      await new Promise<void>(resolve => app.close(() => resolve()))
    })
    await once(app, 'listening')
    const origin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
    const runId = `run-sl2-seam-${Math.random().toString(16).slice(2, 10)}`
    const grant: Grant = {
      canRead: (o: string) => {
        try {
          return new URL(o).origin === origin
        } catch {
          return o === origin
        }
      },
      audit: () => undefined,
      allowLocalLab: true,
      maxRpsPerOrigin: 300,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map(),
    } as unknown as Grant
    const events: RecordedEvent[] = []
    const persisted: OobReceiptFindingInput[] = []
    const canaryRow = { id: CANARY_ID, runId, token: TOKEN, purpose: `ssrf:prove_oob (${origin})` }
    const storage = {
      db: {
        select: () => ({
          from: () => ({ where: () => ({ get: () => canaryRow, all: () => [canaryRow] }) }),
        }),
      },
      run: (id: string) => ({ id, status: 'running', candidates: [], approved: [] }),
      event: (_r: string, kind: string, _m: string, meta: Record<string, unknown>) => {
        events.push({ kind, meta })
      },
      findingsRepo: { findExchangesWithRequestCarrier: () => [] },
    }
    const verifier = new ExecVerifier({
      storage,
      approvedOriginsSet: () => new Set([origin]),
    } as unknown as ExecVerifyHost)
    verifier.persistReceiptFinding = (_run, input) => {
      persisted.push(input)
      return true
    }
    const sinkCalls: string[] = []
    const rpc = new SeamRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant,
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [origin],
      // The production binding (`Execution.runComposeDeps` -> `RunGraph.oobCustodySink`).
      oobCustodySink: attestation => {
        sinkCalls.push(attestation.carrier.exchangeId)
        verifier.attestOobCustody(runId, attestation)
      },
    })
    t.after(async () => {
      await Promise.allSettled([rpc.close()])
      await disposeRunScope(runId)
    })
    await rpc.start()
    try {
      const sent = await rpcHttp(rpc, {
        origin,
        method: 'POST',
        path: '/api/webhooks/test',
        json: { callbackUrl: `http://127.0.0.1:9999/c/${TOKEN}` },
      })
      assert.equal(sent.ok, true, JSON.stringify(sent).slice(0, 300))
      const exchangeId = sent.result?.exchangeId
      assert.ok(exchangeId, 'carrier exchange recorded on the session')
      rpc.attest(TOKEN, { tier: 'response_secret_readback', probeExchangeId: exchangeId })
      assert.deepEqual(
        sinkCalls,
        [exchangeId],
        'sink receives the carrier bound to the attested exchange',
      )
      assert.equal(verifier.getOobCustodyBoundary(runId, TOKEN)?.probeExchangeId, exchangeId)
      assert.equal(verifier.getOobCarrier(runId, TOKEN)?.exchangeId, exchangeId)

      const promotions = latePromotion().map(p => ({
        ...p,
        subscription: { ...p.subscription, runId },
      })) as Promotions
      assert.equal(verifier.convertOobPromotions(runId, promotions), 1)
      assert.deepEqual(rejections(events), [])
      assert.equal(persisted[0]?.carrier.id, exchangeId)
      assert.equal(
        (persisted[0]?.verification.evidence as Record<string, unknown>).boundaryTier,
        'response_secret_readback',
      )

      // Clean twin over the same seam: an attestation naming an exchange the session never sent forwards nothing.
      rpc.attest('kovocanarysl2cnotsent0123456789', {
        tier: 'response_secret_readback',
        probeExchangeId: 'ex-never-sent',
      })
      assert.equal(sinkCalls.length, 1)
    } finally {
      await rpc.close()
      app.closeAllConnections()
      await new Promise<void>(resolve => app.close(() => resolve()))
      await disposeRunScope(runId)
    }
  })
})
