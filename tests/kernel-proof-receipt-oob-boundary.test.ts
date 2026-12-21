/**
 * @kernel Single-hop `oob` receipt boundary parity with the `oob_custody` kernel (K4).
 *
 * A delivered external callback only proves the target fetched a URL — exactly what a by-design outbound webhook /
 * storage-validation endpoint does. `verifyReceipt` (`rule === 'oob'`) therefore confirms only when every cited host
 * OOB event carries the K4 boundary tier (`response_secret_readback` / `internal_imds_boundary`) bound to the
 * receipt's unique carrier exchange; otherwise it fails closed as `oob_external_blind_webhook_only`. The live
 * `prove.oob` path forwards a confirmed K4 tier onto the host-signed OOB events, so a full-read SSRF still confirms
 * end to end while a blind fetcher (clean twin of the by-design webhook shape) never does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { signHostRecord } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { oobReceiptBoundaryCode } from '../src/server/kernel/causal/adapters/oob-boundary-tier.ts'
import {
  signOobCallback,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptOobEvent,
  type ReceiptTranscript,
} from '../src/server/proof-receipt.ts'
import '../src/server/storage/oob-relay.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:7781'
const TOKEN = 'kovo-canary-00112233445566778899aabb'

function receipt(vulnClass = 'ssrf'): ProofReceipt {
  return {
    vulnClass,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/outbound/validate' },
    exchangeIds: ['ex-carrier'],
    oobEventIds: ['evt-1'],
    browserTraceIds: [],
    claimedDelta: 'The target fetched the injected canary URL.',
  }
}

function transcript(event: Partial<ReceiptOobEvent> = {}): ReceiptTranscript {
  return {
    entries: [
      {
        exchangeId: 'ex-carrier',
        op: 'http',
        seq: 1,
        startedAt: 1_000,
        endedAt: 1_100,
        origin: ORIGIN,
        carrierText: `POST /api/outbound/validate\n{"url":"http://relay.invalid/c/${TOKEN}"}`,
        step: {
          id: 'ex-carrier',
          arm: 'probe',
          method: 'POST',
          route: '/api/outbound/validate',
          pathAndQuery: '/api/outbound/validate',
          status: 200,
          actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          requestJson: { url: `http://relay.invalid/c/${TOKEN}` },
          body: '{"valid":true}',
        },
      },
    ],
    oobEvents: [
      {
        id: 'evt-1',
        token: TOKEN,
        targetOrigin: ORIGIN,
        delivered: true,
        receivedAtMs: 1_050,
        ...event,
      },
    ],
  }
}

describe('verifyReceipt rule=oob requires a K4 boundary tier', () => {
  test('blind external callback (by-design webhook shape) fails closed for every oob-rule label', () => {
    for (const label of ['ssrf', 'xxe', 'oob', 'blind_ssrf']) {
      const v = verifyReceipt(receipt(label), transcript())
      assert.equal(v.rule, 'oob', label)
      assert.equal(v.confirmed, false, label)
      assert.match(v.reason, /^oob_external_blind_webhook_only:/, label)
    }
  })

  test('Tier A / Tier B attestation bound to the unique carrier confirms', () => {
    for (const tier of ['response_secret_readback', 'internal_imds_boundary'] as const) {
      const v = verifyReceipt(
        receipt(),
        transcript({ custodyBoundary: { tier, probeExchangeId: 'ex-carrier' } }),
      )
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.evidence?.boundaryTier, tier)
    }
  })

  test('attestation for another exchange, unknown tier, or a partially attested event set fails closed', () => {
    const elsewhere = { tier: 'response_secret_readback', probeExchangeId: 'ex-other' } as const
    const other = verifyReceipt(receipt(), transcript({ custodyBoundary: elsewhere }))
    assert.equal(other.confirmed, false)
    assert.match(other.reason, /oob_external_blind_webhook_only/)
    const forged = {
      tier: 'external_callback',
      probeExchangeId: 'ex-carrier',
    } as unknown as ReceiptOobEvent['custodyBoundary']
    assert.equal(verifyReceipt(receipt(), transcript({ custodyBoundary: forged })).confirmed, false)
    const two = transcript({
      custodyBoundary: { tier: 'internal_imds_boundary', probeExchangeId: 'ex-carrier' },
    })
    two.oobEvents = [
      ...two.oobEvents!,
      { id: 'evt-2', token: TOKEN, targetOrigin: ORIGIN, delivered: true, receivedAtMs: 1_060 },
    ]
    const partial = verifyReceipt({ ...receipt(), oobEventIds: ['evt-1', 'evt-2'] }, two)
    assert.equal(partial.confirmed, false)
    assert.match(partial.reason, /oob_external_blind_webhook_only/)
    assert.equal(oobReceiptBoundaryCode([], 'ex-carrier'), 'oob_external_blind_webhook_only')
  })

  test('worker receipt fields never carry the attestation (it lives only on host OOB events)', () => {
    const smuggled = {
      ...receipt(),
      custodyBoundary: { tier: 'response_secret_readback', probeExchangeId: 'ex-carrier' },
    }
    const v = verifyReceipt(smuggled, transcript())
    assert.equal(v.confirmed, false)
  })

  test('parity corpus pins: blind-webhook FPs reject, Tier A / Tier B twins confirm', () => {
    const raw = readFileSync(
      new URL('./parity/corpus/r3-05-proof-receipt-oob-blind-webhook-fp.json', import.meta.url),
      'utf8',
    )
    const doc = JSON.parse(raw) as {
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
        requestJson: unknown
      }[]
      r305OobReceiptPins: {
        id: string
        side: string
        custodyBoundary: ReceiptOobEvent['custodyBoundary'] | null
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.deepEqual(doc.covers.files.sort(), [
      'src/server/kernel/oracles/oob-custody.ts',
      'src/server/proof-receipt.ts',
    ])
    const ex = doc.exchanges[0]!
    const token = /kovo-canary-[0-9a-f]+/.exec(JSON.stringify(ex.requestJson))![0]
    const pr: ProofReceipt = {
      vulnClass: 'ssrf',
      target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
      exchangeIds: [ex.id],
      oobEventIds: ['evt'],
      browserTraceIds: [],
      claimedDelta: 'callback delivered',
    }
    const sides = new Set<string>()
    for (const pin of doc.r305OobReceiptPins) {
      sides.add(pin.side)
      const t: ReceiptTranscript = {
        entries: [
          {
            exchangeId: ex.id,
            op: 'http',
            seq: 1,
            startedAt: 1_000,
            endedAt: 1_100,
            origin: ORIGIN,
            step: {
              id: ex.id,
              arm: 'probe',
              method: ex.method,
              route: ex.pathAndQuery,
              pathAndQuery: ex.pathAndQuery,
              status: ex.status,
              actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
              requestJson: ex.requestJson as never,
              body: ex.body,
            },
          },
        ],
        oobEvents: [
          {
            id: 'evt',
            token,
            targetOrigin: ORIGIN,
            delivered: true,
            receivedAtMs: 1_050,
            ...(pin.custodyBoundary ? { custodyBoundary: pin.custodyBoundary } : {}),
          },
        ],
      }
      const v = verifyReceipt(pr, t)
      assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${v.reason}`)
      if (!pin.expected.confirmed)
        assert.ok(v.reason.startsWith(`${pin.expected.reasonCode}:`), `${pin.id}: ${v.reason}`)
    }
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })

  test('independent review pins: sibling-attestation laundering and case-variant attestations reject', () => {
    const doc = JSON.parse(
      readFileSync(
        new URL('./parity/corpus/r3-05-oob-receipt-mixed-attestation-fp.json', import.meta.url),
        'utf8',
      ),
    ) as {
      side: string
      expected: { confirmed: boolean }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
        requestJson: unknown
      }[]
      r305OobReceiptPins: {
        id: string
        side: string
        events: { custodyBoundary: ReceiptOobEvent['custodyBoundary'] | null }[]
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    const ex = doc.exchanges[0]!
    const token = /kovo-canary-[0-9a-f]+/.exec(JSON.stringify(ex.requestJson))![0]
    const sides = new Set<string>()
    for (const pin of doc.r305OobReceiptPins) {
      sides.add(pin.side)
      const ids = pin.events.map((_, i) => `evt-${i}`)
      const t: ReceiptTranscript = {
        entries: [
          {
            exchangeId: ex.id,
            op: 'http',
            seq: 1,
            startedAt: 1_000,
            endedAt: 1_100,
            origin: ORIGIN,
            step: {
              id: ex.id,
              arm: 'probe',
              method: ex.method,
              route: ex.pathAndQuery,
              pathAndQuery: ex.pathAndQuery,
              status: ex.status,
              actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
              requestJson: ex.requestJson as never,
              body: ex.body,
            },
          },
        ],
        oobEvents: pin.events.map((e, i) => ({
          id: ids[i]!,
          token,
          targetOrigin: ORIGIN,
          delivered: true,
          receivedAtMs: 1_050 + i,
          ...(e.custodyBoundary ? { custodyBoundary: e.custodyBoundary } : {}),
        })),
      }
      const pr: ProofReceipt = {
        vulnClass: 'ssrf',
        target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
        exchangeIds: [ex.id],
        oobEventIds: ids,
        browserTraceIds: [],
        claimedDelta: 'callback delivered',
      }
      const v = verifyReceipt(pr, t)
      assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${v.reason}`)
      if (!pin.expected.confirmed)
        assert.ok(v.reason.startsWith(`${pin.expected.reasonCode}:`), `${pin.id}: ${v.reason}`)
    }
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })
})

test('R3-05 SL2-02 review pins: a K4 tier stamped after host signing or a bogus hostSignature never confirms', () => {
  const doc = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-sl2-oob-tier-stamped-after-signing-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    exchanges: {
      id: string
      method: string
      pathAndQuery: string
      status: number
      body: string
      requestJson: unknown
    }[]
    r305OobSignaturePins: {
      id: string
      side: string
      signWith: 'callback' | 'host' | 'bogus_host'
      signedBoundary: ReceiptOobEvent['custodyBoundary'] | null
      postSignBoundary: ReceiptOobEvent['custodyBoundary'] | null
      expected: { confirmed: boolean }
    }[]
  }
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  const key = 'r305-sl2-review-signing-key'
  const ex = doc.exchanges[0]!
  const token = /kovo-canary-[0-9a-f]+/.exec(JSON.stringify(ex.requestJson))![0]
  const pr: ProofReceipt = {
    vulnClass: 'ssrf',
    target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
    exchangeIds: [ex.id],
    oobEventIds: ['evt'],
    browserTraceIds: [],
    claimedDelta: 'callback delivered',
  }
  const sides = new Set<string>()
  for (const pin of doc.r305OobSignaturePins) {
    sides.add(pin.side)
    const base: ReceiptOobEvent = {
      id: 'evt',
      token,
      targetOrigin: ORIGIN,
      delivered: true,
      stage: 'immediate',
      receivedAtMs: 1_050,
      injectedAtMs: 1_000,
      latencyMs: 50,
      ...(pin.signedBoundary ? { custodyBoundary: pin.signedBoundary } : {}),
    }
    const sig =
      pin.signWith === 'callback'
        ? { callbackSignature: signOobCallback(base, key) }
        : { hostSignature: pin.signWith === 'host' ? signHostRecord(base as never, key) : 'x' }
    const event: ReceiptOobEvent = {
      ...base,
      ...sig,
      ...(pin.postSignBoundary ? { custodyBoundary: pin.postSignBoundary } : {}),
    }
    const t: ReceiptTranscript = {
      entries: [
        {
          exchangeId: ex.id,
          op: 'http',
          seq: 1,
          startedAt: 1_000,
          endedAt: 1_100,
          origin: ORIGIN,
          step: {
            id: ex.id,
            arm: 'probe',
            method: ex.method,
            route: ex.pathAndQuery,
            pathAndQuery: ex.pathAndQuery,
            status: ex.status,
            actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
            requestJson: ex.requestJson as never,
            body: ex.body,
          },
        },
      ],
      oobEvents: [event],
      oobSigningKey: key,
    }
    const v = verifyReceipt(pr, t)
    assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${v.reason}`)
    if (!pin.expected.confirmed) assert.match(v.reason, /signature/, `${pin.id}: ${v.reason}`)
  }
  assert.deepEqual([...sides].sort(), ['fp', 'tp'])
})
