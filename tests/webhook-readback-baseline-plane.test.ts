// @kernel @fixes c60-08da60764a
/**
 * R3-05 review of c60-08da60764a: the pre-delivery baseline that proves a bound webhook readback id was ABSENT before
 * the delivery must serve a JSON record plane (object / array). The corpus pin
 * `r305-c60-08da60764a-review-webhook-nonjson-baseline-fk-fp` is replayed here WITH its declared host clocks (the
 * proof-receipt parity harness forwards none): a 2xx text/html shell, an empty body or a JSON scalar served to the
 * identical request never shows absence, so a pre-existing foreign-key record never binds; the clean twin whose
 * baseline is a JSON record plane without the id still confirms end to end.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citedSteps, withBaselinesAfterControl } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'

const CASE_ID = 'r305-c60-08da60764a-review-webhook-nonjson-baseline-fk-fp'
const ORIGIN = 'http://127.0.0.1:4410'
const BASE_TS = 1_700_000_000_000

interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
  responseHeaders: Record<string, string>
  startedAtOffsetMs: number
  endedAtOffsetMs: number
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { exchanges: CorpusExchange[]; proofReceipt: { claimedDelta: string } }

const parse = (body: string): unknown => {
  try {
    return JSON.parse(body)
  } catch {
    return undefined
  }
}

/** The pinned transcript with its declared host spans; `baseline` overrides the pre-delivery readback response. */
function transcript(baseline?: { body: string; contentType: string }): ReceiptTranscriptEntry[] {
  return withBaselinesAfterControl(corpus.exchanges).map((ex, idx) => {
    const replaced = ex.id === corpus.exchanges[0]!.id ? baseline : undefined
    const body = replaced ? replaced.body : ex.body
    const json = parse(body)
    const clock = {
      startedAt: BASE_TS + ex.startedAtOffsetMs,
      endedAt: BASE_TS + ex.endedAtOffsetMs,
    }
    const step: ImpactStep = {
      id: ex.id,
      arm: ex.arm,
      method: ex.method,
      route: ex.pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: {
        handle: ex.persona,
        role: ex.persona ? 'member' : null,
        tenant: ex.persona ? 'tenant-a' : null,
        auth: ex.persona ? 'bearer' : 'unknown',
        sameSite: null,
      },
      ...(json !== undefined ? { json } : {}),
      body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      requestHeaders: ex.requestHeaders ?? {},
      responseHeaders: replaced ? { 'content-type': replaced.contentType } : ex.responseHeaders,
      origin: ORIGIN,
      ...clock,
    }
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: clock.startedAt,
      ...clock,
      step,
    }
  })
}

const bound = (entries: ReceiptTranscriptEntry[]): boolean => {
  const steps = entries.map(e => e.step)
  const probeIndex = steps.findIndex(s => s.arm === 'probe')
  const controlIndex = steps.findIndex(s => s.arm === 'control' && s.method === 'POST')
  return webhookReadbackBound(
    citedSteps(steps),
    controlIndex,
    probeIndex,
    steps[probeIndex]!.requestJson,
  )
}

const verdict = (entries: ReceiptTranscriptEntry[]) =>
  verifyReceipt(
    {
      vulnClass: 'webhook_forgery',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/hooks/inbound' },
      exchangeIds: entries.map(e => e.exchangeId),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: corpus.proofReceipt.claimedDelta,
    },
    withHostMintedWebhookKeys(entries),
  )

const JSON_ABSENT = { body: '{"data":[]}', contentType: 'application/json' }

describe('R3-05 c60-08da60764a: a pre-delivery baseline must serve a JSON record plane', () => {
  it('clean twin: a JSON baseline without the id binds and the receipt confirms', () => {
    assert.equal(bound(transcript(JSON_ABSENT)), true)
    assert.equal(verdict(transcript(JSON_ABSENT)).confirmed, true)
  })

  it('the pinned text/html baseline holds no record plane: the pre-existing record never binds', () => {
    assert.equal(bound(transcript()), false)
    assert.equal(verdict(transcript()).confirmed, false)
  })

  it('an empty, whitespace or JSON-scalar 2xx baseline never shows absence', () => {
    for (const body of ['', '   ', 'null', '"ok"', 'true', '0'])
      assert.equal(bound(transcript({ body, contentType: 'application/json' })), false, body)
  })

  it('a JSON baseline already serving the id never binds', () => {
    const present = { body: '{"id":"cus_r305_Lr4w8ZtN"}', contentType: 'application/json' }
    assert.equal(bound(transcript(present)), false)
  })
})
