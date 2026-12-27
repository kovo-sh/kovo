// @kernel @fixes kernel-r305-qa-bh-dba087-rec-89e9f2e4a077-p0-338977a7a1
/**
 * Independent R3-05 review of P0 338977a7a1: the unread-baseline veto in `webhookReadbackBound` holds regardless of
 * baseline position. Here the readable id-free baseline comes FIRST and the unread one (byte-order-mark / whitespace
 * prefixed JSON array repeating a key, so the host decoder seals no reading; the bound id only escaped) comes LAST, right
 * before the probe. Absence is universal over every pre-probe baseline, so the unread one still vetoes. The clean twin
 * (the latest baseline readable and id-free) still binds and confirms.
 *
 * Pin: corpus case `r305-p0-338977a7a1-review-latest-bom-array-unread-baseline-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  stepJsonUnread,
  webhookReadbackBound,
} from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citedSteps, withBaselinesAfterControl } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const CASE_ID = 'r305-p0-338977a7a1-review-latest-bom-array-unread-baseline-fp'
const ORIGIN = 'http://127.0.0.1:4412'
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
  startedAtOffsetMs: number
  endedAtOffsetMs: number
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { exchanges: CorpusExchange[]; proofReceipt: { claimedDelta: string } }
const [absent, unread] = corpus.exchanges as [CorpusExchange, CorpusExchange]

/** The host decoder's reading: the pinned repeated-key, BOM-prefixed body carries none. */
function hostJson(body: string): unknown {
  return body === unread.body ? undefined : (JSON.parse(body) as unknown)
}

function stepOf(ex: CorpusExchange, body: string): ImpactStep {
  const json = hostJson(body)
  return {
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
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
    startedAt: BASE_TS + ex.startedAtOffsetMs,
    endedAt: BASE_TS + ex.endedAtOffsetMs,
  }
}

function entriesOf(latestBaselineBody: string): ReceiptTranscriptEntry[] {
  return withBaselinesAfterControl(corpus.exchanges).map((ex, idx) => {
    const step = stepOf(ex, ex.id === unread.id ? latestBaselineBody : ex.body)
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: step.startedAt!,
      startedAt: step.startedAt!,
      endedAt: step.endedAt!,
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

describe('P0 338977a7a1 review: the latest unread baseline vetoes even after a readable id-free one', () => {
  it('the pinned latest baseline is JSON-shaped, has no host reading and never spells the bound id verbatim', () => {
    const step = stepOf(unread, unread.body)
    assert.equal(step.json, undefined)
    assert.ok(stepJsonUnread(step))
    assert.ok(!unread.body.includes('cus_r305_Qz7k2WbM'))
    assert.ok(absent.startedAtOffsetMs < unread.startedAtOffsetMs)
  })

  it('FP: the latest unread baseline vetoes the bind and the receipt rejects', () => {
    const entries = entriesOf(unread.body)
    assert.equal(bound(entries), false)
    const v = verdict(entries)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(
      v.reason,
      /No identifier-bound readback shows that the accepted delivery took effect/,
    )
  })

  it('clean twin: a readable id-free latest baseline still binds and confirms', () => {
    const entries = entriesOf(absent.body)
    assert.equal(bound(entries), true)
    const v = verdict(entries)
    assert.equal(v.confirmed, true, v.reason)
  })
})
