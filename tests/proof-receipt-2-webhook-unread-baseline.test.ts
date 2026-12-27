// @kernel @fixes kernel-r305-qa-bh-dba087-rec-89e9f2e4a077-p0-338977a7a1
/**
 * P0 338977a7a1 (R3-05 post-merge review of c60-493357b3d5): `parseStepJson` returns only the host's sealed reading, so
 * a repeated-key pre-probe baseline (the host decoder refused it: no `json`) that serves the bound id only in an
 * escaped form contributed no decoded plane to `absentBefore` and no longer vetoed the bind; a second readable id-free
 * baseline then satisfied the record-plane gate and the post-probe readback confirmed. An identical pre-probe baseline
 * with no single host reading may serve the id in any reading, so it vetoes the bind (fail closed). The clean twin whose
 * baselines are all readable and id-free still binds and confirms.
 *
 * Pin: corpus case `r305-p0-338977a7a1-webhook-unread-baseline-86bda0f3a1d2-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citedSteps, withBaselinesAfterControl } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const CASE_ID = 'r305-p0-338977a7a1-webhook-unread-baseline-86bda0f3a1d2-fp'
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
const [unread, absent] = corpus.exchanges as [CorpusExchange, CorpusExchange]

const MALFORMED = '{"data":[{"id":"cus_r305_Qz7k2Wb'
/** The host decoder's reading: the pinned repeated-key body (`json_duplicate_key`) and a cut body carry none. */
function hostJson(body: string): unknown {
  return body === unread.body || body === MALFORMED ? undefined : (JSON.parse(body) as unknown)
}

function stepOf(ex: CorpusExchange, body = ex.body): ImpactStep {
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

function entriesOf(firstBaselineBody: string): ReceiptTranscriptEntry[] {
  return withBaselinesAfterControl(corpus.exchanges).map((ex, idx) => {
    const step = stepOf(ex, ex.id === unread.id ? firstBaselineBody : ex.body)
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

describe('P0 338977a7a1: an unread pre-probe baseline vetoes the identifier-bound webhook readback', () => {
  it('the pinned baseline has no host reading and never spells the bound id verbatim', () => {
    const step = stepOf(unread)
    assert.equal(step.json, undefined)
    assert.ok(!unread.body.includes('cus_r305_Qz7k2WbM'))
    assert.ok(hostJson(absent.body) !== undefined)
  })

  it('FP: a repeated-key baseline serving the id only escaped vetoes the bind and the receipt rejects', () => {
    const entries = entriesOf(unread.body)
    assert.equal(bound(entries), false)
    const v = verdict(entries)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(
      v.reason,
      /No identifier-bound readback shows that the accepted delivery took effect/,
    )
  })

  it('FP: a malformed JSON-shaped baseline (no host reading) also vetoes', () => {
    assert.equal(bound(entriesOf(MALFORMED)), false)
  })

  it('noisy TP: readable id-free baselines still bind and the receipt confirms', () => {
    const entries = entriesOf(absent.body)
    assert.equal(bound(entries), true)
    const v = verdict(entries)
    assert.equal(v.confirmed, true, v.reason)
  })
})
