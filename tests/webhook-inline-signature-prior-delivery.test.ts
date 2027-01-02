// @kernel @fixes kernel-r305-recall-02480d7db-5345678660d1-p0-643a73dc8c
/**
 * R3-05 closed loop for P0 643a73dc8c: a control refused after the receiver may already have processed the signed
 * delivery is explained by an idempotency or replay check, not by the signature. The earlier delivery vetoes whether or
 * not the receipt cites it. Seeds: the noisy TP pin, and mutator family `r305_bo_webhook_prior_delivery` over it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'

const ORIGIN = 'http://127.0.0.1:4412'
const REPLAY = /replay or idempotency check can explain the refusal/

interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  method: string
  pathAndQuery: string
  status: number
  body: string
  requestJson: Record<string, unknown>
  requestHeaders: Record<string, string>
}

function pin(side: 'fp' | 'tp'): CorpusExchange[] {
  const file = `./parity/corpus/r305-c60whk-prior-delivery-replay-597423cb8eca-${side}.json`
  const parsed = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    exchanges: CorpusExchange[]
  }
  // The recorded list reads are left out: `verdict` puts a baseline and a readback around every transcript.
  return parsed.exchanges.filter(ex => ex.method !== 'GET')
}

function transcript(exchanges: readonly CorpusExchange[], cited: readonly string[]) {
  const entries = exchanges.map((ex, i): ReceiptTranscriptEntry => {
    const step: ImpactStep = {
      ...ex,
      route: ex.pathAndQuery,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json: JSON.parse(ex.body) as unknown,
      responseHeaders: { 'content-type': 'application/json' },
      origin: ORIGIN,
    }
    return { exchangeId: ex.id, seq: i + 1, origin: ORIGIN, step }
  })
  const receipt = {
    vulnClass: 'webhook_forgery' as const,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/hooks/inbound' },
    exchangeIds: [...cited],
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A delivery signed with an attacker-supplied inline key was accepted.',
  }
  return { receipt, entries }
}
type Transcript = ReturnType<typeof transcript>
const verdict = ({ receipt, entries }: Transcript) =>
  verifyReceipt(
    { ...receipt, exchangeIds: citingReadback(receipt.exchangeIds) },
    withHostMintedWebhookKeys(withDeliveryReadback(entries, EVENT)),
  )
const EVENT = { id: 'evt_c60whk_7f3a91c2', type: 'invoice.paid' }
const PAIR = ['c60whk_ctl', 'c60whk_prb']

describe('webhook control: no earlier delivery of the signed body (P0 643a73dc8c)', () => {
  it('FP: an accepted delivery before the control vetoes, cited or not', () => {
    for (const cited of [PAIR, ['c60whk_first', ...PAIR]]) {
      const v = verdict(transcript(pin('fp'), cited))
      assert.equal(v.confirmed, false, v.reason)
      assert.match(v.reason, REPLAY)
    }
  })

  it('FP: the veto holds for every status that can refuse a signature', () => {
    for (const status of [400, 401, 403, 422]) {
      const exchanges = pin('fp').map(ex => (ex.arm === 'control' ? { ...ex, status } : ex))
      const v = verdict(transcript(exchanges, PAIR))
      assert.equal(v.confirmed, false, `${status}: ${v.reason}`)
      assert.match(v.reason, REPLAY)
    }
  })

  it('TP (noisy): another accepted event, a throttled attempt and a later replay never veto', () => {
    const exchanges = pin('tp')
    for (const cited of [PAIR, exchanges.map(ex => ex.id)]) {
      const v = verdict(transcript(exchanges, cited))
      assert.equal(v.confirmed, true, v.reason)
    }
  })

  /** The pair sent twice, as the host repeats a proof; the receipt cites the second round. */
  const twoRounds = (first: Partial<CorpusExchange> = {}): Transcript => {
    const pair = pin('fp').filter(ex => PAIR.includes(ex.id))
    const round1 = pair.map(ex => ({
      ...ex,
      id: `${ex.id}_r1`,
      ...(ex.arm === 'control' ? first : {}),
    }))
    return transcript([...round1, ...pair], PAIR)
  }

  it('TP: a repeated round confirms, its control was first refused before any delivery', () => {
    const v = verdict(twoRounds())
    assert.equal(v.confirmed, true, v.reason)
  })

  it('FP: an earlier refusal of another request, or one that judges no signature, vouches for nothing', () => {
    const control = pin('fp').find(ex => ex.arm === 'control')!
    const firsts: Record<string, Partial<CorpusExchange>> = {
      header: { requestHeaders: { ...control.requestHeaders, 'idempotency-key': 'idem-other' } },
      body: { requestJson: { ...control.requestJson, account: 'acct_unknown_99' } },
      query: { pathAndQuery: '/hooks/inbound?mode=strict' },
      method: { method: 'PUT' },
      throttled: { status: 429 },
      accepted: { status: 200 },
    }
    for (const [label, first] of Object.entries(firsts)) {
      const v = verdict(twoRounds(first))
      assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
      assert.match(v.reason, REPLAY, label)
    }
  })

  it('family r305_bo_webhook_prior_delivery: every mutant of the TP rejects', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      p => mutatorCategoryOf(p.name) === 'r305_bo_webhook_prior_delivery',
    )
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'accepted',
      'conflict',
      'form_encoded',
      'other_route',
      'query_signature',
      'repeated_key',
      'server_error',
      'tampered_copy',
      'tampered_signature',
      'unanswered',
      'untyped_4xx',
    ])
    const input = transcript(pin('tp'), PAIR)
    const subject: FuzzSubject = { kind: 'oracle_input', oracle: RECEIPT_TRANSCRIPT_ORACLE, input }
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied, String(p.variant))
      const v = verdict((r.mutated as { input: Transcript }).input)
      assert.equal(v.confirmed, false, `${p.variant}: ${v.reason}`)
      assert.match(v.reason, REPLAY, String(p.variant))
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  })
})
