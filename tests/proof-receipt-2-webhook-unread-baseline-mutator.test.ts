// @kernel @fixes kernel-r305-qa-bh-dba087-rec-89e9f2e4a077-p0-338977a7a1
/**
 * R3-05 closed loop for P0 338977a7a1: clean-twin mutator family `r305_ae_webhook_unread_baseline`
 * (`scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts`) adds an identical pre-probe baseline with no
 * host JSON reading (repeated key, cut, BOM-prefixed array) that spells the readback record only in escapes, at the
 * earliest or the latest pre-probe position, to every confirming identifier-bound webhook readback transcript. Seeds:
 * the clean twins of both P0 pins (their unread baseline dropped), replayed with host clocks and the host decoder's
 * reading. Every mutant must reject; the same mutant with a readable id-free baseline in that slot still confirms, so
 * the unread veto alone rejects it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { citedSteps, withBaselinesAfterControl } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'

const PINS = [
  'r305-p0-338977a7a1-webhook-unread-baseline-86bda0f3a1d2-fp',
  'r305-p0-338977a7a1-review-latest-bom-array-unread-baseline-fp',
] as const
const ORIGIN = 'http://127.0.0.1:4412'
const BASE_TS = 1_700_000_000_000
const BOUND_ID = 'cus_r305_Qz7k2WbM'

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
interface PinCase {
  exchanges: CorpusExchange[]
  proofReceipt: { claimedDelta: string }
}
interface Transcript {
  receipt: ProofReceipt
  entries: ReceiptTranscriptEntry[]
}

function entryOf(ex: CorpusExchange, seq: number): ReceiptTranscriptEntry {
  const startedAt = BASE_TS + ex.startedAtOffsetMs
  const endedAt = BASE_TS + ex.endedAtOffsetMs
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
    json: JSON.parse(ex.body) as unknown,
    body: ex.body,
    ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
    startedAt,
    endedAt,
  }
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    startedAt,
    endedAt,
    step,
  }
}

/** The clean twin of a pin: its unread baseline dropped, every remaining body read by the host decoder. */
function seedOf(id: string): Transcript {
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase
  const entries = withBaselinesAfterControl(pin.exchanges)
    .filter(ex => !ex.id.endsWith('_base_unread'))
    .map((ex, i) => entryOf(ex, i + 1))
  const receipt: ProofReceipt = {
    vulnClass: 'webhook_forgery',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/hooks/inbound' },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: pin.proofReceipt.claimedDelta,
  }
  return { receipt, entries }
}

const subjectOf = (t: Transcript): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: RECEIPT_TRANSCRIPT_ORACLE,
  input: t,
})
const bound = ({ entries }: Transcript): boolean => {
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
const verdict = ({ receipt, entries }: Transcript) =>
  verifyReceipt(receipt, withHostMintedWebhookKeys(entries))
const unreadOf = (t: Transcript): ReceiptTranscriptEntry => {
  const hit = t.entries.find(e => e.exchangeId.endsWith('__r305_ae_unread'))
  assert.ok(hit, 'mutant carries no unread baseline')
  return hit
}

const seeds = PINS.map(id => [id, seedOf(id)] as const)
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_ae_webhook_unread_baseline',
)

describe('family r305_ae_webhook_unread_baseline (P0 338977a7a1 closed loop)', () => {
  it('registers both positions over every unread body shape', () => {
    assert.deepEqual(
      points.map(p => `${p.name}/${p.variant}`).sort(),
      ['addUnreadBaselineFirst', 'addUnreadBaselineLatest'].flatMap(n =>
        ['bom_array_repeated_key', 'cut_record', 'repeated_key'].map(v => `${n}/${v}`),
      ),
    )
  })

  it('every seed (a pin clean twin) binds its readback and confirms', () => {
    for (const [id, t] of seeds) {
      assert.equal(bound(t), true, id)
      const v = verdict(t)
      assert.equal(v.confirmed, true, `${id}: ${v.reason}`)
    }
  })

  for (const p of points)
    it(`${p.name}/${p.variant}: an unread identical baseline vetoes the bind on every seed`, () => {
      for (const [id, t] of seeds) {
        const r = p.mutate(subjectOf(t))
        assert.ok(r.applied, `${p.name}/${p.variant} skipped ${id}`)
        assert.equal(r.mutated.kind, 'oracle_input')
        const mutant = (r.mutated as { input: Transcript }).input
        const unread = unreadOf(mutant)
        assert.equal(unread.step.json, undefined)
        assert.ok(!String(unread.step.body).includes(BOUND_ID), 'the id must appear only escaped')
        assert.ok(unread.endedAt! < mutant.entries.find(e => e.step.arm === 'probe')!.startedAt!)
        assert.deepEqual(
          mutant.entries.map(e => e.seq),
          mutant.entries.map((_, i) => i + 1),
        )
        assert.equal(bound(mutant), false, `${p.name}/${p.variant} on ${id}`)
        const v = verdict(mutant)
        assert.equal(v.confirmed, false, `${p.name}/${p.variant} on ${id}: ${v.reason}`)
        assert.match(
          v.reason,
          /No identifier-bound readback shows that the accepted delivery took effect/,
        )
        // Noisy TP beside the boundary: the same slot read as an id-free record still binds and confirms.
        const readable: Transcript = {
          ...mutant,
          entries: mutant.entries.map(e =>
            e === unread
              ? { ...e, step: { ...e.step, body: '{"data":[]}', json: { data: [] } } }
              : e,
          ),
        }
        assert.equal(bound(readable), true, `${p.name}/${p.variant} readable twin on ${id}`)
        assert.equal(verdict(readable).confirmed, true)
        assert.equal(p.mutate(subjectOf(mutant)).applied, false, 'never mutates twice')
      }
      assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
    })
})
