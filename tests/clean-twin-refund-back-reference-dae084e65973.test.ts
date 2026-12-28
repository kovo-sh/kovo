// @kernel @fixes kernel-r305-qa-pair1-over-re-b041f7a01cf2-p0-05cab0cdc0
/**
 * R3-05 closed loop: a refund id one response minted that shows anywhere in another leaves the number of refunds
 * unknown. Family `r305_da_refund_back_reference` adds such a reference; each shape has a confirming twin beside it.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DA_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-da-refund-back-reference-dae084e65973.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const PIN = corpus.find(c => c.id === 'r305-over-refund-duplicate-back-reference-dae084e65973-fp')!
type Json = Record<string, unknown>

/** The pinned round in cents: its paid amount labelled, and its two refund responses replaced. */
const round = (first: Json, second: Json): CorpusCase => ({
  ...PIN,
  exchanges: PIN.exchanges.map(x => {
    const json = x.id === 'r_a1' ? first : x.id === 'r_a2' ? second : null
    return json
      ? { ...x, body: JSON.stringify({ amount_cents: 60, ...json }) }
      : { ...x, body: x.body?.replace('"paid":', '"paid_cents":') }
  }),
})
const confirmed = (a: Json, b: Json): boolean => replayCase(round(a, b)).confirmed
const PAY = { payment: { id: 'pay_9' } }

test('FP: the pinned duplicate that names the first refund rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('FP: a refund id shown anywhere in the other response rejects, in either order', () => {
  const references: Json[] = [
    { duplicate_of: { id: 're_1' } },
    { duplicate_of: 're_1' },
    { meta: { originals: [{ ref: ' RE_1 ' }] } },
    { refunds: { re_1: { state: 'done' } } },
    { original: '/v1/refunds/re_1?expand=1' },
    { note: 'Duplicate of re_1.' },
    { next: '/login?return=%2Frefunds%2Fre_1' },
    { next: '/login?return=%25252Frefunds%25252Fre_1' },
    { key: 'dup_re_1' },
  ]
  for (const ref of references) {
    const label = JSON.stringify(ref)
    const dup = { refund_id: 're_2', ...PAY, ...ref }
    const own = { refund_id: 're_1', ...PAY }
    assert.equal(confirmed(own, dup), false, label)
    assert.equal(confirmed(dup, own), false, `reversed ${label}`)
    assert.equal(confirmed({ id: 're_1' }, { id: 're_2', ...ref }), false, `bare id ${label}`)
  }
  const digitRefs: Json[] = [
    { duplicate_of: 41 },
    { note: 'duplicate of refund:41' },
    { of: '/r/41' },
    { duplicate_of: 'refund_41' },
    { duplicate_of: '1001-41' },
    { duplicate_of: '1001:41' },
    { related: '41,42' },
  ]
  for (const ref of digitRefs)
    assert.equal(
      confirmed({ refund_id: 41 }, { refund_id: 42, ...ref }),
      false,
      JSON.stringify(ref),
    )
})

test('TP twin: distinct refunds confirm when neither response names the other refund', () => {
  const at = (s: string): Json => ({ ...PAY, created_at: `2026-01-01T10:41:${s}Z` })
  assert.equal(
    confirmed({ refund_id: 're_1', ...at('41') }, { refund_id: 're_2', ...at('42') }),
    true,
  )
  assert.equal(
    confirmed({ refund_id: 're_1' }, { refund_id: 're_10', href: '/refunds/re_10' }),
    true,
  )
  // A digit id inside a time, a date or a decimal is no reference.
  assert.equal(
    confirmed({ refund_id: 41, ...at('42') }, { refund_id: 42, fee: '0.41', ...at('41') }),
    true,
  )
  assert.equal(confirmed({ id: 41, ...{ at: '10:42:00' } }, { id: 42, at: '10:41:00' }), true)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_da_refund_back_reference',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('every variant is registered, applies to the corpus, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DA_VARIANTS.nameFirstRefundInDuplicate],
  )
  const seeds = corpus.filter(c => c.side === 'tp')
  for (const p of points) {
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
      assert.equal(twinOf(p, twin), null, `${p.variant} never mutates twice`)
    }
    assert.ok(applied > 0, `${p.variant} applies`)
  }
})
