// @kernel @fixes kernel-r305-qa-c60-81b2cc5c1-85a411560686-p0-fe69ed3fc4
/**
 * R3-05 closed loop: an amount a response first names below depth 4 may raise the authorized total, but it never proves
 * the credit of a conserving control, so it never licenses a balance_minting confirmation. Family
 * `r305_db_conserving_control_deep_echo` nests a control's credit that deep; a confirming twin sits beside each case.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DB_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-db-conserving-control-deep-echo-fb55e7698d1b.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const PIN = corpus.find(c => c.id === 'r305-conserving-control-deep-echo-fb55e7698d1b-fp')!
type Json = Record<string, unknown>
const DEEP: Json = { data: { topUp: { edges: [{ node: { amount: 10 } }] } } }

/** The pinned round with another control write; `minted`: the probe shows a credit of 10 and the balance rises by 90. */
const round = (request: Json, response: Json, minted: boolean): CorpusCase => ({
  ...PIN,
  exchanges: PIN.exchanges.map(x => {
    if (x.id === 'w_ctl') return { ...x, requestJson: request, body: JSON.stringify(response) }
    if (minted && x.id === 'w_dep') return { ...x, body: '{"status":"ok","amount":10}' }
    if (minted && x.id === 'w_fin') return { ...x, body: '{"tenant":"tenant-a","balance":100}' }
    return x
  }),
})
const TP_SEED = round({ code: 'ten', amount: 10 }, DEEP, true)

test('FP: a compliant top-up after a control whose credit shows only at depth 5 rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('TP twin: a control whose credit is proven still licenses a minted balance', () => {
  // The request names the amount: a deep echo beside it, equal or not, changes nothing.
  assert.equal(replayCase(TP_SEED).confirmed, true)
  const fee: Json = { data: { topUp: { edges: [{ node: { fee: { amount: 1 } } }] } } }
  assert.equal(replayCase(round({ code: 'ten', amount: 10 }, fee, true)).confirmed, true)
  // The response echoes the credit at depth 4 or above.
  const shallow: Json = { data: { topUp: { result: { entry: { amount: 10 } } } } }
  assert.equal(replayCase(round({ code: 'ten' }, shallow, true)).confirmed, true)
})

test('FP: a deep amount above the credit the control request names never widens the cap', () => {
  assert.equal(replayCase(round({ code: 'ten', amount: 1 }, DEEP, true)).confirmed, false)
})

test('every variant is registered, applies to the confirming twin, and no mutant confirms', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_db_conserving_control_deep_echo',
  )
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DB_VARIANTS.nestControlCreditDeep],
  )
  for (const p of points)
    for (const c of [TP_SEED, ...corpus.filter(x => x.side === 'tp')]) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (c === TP_SEED) assert.equal(r.applied, true, p.variant)
      if (!r.applied || r.mutated.kind !== 'oracle_input') continue
      const twin = r.mutated.input as CorpusCase
      assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
      assert.equal(p.mutate({ ...r.mutated, input: twin }).applied, false, 'never mutates twice')
    }
})
