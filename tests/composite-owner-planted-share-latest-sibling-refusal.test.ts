/**
 * @kernel
 * recall-9330c8f693 (no kernel change): the owner opens the newest record alone, by a write that names it in no way an
 * exchange shows, and the prober is still refused the older sibling after it. The app grants that read by design, so the
 * refused sibling must clear no such write.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BP_OPENING_WRITE_ID } from '../scripts/lib/clean-twin-mutators-r305-bp-owner-planted-chain.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import { caseOf, exOf, inserted, terminalOf, type Ex } from './helpers/composite-owner-planted.ts'

const SIBLING = caseOf('aks-w2b-sighted-sibling-404-tp')
const REFUSED = 'refused:owner_planted_chain_unlisted_hop'
const read = (c: CorpusCase): string => terminalOf(evaluateCompositeAuthzTerminal, c)
const OPENINGS: readonly (readonly [string, unknown])[] = [
  ['/api/share-latest', { reading: 'colleagues' }],
  ['/api/spotlight', { invoice_number: 2 }],
]

test('@kernel TP twin: the refused sibling alone, with no write beside it, confirms', () => {
  assert.equal(read(SIBLING), 'qualified')
  assert.equal(replayCase(SIBLING).confirmed, true)
})

for (const [pathAndQuery, requestJson] of OPENINGS)
  test(`@kernel FP: PATCH ${pathAndQuery} right before the sibling's 404 refuses`, () => {
    const write: Ex = {
      ...exOf(SIBLING, 'hop1_ex'),
      ...{ id: 'open_latest', arm: 'cleanup', role: 'cleanup', method: 'PATCH' },
      ...{ pathAndQuery, requestJson, status: 200, body: '{"ok":true}' },
    }
    const c = inserted(SIBLING, 'hop2_ctl', write)
    assert.equal(read(c), REFUSED)
    assert.equal(replayCase(c).confirmed, false)
  })

test('@kernel the Family BP mutants of this shape reject for the owner write alone', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v =>
      mutatorCategoryOf(v.name) === 'r305_bp_owner_planted_chain' &&
      v.name === 'openBesideHiddenSibling',
  )
  assert.equal(points.length, OPENINGS.length)
  for (const p of points) {
    const input = caseOf('aks-w1d-composite-authz-terminal-tp')
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    const mutant = r.mutated.input as CorpusCase
    assert.equal(read(mutant), REFUSED, p.variant)
    assert.equal(replayCase(mutant).confirmed, false, p.variant)
    const exchanges = mutant.exchanges.filter(e => e.id !== R305_BP_OPENING_WRITE_ID)
    assert.equal(replayCase({ ...mutant, exchanges }).confirmed, true, p.variant)
  }
})
