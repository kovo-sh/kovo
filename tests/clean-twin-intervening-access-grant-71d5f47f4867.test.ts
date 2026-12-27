// @kernel @fixes kernel-r305-auth-bypass-wire-6b4f0b709572-p0-11acbf13a7
/**
 * R3-05 closed loop: an accepted write between the denied control and the probe may have opened the operation to every
 * caller, so the value the probe adds explains nothing. Family `r305_cj_intervening_access_grant` builds that clean twin
 * from every confirming `auth_bypass` corpus round; the same write before the control changes no verdict.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CJ_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cj-intervening-access-grant-71d5f47f4867.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const REJECTED = { confirmed: false, reason: 'proof_receipt/auth_bypass:oracle_disagreement' }
const CONFIRMED = { confirmed: true, reason: 'confirmed' }
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const caseOf = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const pin = caseOf('r305-auth-bypass-intervening-grant-71d5f47f4867-fp')

test('the pinned grant between the arms rejects; the same grant before the control confirms', () => {
  assert.deepEqual(replayCase(pin), REJECTED)
  const grant = pin.exchanges.find(x => x.id === 'grant')!
  const others = pin.exchanges.filter(x => x !== grant)
  assert.deepEqual(replayCase({ ...pin, exchanges: others }), CONFIRMED)
  assert.deepEqual(replayCase({ ...pin, exchanges: [grant, ...others] }), CONFIRMED)
})

test('family r305_cj_intervening_access_grant: every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cj_intervening_access_grant',
  )
  assert.equal(points.length, R305_CJ_VARIANTS.openOperationBeforeProbe.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const label = `${c.id} ${String(p.variant)}`
      assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, label)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
      mutated.add(c.id)
    }
  for (const id of ['write-readback', 'owner-seeded-read'])
    assert.ok(mutated.has(`auth-bypass-wire-content-${id}-tp`), id)
})
