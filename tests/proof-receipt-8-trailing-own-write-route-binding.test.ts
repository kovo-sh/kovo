/**
 * P0 kernel-r305-stage2-cf09-kern-7193aa8df1da-p0-2f5caabfec: the proof-receipt target gate binds the FIRST cited 2xx
 * mutating probe in host order, the same probe the impact oracles (`assessImpactEvidence`) and `primaryProbe` evaluate.
 * Binding a later target-matching write instead let a confirming cross-tenant write on route X vouch for the prober's
 * own benign write on route Y, reported as the confirmed finding route (route substitution).
 *
 * Pins: the rejecting corpus case `r305-fix-p0-trailing-own-write-route-746df26ae92d-fp`, the clean-twin mutator family
 * `r305_aa_trailing_own_write_route` (every confirming proof-receipt corpus TP it applies to must reject), and a noisy
 * TP beside the same boundary (an unrelated own read after the confirming write still confirms on the write's route).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS = join(ROOT, 'tests', 'parity', 'corpus')
const PIN_ID = 'r305-fix-p0-trailing-own-write-route-746df26ae92d-fp'
const SEED_ID = 'r305-qa-03aad72e4-cred-same-custody-reader-tombstone-tp'
const readCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: PROOF_RECEIPT_ORACLE,
  input: c,
})
const REJECTED = { confirmed: false, reason: 'proof_receipt/impact:oracle_disagreement' }

describe('proof-receipt target gate binds the oracle-evaluated mutating probe', () => {
  test(`corpus pin ${PIN_ID}: a trailing own write never becomes the finding route`, () => {
    assert.deepEqual(replayCase(readCase(PIN_ID)), REJECTED)
  })

  test('noisy TP: an unrelated own read after the confirming write still confirms on the write route', () => {
    const seed = readCase(SEED_ID)
    const probe = seed.exchanges.find(x => x.arm === 'probe')!
    const noisy: CorpusCase = {
      ...seed,
      exchanges: [
        ...seed.exchanges,
        {
          ...probe,
          id: 'own_read',
          method: 'GET',
          pathAndQuery: '/api/profile/preferences',
          status: 200,
          body: JSON.stringify({ id: 'pref_member_a', owner: 'member_a', theme: 'dark' }),
        },
      ],
    }
    assert.deepEqual(replayCase(noisy), { confirmed: true, reason: 'confirmed' })
  })

  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_aa_trailing_own_write_route',
  )
  const seeds = loadCorpus(ROOT).filter(
    c => c.side === 'tp' && replayRoute(c) === 'proof_receipt' && replayCase(c).confirmed,
  )

  test('registers both trailing-write variants over confirming proof-receipt corpus TPs', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['own_create', 'own_update'])
    assert.ok(
      seeds.some(c => c.id === SEED_ID),
      `${SEED_ID} no longer confirms`,
    )
  })

  for (const p of points) {
    test(`${p.variant}: every applicable confirming write TP retargeted onto a trailing own write rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c.id, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([id]) => id === SEED_ID),
        `${p.variant} misses the cross-tenant delete TP`,
      )
      for (const [id, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        assert.deepEqual(
          replayCase((mutated as { input: CorpusCase }).input),
          REJECTED,
          `${p.variant} on ${id}`,
        )
      }
    })
  }

  test('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) {
      const r = p.mutate({ kind: 'kis', snapshot: {} })
      assert.equal(r.applied, false)
    }
  })
})
