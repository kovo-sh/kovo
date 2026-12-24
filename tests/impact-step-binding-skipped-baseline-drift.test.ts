// @kernel
/**
 * P0 kernel-r305-recall-373d5e056-30f17c44f35d-p0-f4a9c48843: the one-reader readback baseline pick
 * (`readbackPairInOrder`) may prefer an older pre-probe read negotiating the readback's own `Accept` only when every
 * later same-reader pre-probe read it skips served that baseline's exact view. A skipped read that already shows the
 * readback's state (unrecorded drift) keeps the latest pick, so the W2 veto (`sameReadbackNegotiation`) still rejects a
 * no-op cross-tenant PATCH whose readback the wire already showed before the probe.
 *
 * Pins: the rejecting corpus case `r305-readback-skipped-drift-a51932b468b7-fp` (every same-CWE sibling through
 * `evaluateTerminalOracle` and `verifyReceipt`), the clean-twin mutator family `r305_am_skipped_baseline_drift`
 * (every confirming proof-receipt write TP it applies to must reject), and a noisy TP beside the same boundary (a
 * skipped read serving the older baseline's exact body still lets the negotiation-matching baseline confirm).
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
import { R305_AM_DRIFT_ID } from '../scripts/lib/clean-twin-mutators-r305-am-skipped-baseline-drift.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import {
  lateralFalseConfirms,
  loadCorpusFiles,
  type CorpusFile,
} from './helpers/lateral-same-cwe-sweep.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-readback-skipped-drift-a51932b468b7-fp'
const SEED_ID = 'c10-tp-tenancy-classic-missing-guard-write'
const readCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: PROOF_RECEIPT_ORACLE,
  input: c,
})
const pinFile = (): CorpusFile => {
  const c = loadCorpusFiles().find(f => f.id === PIN_ID)
  assert.ok(c, `corpus case ${PIN_ID} exists`)
  return c
}

describe('readback baseline pick never skips a drifted later pre-probe read', () => {
  test(`corpus pin ${PIN_ID}: no same-CWE sibling confirms a readback the wire already showed`, () => {
    const { totalPermutations, falseConfirms } = lateralFalseConfirms([pinFile()])
    assert.ok(totalPermutations > 0, 'the case relabels into same-CWE siblings')
    assert.deepEqual(falseConfirms, [])
    assert.equal(replayCase(readCase(PIN_ID)).confirmed, false)
  })

  test('noisy TP: a skipped later read serving the older baseline body still confirms', () => {
    const c = pinFile()
    const before = c.exchanges.find(ex => ex.id === 'before')
    assert.ok(before, 'the pin records a before-read')
    const noisy: CorpusFile = {
      ...c,
      exchanges: c.exchanges.map(ex =>
        ex.id === 'before_wildcard' ? { ...ex, body: before.body } : ex,
      ),
    }
    const { falseConfirms } = lateralFalseConfirms([noisy])
    assert.ok(falseConfirms.length > 0, 'the negotiation-matching baseline binds the readback')
  })

  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_am_skipped_baseline_drift',
  )
  const seeds = loadCorpus(ROOT).filter(
    c => c.side === 'tp' && replayRoute(c) === 'proof_receipt' && replayCase(c).confirmed,
  )

  test('registers both drift variants over confirming proof-receipt corpus TPs', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['vendor_media_type', 'wildcard'])
    assert.ok(
      seeds.some(c => c.id === SEED_ID),
      `${SEED_ID} no longer confirms`,
    )
  })

  for (const p of points) {
    test(`${p.variant}: every applicable confirming write TP with a skipped drifted baseline rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c.id, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([id]) => id === SEED_ID),
        `${p.variant} misses the cross-tenant write TP`,
      )
      for (const [id, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const input = (mutated as { input: CorpusCase }).input
        assert.ok(input.exchanges.some(x => x.id === R305_AM_DRIFT_ID))
        assert.equal(replayCase(input).confirmed, false, `${p.variant} on ${id}`)
      }
    })
  }

  test('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
  })
})
