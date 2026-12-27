/**
 * @kernel R3-05 rule 8 closed loop for P0s kernel-r305-p1-recall-2b1ea4-bfd704cef03f-p0-155bff5bf4, -p0-880f8980de and
 * -p0-6042264c77, and pmr-52610b7f0733: on an API that answers `{}` to a refused and to a served write, a record that a
 * read or an earlier hop moved was credited to the ignored terminal. Clean-twin Family BS rebuilds that wire from every
 * confirming owner-planted write; the same wire with a real write between alike owner reads still confirms.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { loadCorpus, replayCase, replayRoute } from '../scripts/lib/tp-invariance-replay.mts'
import type { CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const caseOf = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const WRITE = caseOf('aks-w1d-part2-composite-owner-planted-write-tp')
const PINS = [
  ...['unsent-member', 'sent-value', 'own-effect'].map(
    n => `r305-uniform-body-write-${n}-bfd58718f62e-fp`,
  ),
  'r305-uniform-body-write-attempt-log-b5a5fb9fe092-fp',
  'r305-uniform-body-write-list-read-b5a5fb9fe092-fp',
  'r305-uniform-body-write-nested-record-94e647ce07f2-fp',
  'r305-uniform-body-write-list-window-94e647ce07f2-fp',
]
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_bs_uniform_body_write',
)
const DENIAL_BODY = /^terminal_impact\/terminal_impact_unproven$/

type Ex = CorpusCase['exchanges'][number]
/** The owner-planted write on the uniform API, its owner reading the record twice before it. */
function uniformWrite(
  more: (i: number) => Record<string, unknown> = () => ({}),
  page: (record: Record<string, unknown>) => Record<string, unknown> = record => record,
): CorpusCase {
  const byId = (id: string): Ex => WRITE.exchanges.find(e => e.id === id)!
  const [created, readback] = [byId('hop1_ex'), byId('hop2_rb')]
  const showing = (e: Ex, i: number): string =>
    JSON.stringify(page({ ...(JSON.parse(String(e.body)) as Record<string, unknown>), ...more(i) }))
  const reads = [0, 1].map(i => ({ ...readback, id: `pre_${i}`, body: showing(created, i) }))
  const exchanges = WRITE.exchanges.flatMap(e => {
    if (e.id === 'hop2_ctl') return [{ ...e, body: '{}' }]
    if (e.id === 'hop2_prb') return [...reads, { ...e, body: '{}' }]
    return e === readback ? [{ ...e, body: showing(e, 2) }] : [e]
  })
  return { ...WRITE, exchanges }
}

describe('clean-twin Family BS: a terminal that wrote nothing on an API that answers {} to every write', () => {
  test('@kernel rejects the P0 corpus pins by the denial-body rule', () => {
    for (const id of PINS) {
      const v = replayCase(caseOf(id))
      assert.equal(v.confirmed, false, id)
      assert.match(v.reason, DENIAL_BODY, id)
    }
  })

  const seeds = corpus.filter(
    c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
  )
  assert.equal(points.length, 11)
  for (const p of points)
    test(`@kernel ${p.name} (${p.variant}): every applicable chain rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
        return r.applied && r.mutated.kind === 'oracle_input'
          ? [[c.id, r.mutated.input as CorpusCase] as const]
          : []
      })
      assert.ok(mutants.length >= 1, 'the family applies')
      for (const [id, m] of mutants) assert.equal(replayCase(m).confirmed, false, id)
      const v = replayCase(mutants.find(([id]) => id === WRITE.id)![1])
      assert.match(v.reason, DENIAL_BODY)
    })

  test('TP twin: the write between two alike owner reads and a readback confirms', () => {
    const v = replayCase(uniformWrite())
    assert.equal(v.confirmed, true, v.reason)
  })

  test('TP twin: a clock that runs on in every answer is no other state', () => {
    const v = replayCase(uniformWrite(i => ({ updated_at: `2026-01-01T00:0${i}:00Z` })))
    assert.equal(v.confirmed, true, v.reason)
  })

  test('TP twin: another object beside the record keeps its own member', () => {
    const other = { id: 'beleg_9a1c2f', inhalt: 'Vorlage' }
    const v = replayCase(uniformWrite(undefined, beleg => ({ beleg, vorlage: other })))
    assert.equal(v.confirmed, true, v.reason)
  })

  test('TP twin: the record inside an envelope confirms', () => {
    const v = replayCase(uniformWrite(undefined, data => ({ data })))
    assert.equal(v.confirmed, true, v.reason)
  })
})
