/**
 * R3-05 closed loop for P0 kernel-r305-dj-zsw-c4-next-f-0191b31a4113-p0-f2e15b92cd: clean-twin mutator Family O
 * (`scripts/lib/clean-twin-mutators-r305-o-flight.mts`) adds a same-origin auth-page navigation member to the served
 * Flight result row of every confirming composite corpus TP whose terminal exchange is a 2xx Flight stream. Each mutant
 * replays through the real composite receipt kernel (`replayCase`) and must reject: a result row carrying an auth-sink
 * navigation member beside other members is ambiguous, never served data. Non-composite subjects skip with a reason.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_o_flight_auth_sink_row',
)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'composite_receipt',
  input: c,
})
const seeds = loadCorpus(ROOT).filter(
  c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
)

/**
 * The gate that refuses a probe answered by a mixed row (it decodes as `error`, never served data): an `idor` terminal
 * loses its victim-setup hop credit first (only a succeeding terminal earns it), any other terminal its impact.
 */
const refusingGate = (c: CorpusCase): string =>
  c.composite?.terminalVulnClass === 'idor'
    ? 'attacker_provenance/-'
    : 'terminal_impact/terminal_impact_unproven'

describe('clean-twin Family O: auth-sink navigation member in a served Flight row', () => {
  it('registers both target-form variants over confirming composite corpus TPs', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['dot_segment', 'root_relative'])
    assert.ok(seeds.length > 0, 'no confirming composite corpus TP')
    for (const c of seeds) assert.equal(replayCase(c).confirmed, true, `${c.id} baseline confirms`)
  })

  for (const p of points) {
    it(`${p.variant}: every applicable composite TP's mixed auth-link twin rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([c]) => c.id === 'nextjs-action-redirect-denial-tp'),
        `${p.variant} misses the Flight auth_bypass TP`,
      )
      for (const [c, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const v = replayCase((mutated as { input: CorpusCase }).input)
        assert.equal(v.confirmed, false, `${p.variant} on ${c.id} confirms`)
        assert.equal(v.reason, refusingGate(c), `${p.variant} on ${c.id}`)
      }
    })
  }

  it('skips a subject that is not a composite corpus case, with a reason', () => {
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
        { kind: 'kis', snapshot: {} },
      ] as const) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})
