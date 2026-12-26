/**
 * @kernel P0 kernel-r305-fn6-k1-protocol-6a46fedfffe0-p0-99c44acc1c: a `400` followed by a byte-identical settled write was
 * a passing fault, never a state limit, so it is unsettled and lowers no success count. The corpus case replays both
 * sides; Family BL (`clean-twin-mutators-r305-bl-transient-400-refusal.mts`) replays the class over every confirming
 * conservation pin, in the scoped lane the pre-review fuzz check runs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  conservationSeedsOf,
  evaluateConservationSubject,
} from '../scripts/lib/clean-twin-corpus-conservation-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BL_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bl-transient-400-refusal.mts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: { readonly input: unknown }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const FILE = 'r305-econ-400-before-identical-success-ab5efa11fa9b-fp.json'
const CONTROL_FILE = 'r305-econ-control-refusal-before-identical-success-fp.json'
const load = (file: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${file}`, import.meta.url), 'utf8')) as {
    readonly c23Pins: readonly Pin[]
  }
const parsed = load(FILE)
const subRuleOf = (file: string, id: string): string | null => {
  const pin = load(file).c23Pins.find(p => p.id === id)
  assert.ok(pin, id)
  const request = brandWitnessed({
    oracle: 'economic_conservation',
    input: pin.request.input,
  } as never)
  const v = evaluateEconomicConservation(
    (request as unknown as { readonly input: EconomicConservationInput }).input,
  )
  assert.equal(v.confirmed, true, v.reason)
  return v.subRule
}
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_bl_transient_400_refusal',
)

for (const { id, side, request, expected } of [...parsed.c23Pins, ...load(CONTROL_FILE).c23Pins])
  test(`@kernel ${side}: ${id}`, () => {
    const { confirmed, rejectedBy, reason } = evaluateConservationSubject(request.input)
    assert.deepEqual({ confirmed, rejectedBy }, expected, reason)
  })

test('@kernel every Family BL variant applies to each confirming round and rejects as unsettled', () => {
  const seeds = conservationSeedsOf(FILE, parsed)
  assert.equal(seeds.length, 2)
  assert.equal(FAMILY.length, R305_BL_VARIANTS.faultBeforeIdenticalSuccess.length)
  for (const m of FAMILY)
    for (const { fixture, subject } of seeds) {
      const r = m.mutate(subject)
      assert.ok(r.applied, `${m.variant} applies to ${fixture}`)
      assert.deepEqual(evaluateFuzzSubject(r.mutated), {
        confirmed: false,
        rejectedBy: 'async_mutation_unsettled',
      })
    }
})

test('@kernel a subject that is no conservation round is skipped', () => {
  const other = { kind: 'oracle_input', oracle: 'browser_clickjacking', input: {} } as const
  for (const m of FAMILY) assert.equal(m.mutate(other).applied, false)
})

test('@kernel TP twin: a serial 400 or 409 that holds still proves over-admission', () => {
  assert.equal(subRuleOf(FILE, 'state-limit-refuses-every-later-write'), 'over_admission')
  assert.equal(subRuleOf(CONTROL_FILE, 'held-409-refuses-every-later-write'), 'over_admission')
})

test('@kernel TP twin: a passing serial 409 hides no lost update', () => {
  assert.equal(subRuleOf(CONTROL_FILE, 'passing-409-does-not-hide-a-lost-update'), 'lost_update')
})
