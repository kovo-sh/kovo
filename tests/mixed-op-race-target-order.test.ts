/**
 * @kernel `mixed_op_race` order coverage alone, on the sealed arms of the recorded rounds pinned for P0
 * kernel-r305-qa-gap-c-race-sm-ec9f4a7db601-p0-2619ccd319: a burst that relates one object to itself is covered only by
 * twins that relate their own object to itself. The rounds of kernel-r305-qa-lane-c-race-f-cdeb9d405f49 sit beside them:
 * a run's own object is a control only when the run provably created it, by the same request with the same answer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { targetOrderUncovered } from '../src/server/kernel/causal/adapters/mixed-op-race-target-order.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { MixedOpRaceCausalRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const PINS = [
  'r305-race-self-reference-710916b89e9a-fp',
  'r305-race-embedded-self-reference-review-fp',
  'r305-race-setup-unproven-mint-a65e5fc173c8-fp',
].flatMap(id => {
  const url = new URL(`parity/corpus/${id}.json`, import.meta.url)
  const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly request: MixedOpRaceCausalRequest
    }[]
  }
  return causalSealerPins
})

function uncovered(pinId: string): boolean {
  const request = PINS.find(p => p.id === pinId)?.request
  assert.ok(request, pinId)
  const graph = buildEvidenceFactGraph({ exchanges: request.ledger })
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const fact = graph.exchangesById.get(id)
    const arm = fact === undefined ? null : p.arm(fact)
    assert.ok(arm, id)
    return arm
  }
  const { burst, sequential } = request.race.invariant
  const reads = [burst, ...sequential].flatMap(r => [r.baseline, r.settled])
  const [first, second, ...rest] = request.racers
  return targetOrderUncovered(p, {
    family: 'mixed_op_race',
    racers: [armOf(first), armOf(second), ...rest.map(armOf)],
    twins: request.twins.map(ids => ids.map(armOf)),
    race: request.race,
    leafArms: reads.flatMap(r => (r.kind === 'unobserved' ? [] : [armOf(r.id)])),
    ledgerWrites: [],
    premises: [],
  })
}

test('FP: a twin on another object does not cover a burst on one object and itself', () => {
  assert.equal(uncovered('race-burst-on-itself-twin-on-another-fp'), true)
})

test('TP: twins that each relate their own object to itself cover that burst', () => {
  assert.equal(uncovered('race-every-run-on-itself-tp'), false)
})

test('FP: nor does it when both runs name the object of the burst by a URI reference', () => {
  assert.equal(uncovered('race-burst-on-uri-of-itself-twin-on-another-fp'), true)
})

test('TP: a URI reference to one third object is a constant of every run', () => {
  assert.equal(uncovered('race-every-run-on-uri-of-one-third-tp'), false)
})

test('FP: objects a run claimed, or whose create differs in its answer or headers, are no control', () => {
  for (const id of [
    'race-every-run-claims-a-shift-fp',
    'race-opening-pool-by-position-fp',
    'race-three-served-plans-fp',
    'race-create-header-capacity-fp',
  ])
    assert.equal(uncovered(id), true, id)
})

test('TP: objects each run created in one collection, with equal headers and answers, are a control', () => {
  assert.equal(uncovered('race-created-in-collection-tp'), false)
})
