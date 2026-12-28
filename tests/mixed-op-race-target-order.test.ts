/**
 * @kernel `mixed_op_race` order coverage alone, on the sealed arms of the recorded rounds pinned for P0
 * kernel-r305-qa-gap-c-race-sm-ec9f4a7db601-p0-2619ccd319: a burst that relates one object to itself is covered only by
 * twins that relate their own object to itself.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { targetOrderUncovered } from '../src/server/kernel/causal/adapters/mixed-op-race-target-order.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { MixedOpRaceCausalRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const CORPUS = 'parity/corpus/r305-race-self-reference-710916b89e9a-fp.json'
const { causalSealerPins } = JSON.parse(readFileSync(new URL(CORPUS, import.meta.url), 'utf8')) as {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly request: MixedOpRaceCausalRequest
  }[]
}

function uncovered(pinId: string): boolean {
  const request = causalSealerPins.find(p => p.id === pinId)?.request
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
