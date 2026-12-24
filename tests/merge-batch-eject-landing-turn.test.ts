/**
 * Piggyback eject (scripts/merge-batch.mjs `settleFail`): the lead re-gates alone while its ejected riders fan out
 * solo (`runSoloFanout`). Both gate concurrently, but every landing takes the batch's one landing turn
 * (scripts/lib/merge-batch-solo-fanout.mts `serialLanding`): when the lead's and a rider's gates finish together, the
 * two landings never overlap and each CAS lands on the base it gated against (a moved base re-gates inside the turn).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { runSoloFanout, serialLanding } from '../scripts/lib/merge-batch-solo-fanout.mts'

const tick = (ms: number) => new Promise(r => setTimeout(r, ms))

type Res = { group: readonly string[]; pass: boolean; baseSha: number }

test('an ejected rider and its lead whose gates finish together land one at a time, each on its gated base', async () => {
  let base = 0 // the fake main: bumped by each landing's fast-forward CAS
  let inFlight = 0
  let maxInFlight = 0
  let gatesInFlight = 0
  let maxGatesInFlight = 0
  const landings: { names: readonly string[]; gatedOn: number; landedOn: number }[] = []
  const landed = new Set<string>()
  const gate = async (group: readonly string[]): Promise<Res> => {
    gatesInFlight++
    maxGatesInFlight = Math.max(maxGatesInFlight, gatesInFlight)
    const baseSha = base
    await tick(10) // both gates finish together
    gatesInFlight--
    return { group, pass: true, baseSha }
  }
  /** merge-batch land(): a moved base re-gates on the current base, then post-gate checks, then the CAS. */
  const landNow = async (res: Res) => {
    inFlight++
    maxInFlight = Math.max(maxInFlight, inFlight)
    try {
      const gated = res.baseSha === base ? res : await gate(res.group)
      await tick(5) // post-gate checks between the base check and the fast-forward
      assert.equal(base, gated.baseSha, `${gated.group.join('+')}: the CAS lands on the base it gated against`)
      base++
      landings.push({ names: gated.group, gatedOn: gated.baseSha, landedOn: base - 1 })
      for (const n of gated.group) landed.add(n)
    } finally {
      inFlight--
    }
  }
  const land = serialLanding(landNow)
  const lead = async () => {
    const res = await gate(['lead'])
    if (res.pass) await land(res)
  }
  const riders = () =>
    runSoloFanout(['rider'], {
      hosts: async () => ['worker-1'],
      local: () => 'disabled',
      fanout: () => {},
      landed: () => {},
      gateOne: m => gate([m]),
      roll: async passers => {
        for (const p of passers) await land(p)
      },
      isLanded: r => r.group.every(n => landed.has(n)),
      settle: async () => assert.fail('no rider fails'),
      now: Date.now,
      say: () => {},
    })
  await Promise.all([lead(), riders()])
  assert.equal(maxGatesInFlight, 2, 'the lead and rider gates still overlap')
  assert.equal(maxInFlight, 1, 'the two landings never overlap')
  assert.deepEqual(landings.map(l => l.landedOn).sort(), [0, 1], 'the second landing lands on the first one')
  for (const l of landings) assert.equal(l.landedOn, l.gatedOn, `${l.names.join('+')} landed on its gated base`)
  assert.equal(base, 2)
})
