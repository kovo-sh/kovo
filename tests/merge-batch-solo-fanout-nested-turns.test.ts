/**
 * Nested landing turns (scripts/lib/merge-batch-solo-fanout.mts `landingTurns`): a landing that bisects inside its
 * own turn (content refusal / landing fault) queues its sub-half landings on that turn's FIFO queue, so two green
 * sub-halves land one after another, the second on the base the first produced — never concurrently on one base.
 * Piggyback eject (scripts/merge-batch.mjs `settleFail`): the lead re-gates alone while its ejected riders fan out
 * solo (`runSoloFanout`); both gate concurrently but every landing takes the batch's one turn (`serialLanding`).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  landingTurns,
  runBinarySplit,
  runSoloFanout,
  serialLanding,
  type SplitOutcome,
} from '../scripts/lib/merge-batch-solo-fanout.mts'
import {
  formatGatePlacementLine,
  planGatePlacement,
  type GatePlacementCandidate,
} from '../scripts/lib/merge-gate-load-placement.mts'

const tick = (ms: number) => new Promise(r => setTimeout(r, ms))

type Half = { readonly names: readonly string[]; readonly base: number }

test('an in-landing bisect lands both green halves one after another, the second on top of the first', async () => {
  const turn = landingTurns()
  let base = 0 // the fake main: bumped by each landing's CAS
  let inFlight = 0
  const landings: { names: readonly string[]; sawBase: number; landedBase: number }[] = []
  /** A landing CAS: re-checks the base it saw at start (a moved base would lose the CAS). */
  const land = async (half: Half) => {
    inFlight++
    assert.equal(inFlight, 1, 'no two landings in flight at once')
    const sawBase = base
    await tick(5) // post-gate checks between the base check and the fast-forward
    assert.equal(base, sawBase, 'the base did not move under an in-flight landing (CAS holds)')
    base++
    landings.push({ names: half.names, sawBase, landedBase: base })
    inFlight--
  }
  const outer = turn(async () => {
    // The outer landing faults and bisects inside its own turn; both halves gate green concurrently.
    await runBinarySplit<string, Half>(['a', 'b', 'c', 'd'], 0, {
      gateHalf: async half => {
        await tick(1)
        return { names: half, base }
      },
      outcome: (): SplitOutcome => 'pass',
      land: res => turn(() => land(res)),
      settleRed: async () => assert.fail('no red half'),
      record: () => undefined,
      say: () => undefined,
    })
  })
  const after = turn(async () => land({ names: ['z'], base }))
  await Promise.all([outer, after])
  assert.deepEqual(
    landings.map(l => l.names),
    [['a', 'b'], ['c', 'd'], ['z']],
    'nested halves land in order inside the outer turn; the next outer turn waits for them',
  )
  assert.equal(
    landings[1]!.sawBase,
    landings[0]!.landedBase,
    'the second half lands on the first half’s new base',
  )
  assert.equal(landings[2]!.sawBase, landings[1]!.landedBase)
})

test('nested turns of a nested turn queue on their own level (no deadlock), rejections stay with their caller', async () => {
  const turn = landingTurns()
  const log: string[] = []
  const job =
    (name: string, ...children: string[]) =>
    async () => {
      log.push(`${name}:start`)
      await tick(2)
      await Promise.all(children.map(c => turn(job(c, ...(c === 'a1' ? ['a1x', 'a1y'] : [])))))
      log.push(`${name}:end`)
    }
  await turn(job('a', 'a1', 'a2'))
  assert.deepEqual(log, [
    'a:start',
    'a1:start',
    'a1x:start',
    'a1x:end',
    'a1y:start',
    'a1y:end',
    'a1:end',
    'a2:start',
    'a2:end',
    'a:end',
  ])
  await turn(async () => {
    await assert.rejects(
      turn(async () => assert.fail('boom')),
      /boom/,
    )
    assert.equal(
      await turn(async () => 7),
      7,
      'a rejected nested turn never blocks its next sibling',
    )
  })
})

// Solo fan-out placement (merge-gate-load-placement `planGatePlacement`): a node is free only when
// (dual-horizon CPU load + cores this plan already reserved on it + the gate being placed) / nproc <= 1. Judging the
// measured load alone made nodes up to ~1.54 load1/core look free and stacked a fan-out gate on every picked node.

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
      assert.equal(
        base,
        gated.baseSha,
        `${gated.group.join('+')}: the CAS lands on the base it gated against`,
      )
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
  assert.deepEqual(
    landings.map(l => l.landedOn).sort(),
    [0, 1],
    'the second landing lands on the first one',
  )
  for (const l of landings)
    assert.equal(l.landedOn, l.gatedOn, `${l.names.join('+')} landed on its gated base`)
  assert.equal(base, 2)
})

const cand = (
  name: string,
  load1: number,
  nproc: number,
  freeRatio = 0.5,
): GatePlacementCandidate => ({
  name,
  local: name === 'local',
  probe: { load1, nproc, pressure: { cpuBusyRatio: 0 } },
  freeRatio,
})

test('a node whose measured load fits but cannot absorb the gate is skipped while another fits', () => {
  // busy: load1 6 on 4 cores -> floor min(6,4)*0.65 = 2.6 cores (0.65/core, "free" by measured load alone);
  // with a 2-core gate 4.6/4 = 1.15 > 1.
  const plan = planGatePlacement([cand('busy', 6, 4), cand('idle', 0, 4)], 2)
  assert.deepEqual(plan.hosts, ['idle'])
  const busy = plan.decisions.find(d => d.name === 'busy')
  assert.equal(busy?.reason, 'skipped_overloaded')
  assert.equal(busy?.loadPerCore, 0.65)
  assert.ok(busy?.withGatePerCore !== null && busy!.withGatePerCore! > 1)
  assert.match(formatGatePlacementLine(busy!), /with_gate=1\.15 reason=skipped_overloaded/)
})

test('slots on one node charge the plan reservation before the next slot is judged', () => {
  // 8 cores idle, 3-core gate: slot 1 -> 3/8, slot 2 -> 6/8, slot 3 -> 9/8 skipped.
  const plan = planGatePlacement([cand('n', 0, 8), cand('n', 0, 8), cand('n', 0, 8)], 3)
  assert.deepEqual(plan.hosts, ['n', 'n'])
  assert.deepEqual(
    plan.decisions.map(d => d.reason),
    ['picked', 'picked', 'skipped_overloaded'],
  )
})

test('when no node can absorb the gate only the least-loaded one is picked (only_option)', () => {
  const plan = planGatePlacement([cand('a', 8, 4), cand('b', 3.5, 4)], 2)
  assert.deepEqual(plan.hosts, ['b'])
  assert.deepEqual(
    plan.decisions.map(d => [d.name, d.reason]),
    [
      ['b', 'only_option'],
      ['a', 'skipped_overloaded'],
    ],
  )
})
