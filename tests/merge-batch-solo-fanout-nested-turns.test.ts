/**
 * Nested landing turns (scripts/lib/merge-batch-solo-fanout.mts `landingTurns`): a landing that bisects inside its
 * own turn (content refusal / landing fault) queues its sub-half landings on that turn's FIFO queue, so two green
 * sub-halves land one after another, the second on the base the first produced — never concurrently on one base.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  landingTurns,
  runBinarySplit,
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
