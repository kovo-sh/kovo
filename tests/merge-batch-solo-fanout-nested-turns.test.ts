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
