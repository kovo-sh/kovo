/**
 * Visits every state of every state machine we have, with every event, and holds the laws of `helpers/interlock-walks/` against
 * all of it. A new machine fails here until it has laws of its own. A law that breaks prints the events that lead there.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Lab, lab, On } from './helpers/interlock-lab.ts'
import { filesWithMachine } from './helpers/interlock-tables.ts'
import type { AnyOf } from '../src/server/interlock/machine.ts'
import { commonLaws, everyState, plain, walk } from './helpers/walk-machine.ts'

// After `interlock-tables.ts`, which has to see every machine being made.
const { storage } = await import('./helpers/interlock-walks/storage.ts')
const { scripts } = await import('./helpers/interlock-walks/scripts.ts')
const { labs } = await import('./helpers/interlock-walks/lab.ts')
const { scan } = await import('./helpers/interlock-walks/scan.ts')
const { swarm } = await import('./helpers/interlock-walks/swarm.ts')
const machines = [...storage, ...scripts, ...labs, ...scan, ...swarm]

for (const { file, check } of machines)
  test(`the laws of ${file} hold in every state it can reach`, async t => {
    const { states, events, steps, laws, broken } = await check()
    t.diagnostic(`${states} states, ${events} events, ${steps} steps, ${laws.length} laws`)
    assert.equal(broken.length, 0, `\n${broken.join('\n\n')}`)
  })

test('every machine of the program has laws here', () => {
  const listed = new Set(machines.map(({ file }) => file))
  const forgotten = filesWithMachine().filter(file => !listed.has(file))
  assert.deepEqual(forgotten, [], `no laws for the machine in ${forgotten.join(', ')}`)
})

const table = { states: Lab, events: On, machine: lab }
const starts = [Lab.Idle({ last: 'NeverStarted' })] as const
const events = { Start: plain, Stop: plain, Removed: plain }

test('a walk finds every state, also those that only a restart leads to, by the shortest way', async () => {
  const { places, steps } = await walk(table, { starts, events })
  assert.deepEqual(
    places.map(({ state, path }) => [state, path.map(e => e.kind)]),
    [
      [Lab.Idle({ last: 'NeverStarted' }), []],
      [Lab.Booting(), ['Start']],
      [Lab.Stopping({ last: 'Asked' }), ['Start', 'Stop']],
      [Lab.Stopping({ last: 'Restarted' }), ['Start', 'restarted']],
      [Lab.Idle({ last: 'Asked' }), ['Start', 'Stop', 'Removed']],
      [Lab.Idle({ last: 'Restarted' }), ['Start', 'restarted', 'Removed']],
    ],
  )
  assert.equal(steps.length, 6 * 3 + 1)
})

test('a broken law prints the shortest events that lead there', async () => {
  const walked = await walk(table, { starts, events })
  const law = everyState<Lab, AnyOf<typeof On>>('No lab ever stops', s => s.kind !== 'Stopping')
  assert.equal(
    law.broken(walked),
    "start at Idle { last: 'NeverStarted' }\n  -> Start\n  -> Stop\n  gives Stopping { last: 'Asked' }",
  )
  const broken = commonLaws(table, { Booting: ['Start'] }).filter(l => l.broken(walked))
  assert.deepEqual(
    broken.map(l => l.says),
    [
      'An end is left only by the events named for it',
      'Every event named for an end does leave it',
    ],
  )
})

test('an event without a sample does not compile, and fails by name', async () => {
  const { Removed: _, ...some } = events
  // @ts-expect-error `Removed` has no sample
  await assert.rejects(walk(table, { starts, events: some }), /No sample for the event Removed/)
  const none = { ...events, Stop: [] }
  // @ts-expect-error `Stop` has an empty list of samples
  await assert.rejects(walk(table, { starts, events: none }), /No sample for the event Stop/)
})
