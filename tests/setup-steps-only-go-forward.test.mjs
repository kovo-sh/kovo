// The steps of `kovo setup` a person sees only go forward: work of an earlier step that is done again is told under the running one.
import assert from 'node:assert/strict'
import test from 'node:test'
import { JOB_STARTING } from '../packages/cli/src/background-job.mjs'
import { shownSteps } from '../packages/cli/src/setup-shown-steps.mjs'
import { SETUP_STEPS } from '../packages/cli/src/setup-state.mjs'
import { stepNumber } from '../packages/cli/src/setup-windows.mjs'

/** @param {string[]} open the steps setup has not passed */
function recorded(open) {
  const seen = []
  const steps = shownSteps({
    lines: {
      begin: ({ head }) => seen.push(`begin ${head}`),
      progress: label => seen.push(label),
      hasJob: () => {},
      end: how => seen.push(how),
    },
    headOf: step => stepNumber(SETUP_STEPS, step),
    keyTitle: () => 'Saving the OpenRouter key you typed',
    plainLine: head => head,
    isOpen: step => open.includes(step),
    now: () => 0,
  })
  const job = label => steps.job({ progress: { label, step: 1, total: 3 }, startedAt: 0 })
  return { steps, seen, job }
}

test('an earlier step under a later one is told in its line, and ends without a check mark of its own', () => {
  const { steps, seen, job } = recorded(['lab_boot', 'ready'])
  steps.show('start')
  steps.over('start')
  assert.equal(steps.show('lab_boot'), true)
  steps.job({ progress: JOB_STARTING, startedAt: 0 })
  job('building web')
  assert.equal(steps.show('start'), true)
  steps.job({ progress: JOB_STARTING, startedAt: 0 })
  job('starting the Kovo server')
  assert.equal(steps.show('start'), false, 'the same news is told once')
  steps.over('start')
  job('waiting for the app')
  steps.over('lab_boot')
  assert.deepEqual(seen, [
    'begin [3/7]',
    'done',
    'begin [6/7]',
    'building web',
    null,
    'Starting Kovo again',
    'Starting Kovo again: starting the Kovo server',
    null,
    'waiting for the app',
    'done',
  ])
})

test('a passed step that runs again while none is open is told under the next open step', () => {
  for (const [open, next] of [
    [['app', 'lab_boot', 'ready'], '[5/7]'],
    [[], '[7/7]'],
  ]) {
    const { steps, seen } = recorded(open)
    steps.show('start')
    steps.over('start')
    steps.show('start')
    steps.show('runtime')
    assert.deepEqual(seen, [
      'begin [3/7]',
      'done',
      `begin ${next}`,
      null,
      'Preparing the sandbox again',
    ])
  }
})

test('a key that is saved late is told under the running step', () => {
  const { steps, seen } = recorded([])
  steps.show('ready')
  steps.show('model_key')
  steps.over('model_key')
  steps.end('done')
  assert.deepEqual(seen, ['begin [7/7]', 'Saving the OpenRouter key you typed', null, 'done'])
})
