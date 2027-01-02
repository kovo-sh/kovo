/**
 * The statement journal of a private copy, from the lab that makes the copy to the proof round that reads it (<5s, no Docker).
 *
 * Real: the fork router, the launch that binds the journal, the hand-over (`runForkUniverseBinding`), the prove host and the
 * kernel. Scripted: the container engine, the app, and the log text each copy's database server writes
 * (`helpers/booted-fork-lab.ts`). The app answers every search alike, so only a statement log can confirm a round.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { AccountedFork } from '../src/server/orchestration/run-fork-prewarm.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { bootedForkLab } from './helpers/booted-fork-lab.ts'

const SEARCHES = `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
  for (const [role, q] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
    await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q } }))`
/** `kovo.fork` keeps the round on its copy even when the live lab has a journal. */
const ON_A_COPY = `await kovo.fork(async () => { ${SEARCHES} })`

type LabOptions = NonNullable<Parameters<typeof bootedForkLab>[1]>

async function prove(t: TestContext, options: LabOptions, script: string) {
  const lab = await bootedForkLab(t, options)
  const out = await lab.host.runProofScript({
    ...{ oracle: 'query_differential', mode: 'sqli_boolean', script, timeoutMs: 4_000 },
  })
  assert.ok(lab.forks.length >= 1, 'the round ran on a copy')
  assert.deepEqual(lab.liveHops, [], 'no request reached the live target')
  const count = (name: string) => lab.count(`coding_prove.${name}`)
  return { out, count }
}

test('an app that puts the input into its SQL is confirmed from the log of the copy', async t => {
  const { out, count } = await prove(t, { app: 'interpolated' }, SEARCHES)
  assert.equal(count('query_diff.statement_probe_unjournaled'), 0)
  assert.ok(count('query_diff.statement_probe_sent') >= 1)
  assert.ok(count('sensors.statement_journal.read') >= 1)
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

test('its clean twin, which binds the input, is refused after the same log was read', async t => {
  const { out, count } = await prove(t, { app: 'parameterized' }, SEARCHES)
  assert.ok(count('sensors.statement_journal.read') >= 1)
  assert.equal(out.confirmed, false, JSON.stringify(out))
})

test('the live journal shows the input and the log of the copy does not: nothing confirms', async t => {
  const options = { app: 'parameterized', liveJournal: 'shows_input' } as const
  const { out, count } = await prove(t, options, ON_A_COPY)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.ok(count('sensors.statement_journal.read') >= 1, 'the log of the copy was read')
})

test('a copy without a journal says why, and the live journal does not stand in for it', async t => {
  const options: LabOptions = {
    liveJournal: 'shows_input',
    swap: () => ({
      statementJournal: { kind: 'unavailable', reason: 'fork_has_no_cloned_server' },
    }),
  }
  const { out, count } = await prove(t, options, ON_A_COPY)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(count('query_diff.statement_probe_sent'), 0)
  assert.ok(count('sensors.statement_journal.absent.fork_has_no_cloned_server') >= 1)
})

test('a copy whose log the engine cannot read leaves the round unconfirmed, and running', async t => {
  const { out, count } = await prove(t, { logs: 'unreadable', sensorFaults: 'injected' }, SEARCHES)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'false_arm_not_differs')
  assert.equal(count('sensors.statement_journal.read'), 0)
  assert.ok(count('sensors.statement_journal.unavailable') >= 1)
})

/** The type check alone judges these: a lab fork with a field nobody gave a place does not fit the hand-over. */
type GrownFork = LaunchedForkUniverse & { readonly newSensor: 'bound' }
const fits = (fork: LaunchedForkUniverse): AccountedFork<LaunchedForkUniverse> => fork
// @ts-expect-error `newSensor` is neither handed over nor named as lab-only
const forgets = (fork: GrownFork): AccountedFork<GrownFork> => fork
void [fits, forgets]
