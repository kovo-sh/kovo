/**
 * Restarting a lab that has one-time containers (a seed, a migration). Docker Compose 5.6 was seen to do two things when
 * `up --wait` runs on a stopped lab: it starts every finished one-time container again, and it exits 1 when one nobody
 * waits on exits 0. So a restart starts only what has not finished, and shares the boot's decision on whether `up` worked.
 * A seed whose data was in memory does run again when the service holding it was started after the seed finished: that start
 * emptied it, also when Docker started the service by itself (a `restart:` policy) and it runs by now.
 * The fake engine keeps container states and times and copies that behaviour. No Docker, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { LAB_UP_ARGS } from '../packages/cli/src/lab-engine.mjs'
import {
  bootedLab,
  DB,
  LABELLED,
  needs,
  NET,
  WAITED_ON,
  WEB,
} from './helpers/one-time-lab.mjs'

for (const [what, services] of [
  ['the app waits for', WAITED_ON],
  ['nobody waits for', LABELLED],
])
  test(`a lab whose finished seed ${what} restarts as healthy, and the seed does not run twice`, async t => {
    const { state, reboot, restore } = await bootedLab(t, services)
    assert.equal(state.runs.filter(name => name === 'seed').length, 1, 'the boot ran it once')
    for (let restart = 0; restart < 2; restart++) {
      reboot()
      const result = await restore()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.deepEqual(state.runs, ['db', 'web'])
      assert.ok(result.services.length === 3 && result.services.every(s => s.healthy))
    }
  })

for (const [what, services] of [
  ['the app waits for', WAITED_ON],
  ['nobody waits for', LABELLED],
])
  test(`a seed ${what} that had not finished runs again, and its failure is reported`, async t => {
    const { state, reboot, restore } = await bootedLab(t, services)
    for (const seedExits of [3, 0]) {
      reboot()
      state.rows.set('seed', { State: 'exited', ExitCode: 137 })
      state.seedExits = seedExits
      const result = await restore()
      assert.equal(state.runs.filter(name => name === 'seed').length, 1)
      if (seedExits === 0) {
        assert.equal(result.kind, 'ready', JSON.stringify(result))
        continue
      }
      assert.equal(result.kind, 'failed')
      assert.equal(result.stage, 'start')
      assert.equal(result.fixBy, 'compose_file')
      assert.match(result.hint, /exited \(3\)/)
      const seed = result.services.find(s => s.name === 'seed')
      assert.equal(seed.healthy, false)
      assert.deepEqual(seed.logTail, ['seed: its own log'])
    }
  })

test('a labelled seed that fails only after the app answers still fails the restart', async t => {
  const { state, reboot, restore } = await bootedLab(t, LABELLED)
  reboot()
  state.rows.set('seed', { State: 'exited', ExitCode: 137 })
  Object.assign(state, { slowSeed: true, seedExits: 4 })
  const result = await restore()
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.match(result.hint, /^seed exited \(4\)/)
  assert.deepEqual(result.services, [
    { name: 'seed', healthy: false, logTail: ['seed: its own log'] },
  ])
})

test('a lab without one-time containers restarts with the same single `compose up` as before', async t => {
  const { state, reboot, restore } = await bootedLab(t, {
    db: DB,
    web: { ...WEB, ...needs('db', 'service_healthy') },
  })
  reboot()
  assert.equal((await restore()).kind, 'ready')
  assert.deepEqual(state.ups, [[...LAB_UP_ARGS]])
})

test('a finished seed never hides another service that could not start', async t => {
  const { state, model, restore } = await bootedLab(t, WAITED_ON)
  // The lab still runs (only its port was gone) and the lab file now has a service whose image does not exist.
  model.services.tool = { image: 'missing', ...NET }
  state.refuses = 'tool'
  const result = await restore()
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.match(result.hint, /No such image: tool/)
})

test('when the container states cannot be read, the restart fails instead of risking a second seed run', async t => {
  const { state, reboot, restore } = await bootedLab(t, WAITED_ON)
  reboot()
  state.psFails = true
  const result = await restore()
  assert.equal(result.kind, 'failed')
  assert.match(result.hint, /ps broke/)
  assert.deepEqual(state.ups, [])
})

/** `services` with `extra` on the database. */
const withDb = (services, extra) => ({ ...services, db: { ...DB, ...extra } })
const refills = result => result.warnings.filter(w => w.code === 'lab_data_refilled')

for (const [what, services] of [
  ['a `tmpfs`', withDb(WAITED_ON, { tmpfs: ['/data:size=64m'] })],
  ['a volume of type tmpfs', withDb(WAITED_ON, { volumes: [{ type: 'tmpfs', target: '/data' }] })],
  ['a `tmpfs`, with a seed nobody waits for', withDb(LABELLED, { tmpfs: ['/tmp', '/data'] })],
])
  test(`a database in ${what} is filled again after the containers stopped, and the result says so`, async t => {
    const { state, reboot, restore } = await bootedLab(t, services)
    for (let restart = 0; restart < 2; restart++) {
      reboot()
      const result = await restore()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.deepEqual([...state.runs].sort(), ['db', 'seed', 'web'])
      assert.deepEqual(
        state.ups[0],
        [...LAB_UP_ARGS],
        'compose starts everything in dependency order',
      )
      assert.equal(refills(result).length, 1)
      assert.match(refills(result)[0].message, /seed ran again/)
    }
  })

for (const [what, extra] of [
  [
    'only scratch folders in memory',
    { tmpfs: ['/tmp', '/var/tmp:size=1m', '/run/postgresql', '/var/run/'] },
  ],
  [
    'its data in a named volume',
    { volumes: [{ type: 'volume', source: 'data', target: '/data' }] },
  ],
])
  test(`a database with ${what} is not seeded again after a restart`, async t => {
    const { state, reboot, restore } = await bootedLab(t, withDb(WAITED_ON, extra))
    reboot()
    const result = await restore()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.deepEqual(state.runs, ['db', 'web'])
    assert.deepEqual([state.removed, refills(result)], [[], []])
  })

test('memory only the seed itself uses does not run it again', async t => {
  const seed = { ...WAITED_ON.seed, tmpfs: ['/work'] }
  const { state, reboot, restore } = await bootedLab(t, { ...WAITED_ON, seed })
  reboot()
  assert.equal((await restore()).kind, 'ready')
  assert.deepEqual(state.runs, ['db', 'web'])
})

test('restoring a lab that still runs with data in memory runs nothing', async t => {
  const { state, restore } = await bootedLab(t, withDb(WAITED_ON, { tmpfs: ['/data'] }))
  state.runs = []
  const result = await restore()
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual([state.runs, state.removed, refills(result)], [[], [], []])
})

test('when a restart fails after the emptied database started, the next one still fills it', async t => {
  const { state, reboot, restarted, restore } = await bootedLab(
    t,
    withDb(WAITED_ON, { tmpfs: ['/data'] }),
  )
  reboot()
  state.refuses = 'web'
  assert.equal((await restore()).kind, 'failed')
  restarted('db')
  Object.assign(state, { refuses: null })
  assert.equal((await restore()).kind, 'ready')
  assert.deepEqual(state.runs, ['seed', 'web'])
})

for (const [what, services, names] of [
  ['the app waits for', WAITED_ON, ['db', 'web']],
  ['nobody waits for', LABELLED, ['db', 'web']],
  ['the app waits for, when only the database was restarted', WAITED_ON, ['db']],
])
  test(`a database in memory that Docker started again by itself gets the seed ${what}`, async t => {
    const lab = await bootedLab(t, withDb(services, { tmpfs: ['/data'] }))
    assert.equal((await lab.live()).kind, 'live')
    for (let restart = 0; restart < 2; restart++) {
      lab.restarted(...names)
      const down = await lab.live()
      assert.equal(down.kind, 'down', 'the app answers, but its data is gone')
      assert.match(down.reason, /emptied the data/)
      const result = await lab.restore()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.deepEqual(lab.state.runs, ['seed'], 'what runs is left running')
      assert.equal(refills(result).length, 1)
      assert.equal((await lab.live()).kind, 'live', 'filled once, not on every look')
    }
  })

test('a service that keeps nothing in memory may be started again without a seed run', async t => {
  const lab = await bootedLab(t, withDb(WAITED_ON, { tmpfs: ['/data'] }))
  lab.restarted('web')
  assert.equal((await lab.live()).kind, 'live')
  const result = await lab.restore()
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual([lab.state.runs, refills(result)], [[], []])
})

test('an app that waits for the seed starts after it, so its own memory asks for no seed run', async t => {
  const web = { ...WAITED_ON.web, tmpfs: ['/app/cache'] }
  const lab = await bootedLab(t, { ...WAITED_ON, web })
  assert.equal((await lab.live()).kind, 'live')
  for (const again of [() => lab.restarted('web'), lab.reboot]) {
    again()
    const result = await lab.restore()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.ok(!lab.state.runs.includes('seed'))
    assert.deepEqual(refills(result), [])
  }
})

test('when the times cannot be read, a restart fails instead of guessing whether the data is there', async t => {
  const lab = await bootedLab(t, withDb(WAITED_ON, { tmpfs: ['/data'] }))
  lab.reboot()
  lab.state.inspectFails = true
  const result = await lab.restore()
  assert.equal(result.kind, 'failed')
  assert.match(result.hint, /inspect broke/)
  assert.deepEqual(lab.state.ups, [])
})
