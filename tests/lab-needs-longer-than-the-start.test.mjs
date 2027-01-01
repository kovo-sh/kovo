/**
 * The time of a start runs out while a service of the lab is still starting (`stillStarting` in
 * `packages/cli/src/lab-boot-diagnostics.mjs`). The lab file is fine and the containers go on, so Kovo names the service, how long it
 * waited and the command that goes on with it. It blames the lab file as before when a container failed or restarts again and again.
 *
 * Fake engine only: no Docker, no network. `lab-needs-longer-than-the-start-docker.test.ts` runs it on a real one.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { bringLabUp, diagnoseFailedUp } from '../packages/cli/src/lab-up-failure.mjs'
import { labBootFixes, labData } from '../packages/cli/src/setup-job-report.mjs'
import { bootedLab, DB, needs, NET, WAITED_ON, WEB } from './helpers/one-time-lab.mjs'

const PROJECT = 'kovo-lab-app-a'
const SINCE = '2026-12-28T10:00:00.5Z'
const EARLIER = '2026-12-28T09:00:00Z'
const NOW = '2026-12-28T10:00:05Z'
const NEVER = '0001-01-01T00:00:00Z'
const WAITED_MS = 345_000
const TIME_OVER = 'timeout waiting for dependencies'
const BLAMES_THE_FILE = /^The lab did not start.*Fix \.kovo\/lab\.compose\.yml using the log tails/

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const STARTING = { State: 'running', Health: 'starting' }
const HEALTHY = { State: 'running', Health: 'healthy' }
const WAITS = { State: 'created' }
const DONE = { State: 'exited', ExitCode: 0, end: NOW }
const COMPLETES = 'service_completed_successfully'
const once = { labels: { 'sh.kovo.one-shot': 'once' } }

/** Services of the lab file, each with how its container is when the start ends (null: it has none). */
const lab = containers => ({
  services: Object.fromEntries(Object.keys(containers).map(name => [name, { image: 'app-a' }])),
  containers,
})
const SLOW_DB = lab({ db: STARTING, web: WAITS })

/**
 * One start that takes `took` ms and ends with `said`, and what Kovo makes of it. `end`: when a container last stopped, `restarts`: how
 * often its restart policy started it again.
 */
async function start(t, given, options = {}) {
  const { services, containers } = given
  const {
    attempt = 'boot',
    said = TIME_OVER,
    took = WAITED_MS,
    override = {},
    before = [],
  } = options
  const home = mkdtempSync(join(tmpdir(), 'kovo-needs-longer-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  let now = 1_000
  const rows = Object.entries(containers)
    .filter(([, row]) => row !== null)
    .map(([Service, row]) => ({
      Service,
      ID: `id-${Service}`,
      Health: '',
      ExitCode: 0,
      end: NEVER,
      restarts: 0,
      ...row,
    }))
  const compose = async args => {
    if (args.includes('ps')) return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    if (args.includes('logs')) return ok(`${args.at(-1)}: its own log\n`)
    if (args.includes('--no-start') && options.createFails) {
      now += took
      return { code: 1, stdout: '', stderr: `${said}\n`, refused: { kind: 'none', port: null } }
    }
    if (!args.includes('--wait')) return { ...ok(), refused: { kind: 'none', port: null } }
    now += took
    return { code: 1, stdout: '', stderr: `${said}\n`, refused: { kind: 'none', port: null } }
  }
  const docker = async args => {
    const cmd = args.join(' ')
    const lines = line =>
      ok(
        rows
          .filter(r => !cmd.includes(' id-') || args.includes(r.ID))
          .map(line)
          .join('\n'),
      )
    if (args[0] === 'ps') return lines(r => r.ID)
    if (cmd.includes('.RestartCount'))
      return options.silent ? { ...ok(), code: 1 } : lines(r => `${r.Service} ${r.restarts}`)
    if (cmd.includes('.State.StartedAt'))
      return lines(r => [r.Service, r.State, r.ExitCode, NOW, r.end].join(' '))
    if (cmd.includes('.State.OOMKilled'))
      return lines(r => [r.ID, r.Service, 'false', r.ExitCode, r.end].join(' '))
    if (cmd.includes('.State.Error')) return lines(r => [r.ID, r.Service, r.end, '""'].join(' '))
    return ok()
  }
  const engine = { kovoProject: 'kovo', docker, compose }
  const model = { services }
  const added = JSON.stringify({ services: override })
  const marks = before.map(([service, finishedAt]) => ({
    ...{ id: `id-${service}`, service, finishedAt },
    ...{ oomKilled: false, exitCode: '0' },
  }))
  const boot = { project: PROJECT, before: { kind: 'known', rows: marks }, since: SINCE }
  const started = await bringLabUp(
    { now: () => now, sleep: async () => {} },
    {
      ...{
        attempt,
        engine,
        boot,
        lab: compose,
        override: added,
        model,
        recreate: false,
        seeded: new Set(),
      },
      ...{
        deadline: 301_000,
        place: { root: home, hostRoot: home, platform: 'linux', copied: false },
      },
    },
  )
  assert.equal(started.kind, 'failed')
  const { kind: _kind, ...failure } = started
  const ctx = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }
  return diagnoseFailedUp(ctx, engine, {
    ...{
      attempt,
      home,
      repo: home,
      shown: '.kovo/lab.compose.yml',
      model,
      override: added,
      lab: compose,
      ...failure,
      boot,
    },
    ...{
      secrets: { lab: [], clerk: [], clerkFrom: '' },
      signIn: { kind: 'off' },
      supabase: { kind: 'off' },
    },
  })
}

const goesOn = result => {
  assert.equal(result.fixBy, 'kovo', result.hint)
  assert.match(result.hint, /this is not a mistake in the lab file/)
  assert.doesNotMatch(result.hint, /Fix /)
  assert.equal(result.known, true, 'no advice about old volumes beside it')
  assert.deepEqual(
    labBootFixes({ kind: 'failed', ...result }).map(fix => fix.command),
    ['kovo lab boot --json'],
  )
}
const blamesTheFile = (result, why) => {
  assert.equal(result.fixBy, 'compose_file', `${why}: ${result.hint}`)
  assert.match(result.hint, BLAMES_THE_FILE, why)
  assert.deepEqual(result.fixes, [])
}

for (const attempt of /** @type {const} */ (['boot', 'restart']))
  test(`${attempt}: one service that is still starting is named, with how long Kovo waited`, async t => {
    const result = await start(t, SLOW_DB, { attempt })
    goesOn(result)
    assert.match(
      result.hint,
      /Kovo waited 5 min 45 s for db, and its health check has not passed yet\. No service failed/,
    )
    assert.match(result.hint, /db goes on starting\. Run `kovo lab boot --json` now/)
    assert.doesNotMatch(result.hint, /one-shot/)
    assert.deepEqual(labData({ kind: 'failed', ...result, blockedHosts: [] }).health.services, [
      { name: 'db', healthy: false },
      { name: 'web', healthy: false },
    ])
  })

test('two of them are both named', async t => {
  const result = await start(t, lab({ search: STARTING, db: STARTING, cache: HEALTHY, web: WAITS }))
  goesOn(result)
  assert.match(result.hint, /for db, search, and their health checks have not passed yet/)
  assert.match(result.hint, /db, search go on starting/)
})

test('the time counts as over by the words of Compose, or by the deadline of the start', async t => {
  goesOn(await start(t, SLOW_DB, { said: 'application not healthy after 5m0s', took: 10_000 }))
  const late = await start(t, SLOW_DB, { said: `container ${PROJECT}-seed-1 exited (0)` })
  goesOn(late)
  assert.match(
    late.hint,
    /Docker Compose ended with "container kovo-lab-app-a-seed-1 exited \(0\)"\./,
  )
  const early = await start(t, SLOW_DB, { said: 'no space left on device', took: 10_000 })
  blamesTheFile(early, 'Compose gave up for another reason, long before the time was over')
})

test('a container that failed, or that has none, beside one that is starting: the answer stays', async t => {
  const COUNTED = { State: 'running', end: NOW, restarts: 4 }
  for (const [why, web] of [
    ['it exited', { State: 'exited', ExitCode: 1, end: NOW }],
    ['it exited 0 and is no one-shot', DONE],
    ['it waits for its next start', { State: 'restarting', ExitCode: 1, end: NOW }],
    ['it restarts in a loop and runs at this moment', COUNTED],
    [
      'the same with a health check, which starts anew each time',
      { ...COUNTED, Health: 'starting' },
    ],
    ['it has no container', null],
  ])
    blamesTheFile(await start(t, lab({ db: STARTING, web })), why)
  const loops = await start(t, lab({ db: STARTING, web: COUNTED }))
  assert.match(loops.hint, / web keeps ending, and Docker starts it again each time\. Fix /)
  const unhealthy = await start(
    t,
    lab({ db: STARTING, web: { State: 'running', Health: 'unhealthy' } }),
  )
  assert.equal(unhealthy.fixBy, 'compose_file')
  assert.match(unhealthy.hint, /did not become healthy/)
  blamesTheFile(
    await start(t, lab({ db: { ...STARTING, end: NOW, restarts: 4 } })),
    'the only one restarts in a loop',
  )
  blamesTheFile(
    await start(t, SLOW_DB, { silent: true }),
    'the engine does not say how often it restarted',
  )
})

test('a container that could not be created is why, also when the time is over by then', async t => {
  const given = lab({ db: STARTING, web: WAITS, worker: WAITS })
  const volumes = [{ type: 'volume', source: 'files', target: '/files' }]
  for (const name of ['web', 'worker']) given.services[name].volumes = volumes
  const said = 'no space left on device'
  blamesTheFile(await start(t, given, { said, createFails: true }), 'the creation failed')
})

test('nothing is starting any more: the answer stays', async t => {
  blamesTheFile(await start(t, lab({ db: HEALTHY, web: WAITS })), 'no service to wait for')
})

test('what an earlier start left stopped has not failed in this one', async t => {
  const old = { State: 'exited', ExitCode: 1, end: EARLIER }
  goesOn(await start(t, lab({ db: STARTING, web: old }), { before: [['web', EARLIER]] }))
  // Kovo stopped it after it had looked, and before this start began.
  const stopped = { State: 'exited', ExitCode: 143, end: '2026-12-28T10:00:00.1Z' }
  goesOn(await start(t, lab({ db: STARTING, web: stopped }), { before: [['web', NEVER]] }))
  // Its restarts are of an earlier start; in this one it runs.
  goesOn(
    await start(t, lab({ db: STARTING, web: { State: 'running', end: EARLIER, restarts: 4 } })),
  )
})

for (const attempt of /** @type {const} */ (['boot', 'restart']))
  test(`${attempt}: a seed that finished in this start runs again, and the label prevents that`, async t => {
    const seeded = seed => {
      const { services, containers } = lab({
        db: HEALTHY,
        seed: DONE,
        search: STARTING,
        web: WAITS,
      })
      const depends_on = { seed: { condition: COMPLETES } }
      return {
        services: {
          ...services,
          seed: { image: 'app-a', ...seed },
          web: { image: 'app-a', depends_on },
        },
        containers,
      }
    }
    const again =
      /seed finished in this start and runs again with the next boot; the label `sh\.kovo\.one-shot: 'once'` prevents that\.$/
    const plain = await start(t, seeded({}), { attempt })
    goesOn(plain)
    assert.match(plain.hint, again)
    const labelled = await start(t, seeded(once), { attempt })
    goesOn(labelled)
    assert.doesNotMatch(labelled.hint, /finished|one-shot/)
  })

test('a one-shot of an earlier start, and one that only Kovo adds, are not told as seeds that run again', async t => {
  const { services, containers } = lab({
    search: STARTING,
    seed: { ...DONE, end: EARLIER },
    web: WAITS,
  })
  const web = { image: 'app-a', depends_on: { seed: { condition: COMPLETES } } }
  const result = await start(
    t,
    { services: { ...services, web }, containers: { ...containers, 'own-step': DONE } },
    {
      before: [['seed', EARLIER]],
      override: { web: { depends_on: { 'own-step': { condition: COMPLETES } } }, 'own-step': {} },
    },
  )
  goesOn(result)
  assert.doesNotMatch(result.hint, /finished/)
})

test('a whole boot and a whole restore say it, and the same command brings the lab up', async t => {
  const search = { image: 'search', ...NET }
  const web = {
    ...WEB,
    depends_on: {
      ...needs('seed', COMPLETES).depends_on,
      ...needs('search', 'service_healthy').depends_on,
    },
  }
  const { state, boot, restore, reboot } = await bootedLab(t, { ...WAITED_ON, db: DB, search, web })
  for (const again of [boot, restore]) {
    reboot()
    state.slow = ['search']
    const result = await again()
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    goesOn({ ...result, known: true })
    assert.match(result.hint, /Kovo waited 5 min \d s for search/)
    state.slow = []
    assert.equal((await boot()).kind, 'ready')
  }
})
