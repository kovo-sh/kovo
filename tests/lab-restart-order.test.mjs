/**
 * The start order of a lab (`packages/cli/src/lab-up-failure.mjs`), on a stubbed engine that plays Docker Compose in time:
 * `up --no-deps` keeps the waits among the services it starts and drops the ones on services left out, a database takes a
 * while to answer, and an app that starts before it answers exits. So a restart that leaves finished one-time containers out
 * comes back only when whoever waited for them waits for what they waited for. No Docker, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { currentOverride } from '../packages/cli/src/lab-egress.mjs'
import { LAB_UP_ARGS } from '../packages/cli/src/lab-engine.mjs'
import { handedOnWaits, ONE_SHOT_LABEL } from '../packages/cli/src/lab-oneshot.mjs'
import { diagnoseSupabaseStart, withLabSupabase } from '../packages/cli/src/lab-supabase.mjs'
import { bringLabUp } from '../packages/cli/src/lab-up-failure.mjs'
import { labBootFixes } from '../packages/cli/src/setup-job-report.mjs'
import { block, lab as repoLab, ORIGIN, override } from './helpers/lab-supabase-repo.mjs'

/** The install the update advice is for. */
const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }

const PROJECT = 'kovo-lab-app-a'
const NEVER = '0001-01-01T00:00:00Z'
const on = (...waits) => ({
  depends_on: Object.fromEntries(
    waits.map(([name, condition]) => [name, { condition: `service_${condition}`, required: true }]),
  ),
})
const DONE = 'completed_successfully'
/** A database that answers 8 seconds after its start. */
const DB = { healthyAfter: 8 }
/** A one-time container: ends with exit 0 after `runs` seconds, or at once with 1 when a service in `calls` is not up. */
const job = (...waits) => ({ runs: 1, calls: ['db'], ...on(...waits) })
const app = (...waits) => ({ healthyAfter: 1, calls: ['db'], ...on(...waits) })

/** The reported lab: Auth waits for the database only through the roles. */
const REPORTED = { db: DB, roles: job(['db', 'healthy']), auth: app(['roles', DONE]) }

/** A lab of `services` on the stubbed engine. Times are seconds; `ups` holds what each `up` was asked and what it started. */
function world(services) {
  const model = { name: PROJECT, services }
  const rows = new Map()
  const it = { model, rows, ups: [], giveUpOn: null, now: 0 }
  const stamp = at =>
    at === null ? NEVER : new Date(Date.UTC(2026, 0, 1) + at * 1000).toISOString()

  /** One `compose up`: works out when each selected service starts, then what that made of it. */
  const up = (args, waitsOf) => {
    const at = args.indexOf('--no-deps')
    const names = at === -1 ? Object.keys(services) : args.slice(at + 1)
    const started = []
    it.ups.push({ args, started })
    const begun = it.now
    let problem = null
    const settled = new Map()
    /** Runs `name` after its waits; `ready`: when each condition on it holds. */
    const start = name => {
      if (settled.has(name)) return settled.get(name)
      const spec = services[name]
      const old = rows.get(name)
      if (old?.state === 'running') {
        const was = { service_started: begun, service_healthy: begun }
        settled.set(name, was)
        return was
      }
      let when = begun
      for (const [target, { condition }] of Object.entries(waitsOf(name))) {
        if (!names.includes(target)) continue
        const ready = start(target)[condition]
        if (ready === undefined) {
          rows.set(name, old ?? { state: 'created', code: 0, from: null, to: null, error: '' })
          settled.set(name, {})
          return {}
        }
        when = Math.max(when, ready)
      }
      if (it.giveUpOn === name) {
        it.giveUpOn = null
        // As Docker leaves it: `created` when nothing in it ever ran, else `exited`.
        const never = { state: 'created', from: null, to: null }
        const last = old === undefined || old.from === null ? never : { ...old, state: 'exited' }
        rows.set(name, { ...last, code: 128, error: 'Canceled: context canceled' })
        problem = 'context canceled'
        settled.set(name, {})
        return {}
      }
      started.push(name)
      const answers = (spec.calls ?? []).every(target => {
        const row = rows.get(target)
        return row?.state === 'running' && when >= row.from + (services[target].healthyAfter ?? 0)
      })
      const end = answers ? spec.runs : 0
      if (end === undefined) {
        rows.set(name, { state: 'running', code: 0, from: when, to: old?.to ?? null, error: '' })
        const healthy = when + (spec.healthyAfter ?? 0)
        it.now = Math.max(it.now, healthy)
        settled.set(name, { service_started: when, service_healthy: healthy })
        return settled.get(name)
      }
      const code = answers ? 0 : 1
      rows.set(name, { state: 'exited', code, from: when, to: when + end, error: '' })
      it.now = Math.max(it.now, when + end)
      const waited = names.some(other => waitsOf(other)[name]?.condition === `service_${DONE}`)
      if (code !== 0 || !waited) problem = `container ${PROJECT}-${name}-1 exited (${code})`
      const ready = code === 0 ? { [`service_${DONE}`]: when + end } : {}
      settled.set(name, { service_started: when, ...ready })
      return settled.get(name)
    }
    for (const name of names) start(name)
    it.now += 1
    return problem === null
      ? { code: 0, stdout: '', stderr: '' }
      : { code: 1, stdout: '', stderr: problem }
  }
  const lab = async (args, options) => {
    if (args[0] === 'ps') {
      const line = ([Service, { state, code }]) => {
        const Health = state === 'running' && services[Service].healthyAfter ? 'healthy' : ''
        return JSON.stringify({ Service, State: state, ExitCode: code, Health })
      }
      return { code: 0, stdout: [...rows].map(line).join('\n'), stderr: '' }
    }
    const added = JSON.parse(options.input.toString()).services
    // Compose merges `depends_on` by service.
    const waitsOf = name => ({ ...services[name].depends_on, ...added[name]?.depends_on })
    return up(args.slice(args.indexOf('up')), waitsOf)
  }
  const docker = async args => {
    const format = args[args.indexOf('--format') + 1]
    if (args[0] === 'ps') return { code: 0, stdout: [...rows.keys()].join('\n'), stderr: '' }
    assert.equal(args[0], 'inspect')
    // Every database keeps its data in the volume its image declares.
    const Mounts = [{ Type: 'volume', RW: true, Destination: '/data' }]
    if (format.includes('.Mounts')) {
      const mounted = [...rows.keys()].map(name => JSON.stringify([name, stamp(0), name, Mounts]))
      return { code: 0, stdout: mounted.join('\n'), stderr: '' }
    }
    const line = ([name, { state, code, from, to, error }]) =>
      format.includes('.State.StartedAt')
        ? [name, state, code, stamp(from), stamp(to)].join(' ')
        : [name, name, stamp(to), JSON.stringify(error)].join(' ')
    return { code: 0, stdout: [...rows].map(line).join('\n'), stderr: '' }
  }
  it.up = (attempt, more = {}) => {
    it.ups = []
    const before = [...rows].map(([id, { to }]) => ({ id, service: id, finishedAt: stamp(to) }))
    return bringLabUp(
      { now: () => 0 },
      {
        attempt,
        engine: { kovoProject: 'kovo', docker, compose: lab },
        boot: { project: PROJECT, before: { kind: 'known', rows: before } },
        lab,
        override: '{"services":{}}',
        deadline: 300_000,
        model,
        recreate: false,
        seeded: new Set(),
        place: { root: '/app-a', hostRoot: '/app-a' },
        ...more,
      },
    )
  }
  /** The computer restarts. */
  it.reboot = () => {
    it.now += 100
    for (const [name, row] of rows)
      if (row.state === 'running')
        rows.set(name, { ...row, state: 'exited', code: 137, to: it.now })
    it.now += 100
  }
  it.started = () => it.ups.flatMap(call => call.started)
  return it
}

/** Boots `services`, then restarts the computer `times` times and expects the lab back. */
async function survives(services, expected, times = 3) {
  const it = world(services)
  assert.equal((await it.up('boot')).kind, 'up')
  for (let i = 0; i < times; i++) {
    it.reboot()
    assert.deepEqual(
      await it.up('restart'),
      { kind: 'up', refilled: false, doubts: [] },
      JSON.stringify([...it.rows]),
    )
    assert.deepEqual(it.started(), expected)
  }
  return it
}

test('Auth, which waited for the database only through finished roles, waits for the database on every restart', async () => {
  const it = await survives(REPORTED, ['db', 'auth'])
  assert.deepEqual(
    it.ups.map(call => call.args),
    [[...LAB_UP_ARGS, '--no-deps', 'auth', 'db']],
  )
  assert.ok(it.rows.get('auth').from >= it.rows.get('db').from + DB.healthyAfter)
})

test('the wait is handed on through two finished steps in a row, and along every branch', async () => {
  await survives(
    {
      db: DB,
      cache: { healthyAfter: 12 },
      migrate: job(['db', 'healthy'], ['cache', 'healthy']),
      seed: job(['migrate', DONE]),
      web: { ...app(['seed', DONE]), calls: ['db', 'cache'] },
      worker: { ...app(['web', 'started'], ['seed', DONE]), calls: ['cache'] },
    },
    ['cache', 'db', 'web', 'worker'],
  )
})

test('of two conditions on one service the one that asks for more holds, and an optional step stays optional', () => {
  const services = {
    db: {},
    queue: {},
    seed: on(['db', 'healthy'], ['queue', 'started']),
    web: on(['seed', DONE], ['db', 'started'], ['queue', 'healthy']),
    worker: { depends_on: { seed: { condition: `service_${DONE}`, required: false } } },
    plain: on(['db', 'started']),
  }
  const healthy = required => ({ condition: 'service_healthy', required })
  const waits = handedOnWaits({ services }, new Set(['db', 'queue', 'web', 'worker', 'plain']))
  assert.deepEqual(waits, {
    web: { db: healthy(true), queue: healthy(true) },
    worker: { db: healthy(false), queue: { condition: 'service_started', required: false } },
  })
  assert.deepEqual(handedOnWaits({ services }, new Set(Object.keys(services))), {})
})

test("the lab's own Supabase keeps its order without its finished one-time containers", t => {
  const boot = repoLab(t, block())
  const { text, supabase } = override(boot)
  const model = { services: { web: { image: 'app-a' } }, networks: {} }
  const where = { origin: ORIGIN, inRepo: path => path }
  const full = withLabSupabase('{"services":{}}', model, supabase, where).model
  const oneTime = ['roles', 'migrate', 'bootstrap', 'seed', 'buckets'].map(
    name => `supabase-${name}`,
  )
  const starting = new Set(Object.keys(full.services).filter(name => !oneTime.includes(name)))
  const waits = handedOnWaits(full, starting)
  const healthy = { condition: 'service_healthy', required: true }
  assert.deepEqual(waits['supabase-auth'], { 'supabase-db': healthy })
  assert.deepEqual(waits['supabase-storage'], { 'supabase-db': healthy })
  assert.deepEqual(waits['supabase-rest'], {
    'supabase-auth': healthy,
    'supabase-storage': healthy,
  })
  // The recorded override has YAML tags: adding the waits changes nothing else in it.
  const revised = currentOverride(text, services => {
    services['supabase-auth'].depends_on['supabase-db'] = healthy
  })
  assert.ok(text.includes('!override ['))
  assert.equal(revised.replace(`,"supabase-db":${JSON.stringify(healthy)}`, ''), text)
})

test('a seed that has to run again starts after the database, and the app after the seed', async () => {
  const services = {
    db: { ...DB, tmpfs: ['/data'] },
    trust: { runs: 1 },
    migrate: job(['db', 'healthy']),
    seed: job(['migrate', DONE]),
    web: app(['seed', DONE], ['trust', DONE]),
  }
  const it = world(services)
  assert.equal((await it.up('boot')).kind, 'up')
  it.reboot()
  assert.deepEqual(await it.up('restart'), { kind: 'up', refilled: true, doubts: [] })
  const { db, migrate, seed, web } = Object.fromEntries(it.rows)
  assert.ok(
    migrate.from >= db.from + DB.healthyAfter && seed.from >= migrate.to && web.from >= seed.to,
  )

  // An unfinished seed runs again too, in order, around the finished migration.
  const kept = world({ ...services, db: DB })
  assert.equal((await kept.up('boot')).kind, 'up')
  kept.reboot()
  kept.rows.set('seed', { ...kept.rows.get('seed'), code: 137 })
  assert.deepEqual(await kept.up('restart'), { kind: 'up', refilled: false, doubts: [] })
  assert.deepEqual(kept.started(), ['db', 'seed', 'web'])
  assert.ok(kept.rows.get('seed').from >= kept.rows.get('db').from + DB.healthyAfter)
})

/** `extra` ends with exit 0 and nobody waits for it, so `up --wait` reports a failure. */
const WITH_EXTRA = {
  ...REPORTED,
  buckets: job(['auth', 'healthy']),
  extra: { runs: 1, labels: { [ONE_SHOT_LABEL]: 'true' }, ...on(['auth', 'healthy']) },
  web: app(['buckets', DONE]),
}

test('a one-time container whose start Docker gave up on has not run: the start goes on with it, in order', async () => {
  for (const reboots of [0, 1]) {
    const it = world(WITH_EXTRA)
    if (reboots > 0) {
      assert.equal((await it.up('boot')).kind, 'up')
      it.reboot()
    }
    it.giveUpOn = 'buckets'
    const booted = await it.up('boot')
    assert.equal(booted.kind, 'up', JSON.stringify([...it.rows]))
    assert.equal(it.started().filter(name => name === 'buckets').length, 1)
    assert.equal(it.started().filter(name => name === 'roles').length, 1, 'what is done stays done')
    assert.ok(it.rows.get('web').from >= it.rows.get('buckets').to)
    assert.ok(!it.ups[1].args.includes('roles') && it.ups[1].args.includes('buckets'))
  }
})

test('on a second boot, what an aborted start never reached runs, although it once exited 0', async () => {
  const it = world({ ...WITH_EXTRA, late: job(['buckets', DONE]), web: app(['late', DONE]) })
  assert.equal((await it.up('boot')).kind, 'up')
  it.reboot()
  const lastRun = it.rows.get('late').to
  it.giveUpOn = 'buckets'
  assert.equal((await it.up('boot')).kind, 'up')
  assert.ok(it.rows.get('late').from > lastRun)
  assert.ok(it.rows.get('web').from >= it.rows.get('late').to)
})

test('the call after a failed wait keeps the order, and ends when nothing more gets done', async () => {
  const it = world(WITH_EXTRA)
  it.giveUpOn = 'auth'
  // Auth was never started, so the second call starts it: after the database, which only the roles waited for.
  assert.equal((await it.up('boot')).kind, 'up', JSON.stringify([...it.rows]))
  assert.ok(it.rows.get('auth').from >= it.rows.get('db').from + DB.healthyAfter)

  const stuck = world({ ...REPORTED, web: { healthyAfter: 1, ...on(['auth', 'healthy']) } })
  const failing = await stuck.up('boot', {
    lab: async args => {
      if (args[0] !== 'ps') {
        stuck.ups.push(args)
        return { code: 1, stdout: '', stderr: `call ${stuck.ups.length}` }
      }
      const rows = ['db', 'auth', 'web'].map(Service => ({
        Service,
        State: 'running',
        ExitCode: 0,
      }))
      rows.push({ Service: 'roles', State: 'exited', ExitCode: 0 })
      return { code: 0, stdout: JSON.stringify(rows), stderr: '' }
    },
  })
  assert.deepEqual([failing.kind, failing.up.stderr, stuck.ups.length], ['failed', 'call 2', 2])
})

test('a one-time container that itself fails still ends the start at once', async () => {
  const it = world({ ...REPORTED, roles: { ...REPORTED.roles, calls: ['nothing'] } })
  assert.equal((await it.up('boot')).kind, 'failed')
  assert.equal(it.ups.length, 1)
})

test('a lab without one-time services makes the same single call as before', async () => {
  const it = world({ db: DB, web: app(['db', 'healthy']) })
  await it.up('boot')
  assert.deepEqual(
    it.ups.map(call => call.args),
    [[...LAB_UP_ARGS, '--remove-orphans']],
  )
  it.reboot()
  await it.up('restart')
  assert.deepEqual(
    it.ups.map(call => call.args),
    [[...LAB_UP_ARGS]],
  )
  // A failure asks Docker nothing about one-time containers.
  const crash = world({ web: { calls: ['nothing'] } })
  const docker = async () => assert.fail('no question to Docker')
  assert.equal((await crash.up('boot', { engine: { docker } })).kind, 'failed')
  assert.equal(crash.ups.length, 1)
})

const state = (service, code, health = '') => ({
  service,
  state: code === null ? 'running' : 'exited',
  exitCode: code,
  health,
})
const diagnose = (states, tail = []) =>
  diagnoseSupabaseStart(
    INSTALL,
    states,
    async () => tail,
    () => ({ skipped: [], realtime: [] }),
  )

test('no message names a setting the container did not complain about', async () => {
  for (const name of ['buckets', 'bootstrap', 'seed', 'migrate'])
    for (const [code, tail] of [
      [128, ['kovo error: from an earlier run']],
      [1, ['fetch failed']],
    ]) {
      const why = await diagnose([state(`supabase-${name}`, code)], tail)
      assert.equal(why.fixBy, 'kovo', name)
      assert.doesNotMatch(why.hint, /lab\.json|`supabase\.|earlier run/, name)
    }
  const seed = await diagnose([state('supabase-seed', 3)], ['kovo error: the seed failed'])
  assert.equal(seed.fixBy, 'compose_file')
  assert.doesNotMatch(seed.hint, /lab\.json/, 'the default seed file is named nowhere there')
  const bucket = await diagnose(
    [state('supabase-buckets', 1)],
    ['kovo error: POST /bucket answered 400'],
  )
  assert.match(bucket.hint, /`supabase\.storage\.buckets`: POST \/bucket/)
  // The one that failed is blamed, not the one that never got to run because of it.
  const both = await diagnose([
    state('supabase-buckets', 128),
    state('supabase-rest', null, 'unhealthy'),
  ])
  assert.equal(both.service, 'supabase-rest')
})

test('a Supabase that does not come back sends the user to `kovo lab boot --json`, never to setup', async () => {
  const why = await diagnose([state('supabase-auth', 1)], ['lookup supabase-db: no such host'])
  assert.match(why.hint, /Run `kovo lab boot --json`/)
  assert.doesNotMatch(why.hint, /kovo setup/)
  const commands = labBootFixes({ kind: 'failed', stage: 'start', ...why }).map(fix => fix.command)
  assert.deepEqual(commands, ['kovo lab boot --json'])
})
