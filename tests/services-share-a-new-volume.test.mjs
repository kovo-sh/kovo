/**
 * Services that share a new volume (`packages/cli/src/lab-shared-volumes.mjs`, `bringLabUp`), on a stubbed engine: Docker fills an
 * empty volume while it creates a container, Compose creates what does not depend on each other side by side, and two that fill
 * one volume collide with the error Docker 26.1 gives. No Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labCompose } from '../packages/cli/src/lab-repo-config.mjs'
import { bringLabUp, diagnoseFailedUp } from '../packages/cli/src/lab-up-failure.mjs'

const PROJECT = 'kovo-lab-app-a'
const VOLUME = `${PROJECT}_nodemods`
const FOLDER = `/var/lib/docker/volumes/${VOLUME}/_data`
const MKDIR = `failed to mkdir ${FOLDER}/pg: mkdir ${FOLDER}/pg: file exists`
const SYMLINK = `failed to create symlink: ${FOLDER}/.bin/x: symlink ../x ${FOLDER}/.bin/x: file exists`
const mounts = (...sources) => ({
  volumes: sources.map(source => ({ type: 'volume', source, target: `/app/${source}` })),
})
const after = (...names) => ({
  depends_on: Object.fromEntries(
    names.map(name => [name, { condition: 'service_started', required: true }]),
  ),
})
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = stderr => ({ code: 1, stdout: '', stderr })

/** A lab of `services`; `env`: its `.kovo/.env`. `collisions`: how many full starts collide whatever Kovo does. */
function world(t, services, { env = '', collisions = 0, error = MKDIR } = {}) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-shared-volume-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', '.env'), env)
  const sources = Object.values(services).flatMap(s => (s.volumes ?? []).map(v => v.source))
  const volumes = Object.fromEntries(sources.map(s => [s, { name: `${PROJECT}_${s}` }]))
  const model = { name: PROJECT, services, volumes }
  const it = { repo, model, containers: new Map(), filled: new Set(), ups: [], docker: [], now: 0 }
  it.collisions = collisions
  /** How often Docker still says that a volume is in use, as while it fills it for a container that Compose gave up on. */
  it.busy = 0
  const volumesOf = name => (services[name].volumes ?? []).map(v => `${PROJECT}_${v.source}`)
  const needs = (name, other) =>
    Object.keys(services[name].depends_on ?? {}).some(n => n === other || needs(n, other))

  const up = args => {
    const at = args.indexOf('--no-deps')
    const names = at === -1 ? Object.keys(services) : args.slice(at + 1)
    const starts = !args.includes('--no-start')
    const made = names.filter(name => !it.containers.has(name))
    it.ups.push({ starts, names, made })
    const sideBySide = (a, b) => a !== b && !needs(a, b) && !needs(b, a)
    const fills = (a, b) => volumesOf(a).some(v => !it.filled.has(v) && volumesOf(b).includes(v))
    const met = made.filter(a => made.some(b => sideBySide(a, b) && fills(a, b)))
    const create = name => {
      it.containers.set(name, { state: 'created' })
      for (const volume of volumesOf(name)) it.filled.add(volume)
    }
    if (starts && it.collisions > 0) {
      it.collisions--
      if (met.length === 0) met.push(names.filter(name => volumesOf(name).length > 0).at(-1))
    }
    if (met.length > 0) {
      const refused = met.at(-1)
      for (const name of made) if (name !== refused) create(name)
      it.containers.delete(refused)
      const said = `Error response from daemon: ${error}`
      const events = made.map(name => ` Container ${PROJECT}-${name}-1 Creating `)
      return bad([...events, ` Container ${PROJECT}-${refused}-1 ${said} `, said].join('\n'))
    }
    for (const name of made) create(name)
    if (starts) for (const name of names) it.containers.set(name, { state: 'running' })
    return ok()
  }
  const docker = async args => {
    const line = args.join(' ')
    it.docker.push(line)
    if (args[0] === 'ps' && line.includes('volume=')) {
      const asked = args.filter(a => a.startsWith('volume=')).map(a => a.slice('volume='.length))
      const rows = [...it.containers].filter(([name]) =>
        volumesOf(name).some(v => asked.includes(v)),
      )
      const row = ([name, { state }]) =>
        line.includes('.Mounts') ? volumesOf(name).join(',') : `${name} ${state}`
      return ok(rows.map(row).join('\n'))
    }
    if (args[0] === 'rm') for (const id of args.slice(2)) it.containers.delete(id)
    if (args[0] === 'volume' && args[1] === 'rm') {
      const users = [...it.containers.keys()].filter(name => volumesOf(name).includes(args[2]))
      if (users.length > 0 || it.busy-- > 0) return bad(`remove ${args[2]}: volume is in use`)
      it.filled.delete(args[2])
    }
    return ok()
  }
  const compose = async args => {
    if (args.includes('up')) return up(args.slice(args.indexOf('up')))
    if (!args.includes('ps')) return ok()
    const row = ([Service, { state }]) =>
      JSON.stringify({ Service, State: state, ExitCode: 0, Health: '' })
    return ok([...it.containers].map(row).join('\n'))
  }
  const engine = { kovoProject: 'kovo', docker, compose }
  const lab = labCompose(engine, { repo, project: PROJECT, args: ['-p', PROJECT], env: {} })
  const boot = { project: PROJECT, before: { kind: 'known', rows: [] }, since: null }
  const clock = { now: () => it.now, sleep: async ms => void (it.now += ms) }
  it.start = (attempt = 'boot', more = {}) => {
    const input = { attempt, engine, boot, lab, override: '{"services":{}}', model }
    const place = { root: repo, hostRoot: repo }
    const rest = { deadline: 300_000, recreate: false, seeded: new Set(), place, ...more }
    return bringLabUp(clock, { ...input, ...rest })
  }
  it.why = (started, attempt = 'boot') =>
    diagnoseFailedUp(
      { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) },
      engine,
      {
        ...{ attempt, home: repo, repo, shown: '.kovo/lab.compose.yml', model, boot, lab },
        ...{
          override: '{"services":{}}',
          up: started.up,
          saved: started.saved,
          waitedMs: started.waitedMs,
          signIn: { kind: 'off' },
        },
        ...{ secrets: { lab: [], clerk: [], clerkFrom: '' }, supabase: { kind: 'off' } },
      },
    )
  it.ahead = () => it.ups.filter(call => !call.starts).map(call => call.names)
  return it
}
const UP = { kind: 'up', refilled: false, doubts: [] }

test('two or four services on one new volume are not created at the same moment', async t => {
  for (const names of [
    ['web', 'worker'],
    ['cron', 'mailer', 'web', 'worker'],
  ]) {
    const services = Object.fromEntries(names.map(name => [name, mounts('nodemods')]))
    for (const attempt of ['boot', 'restart']) {
      const it = world(t, services)
      assert.deepEqual(await it.start(attempt), UP)
      assert.deepEqual(
        it.ahead(),
        names.slice(0, -1).map(name => [name]),
      )
      assert.equal(it.ups.length, names.length)
      assert.ok([...it.containers.values()].every(({ state }) => state === 'running'))
    }
  }
})

test('a start whose volume a container mounts already creates nothing ahead', async t => {
  const it = world(t, { web: mounts('nodemods'), worker: mounts('nodemods') })
  assert.equal((await it.start()).kind, 'up')
  for (const [attempt, recreate] of [
    ['boot', false],
    ['restart', false],
    ['boot', true],
  ]) {
    for (const name of it.containers.keys()) it.containers.set(name, { state: 'exited' })
    it.ups = []
    it.docker = []
    assert.equal((await it.start(attempt, { recreate })).kind, 'up')
    assert.equal(it.ups.length, 1)
    assert.equal(it.docker.filter(line => line.includes('volume')).length, 1)
  }
})

test('a lab without a shared volume that Docker fills is started as before, with no question more', async t => {
  const nocopy = { volumes: [{ ...mounts('data').volumes[0], volume: { nocopy: true } }] }
  const it = world(t, {
    ...{ web: mounts('uploads'), db: mounts('pg'), a: nocopy, b: nocopy },
    // Kovo's certificates: no image has files there.
    ...{ 'kovo-trust': mounts('kovo-trust'), c: mounts('kovo-trust') },
  })
  it.filled.add(`${PROJECT}_data`).add(`${PROJECT}_kovo-trust`)
  assert.equal((await it.start()).kind, 'up')
  assert.equal(it.ups.length, 1)
  assert.deepEqual(
    it.docker.filter(line => line.includes('volume')),
    [],
  )
})

test('a container made ahead comes with what it depends on, but not with a seed that is done', async t => {
  const it = world(t, {
    ...{ db: {}, seed: { ...after('db'), ...mounts('pg') } },
    beside: { ...mounts('nodemods', 'cache'), network_mode: 'service:web', ...after('web') },
    web: { ...mounts('nodemods'), ...after('seed') },
    worker: mounts('nodemods', 'cache'),
  })
  assert.equal((await it.start('boot', { seeded: new Set(['seed']) })).kind, 'up')
  assert.deepEqual(it.ahead(), [
    ['db', 'web'],
    ['db', 'web', 'beside'],
  ])
  assert.ok(!it.containers.has('seed'))
})

test('after a collision Kovo empties the volume once Docker is done with it, and starts once more', async t => {
  for (const error of [MKDIR, SYMLINK]) {
    // Words of a value are in the path as well: `data`, `docker`.
    const env = 'DATABASE_URL=postgres://docker:zqplum7@db:5432/data\n'
    const services = { web: mounts('nodemods'), worker: mounts('nodemods'), db: {} }
    const it = world(t, services, { env, error, collisions: 1 })
    it.busy = 3
    assert.deepEqual(await it.start(), UP)
    const starts = it.ups.filter(call => call.starts)
    assert.equal(starts.length, 2)
    assert.ok(it.docker.includes('rm --volumes web'), it.docker.join('\n'))
    assert.ok(!it.docker.some(line => line.startsWith('rm') && line.includes('db')))
    assert.equal(it.docker.filter(line => line === `volume rm ${VOLUME}`).length, 4)
    assert.deepEqual(it.ahead(), [['web'], ['web']])
  }
})

test('a second collision is told as a fault of Docker that passes, not as one of the lab file', async t => {
  for (const [attempt, retry] of [
    ['boot', 'then retry'],
    ['restart', 'then run `kovo lab boot --json`'],
  ]) {
    const services = { web: mounts('nodemods'), worker: mounts('nodemods') }
    const it = world(t, services, { collisions: 9 })
    const started = await it.start(attempt)
    assert.equal(started.kind, 'failed')
    assert.equal(it.ups.filter(call => call.starts).length, 2, 'one second try')
    const why = await it.why(started, attempt)
    assert.equal(why.fixBy, 'kovo')
    assert.equal(why.stage, 'start')
    assert.match(why.hint, new RegExp(`filling the new volume ${VOLUME} for two containers`))
    assert.match(why.hint, /change nothing there\. Run `kovo lab boot --json` again first/)
    assert.ok(why.hint.includes(retry), why.hint)
    assert.deepEqual(
      why.services.map(s => s.name),
      ['worker'],
    )
  }
})

test('a volume that a container used stays, and so does one nobody collided in', async t => {
  const services = { old: mounts('nodemods'), web: mounts('nodemods'), worker: mounts('nodemods') }
  const used = world(t, services, { collisions: 1 })
  used.containers.set('old', { state: 'exited' })
  assert.equal((await used.start()).kind, 'failed')
  const removes = line => line.startsWith('rm') || line.startsWith('volume rm')
  assert.deepEqual(used.docker.filter(removes), [])

  for (const error of [
    `failed to mkdir ${FOLDER}/pg: mkdir ${FOLDER}/pg: no space left on device`,
    'mkdir /srv/app/data: file exists',
    `failed to mkdir /var/lib/docker/volumes/${PROJECT}_alone/_data/pg: file exists`,
  ]) {
    const it = world(t, { ...services, one: mounts('alone') }, { collisions: 9, error })
    const started = await it.start()
    assert.equal(started.kind, 'failed')
    assert.deepEqual(it.docker.filter(removes), [], error)
    assert.equal((await it.why(started)).fixBy, 'compose_file')
  }
})

test('a volume that Docker never lets go ends with the time of the lab', async t => {
  const services = { web: mounts('nodemods'), worker: mounts('nodemods') }
  const it = world(t, services, { collisions: 1 })
  it.busy = Number.POSITIVE_INFINITY
  const started = await it.start('boot', { deadline: 2_000 })
  assert.equal(started.kind, 'failed')
  assert.equal(it.now, 2_000)
  assert.equal((await it.why(started)).fixBy, 'kovo')
})
