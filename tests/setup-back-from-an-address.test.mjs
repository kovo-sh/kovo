// A setup that an older Kovo left on the address of a running app, and the way back to an app with a lab.
// Hermetic: the real commands over temp homes; sandbox and lab engine are fakes.
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import test from 'node:test'
import { gitTopLevel } from '../packages/cli/src/app-pick.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

const MIN = 60_000
const SETUP = ['setup', '--json', '--skip-model-key']
const ADDRESS = 'http://localhost:3000'

/** Setup has finished with the app in `repo`, whose lab runs. `stops`: every lab that Kovo stopped. */
async function finished(t) {
  const h = harness(t)
  const start = Date.now()
  const clock = { at: start }
  const world = { live: null, stop: { kind: 'stopped' } }
  const stops = []
  const boots = []
  Object.assign(h.setup, {
    gitTopLevel,
    restLab: async (_ctx, _engine, _home, project) => {
      stops.push(project)
      if (
        world.stop.kind === 'stopped' &&
        world.live !== null &&
        labProjectName(world.live) === project
      )
        world.live = null
      return world.stop
    },
    resolveChoice: async (_ctx, choice) => ({
      kind: 'resolved',
      app: { kind: 'repo', path: choice.path ?? choice.pick.path },
    }),
    labLive: async (_ctx, _engine, _home, repo) =>
      repo === world.live ? { kind: 'live' } : { kind: 'down', reason: 'stopped' },
    labBoot: async (_ctx, { repo }) => {
      boots.push(repo)
      world.live = repo
      const projectId = `project-${basename(repo)}`
      const record = { projectId, origin: 'http://web:3000', restore: null, hostPorts: [] }
      recordStartedLab(h.home, labProjectName(repo), repo, record)
      return {
        ...{ kind: 'ready', origin: 'http://web:3000', projectId, blockedHosts: [] },
        services: [{ name: 'web', healthy: true }],
        ...{ baseImageRegistries: [], vendors: [], buildHosts: { kind: 'not_built' } },
      }
    },
  })
  const app = (name, minutes) => {
    const path = join(h.repo, '..', name)
    mkdirSync(join(path, '.git'), { recursive: true })
    mkdirSync(join(path, '.kovo'))
    writeFileSync(join(path, LAB_COMPOSE_FILE), 'services: {}\n')
    const at = new Date(start + minutes * MIN)
    utimesSync(join(path, LAB_COMPOSE_FILE), at, at)
    return path
  }
  const run = (cwd, minutes, ...args) => {
    clock.at = start + minutes * MIN
    return h.cli([...args, '--full'], { cwd, now: () => clock.at })
  }
  const lab = (cwd, minutes, ...args) => {
    clock.at = start + minutes * MIN
    return h.cli(args, { cwd, now: () => clock.at })
  }
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  const a = app('app-a', -5)
  const done = await run(a, 1, ...SETUP, '--app-folder', a)
  assert.equal(done.data.complete, true, done.stdout)
  /** What `kovo setup --app-url` of an older Kovo leaves (`withOtherApp`), before or after it has stopped the lab of the first app. */
  const toAddress = ({ left }) => {
    const { leftLabs: _, ...now } = state()
    const at = new Date(start + 2 * MIN).toISOString()
    const steps = {
      ...now.steps,
      app: { status: 'done', at, details: {} },
      lab_boot: {
        status: 'done',
        at,
        details: { kind: 'skipped', url: ADDRESS, projectId: 'project-url' },
      },
      ready: { ...now.steps.ready, at },
    }
    const old = {
      ...now,
      app: { kind: 'url', url: ADDRESS },
      labBoots: { [a]: now.steps.lab_boot.at },
      steps,
    }
    writeFileSync(h.stateFile, JSON.stringify(left ? { ...old, leftLabs: [a] } : old), {
      mode: 0o600,
    })
  }
  return { ...h, a, app, run, lab, state, toAddress, world, stops, boots }
}

test('back to the app whose lab was still to stop: Kovo does not stop the lab of the app that this call names', async t => {
  const h = await finished(t)
  h.toAddress({ left: true })
  const back = await h.run(h.a, 3, ...SETUP, '--app-folder', h.a)
  assert.equal(back.data.complete, true, back.stdout)
  assert.deepEqual(h.stops, [], back.data.message)
  assert.doesNotMatch(back.data.message, /is stopped/)
})

test('the next setup does not stop the lab of the chosen app, when the stop for the address before had failed', async t => {
  const h = await finished(t)
  h.toAddress({ left: true })
  h.world.stop = { kind: 'failed', reason: 'Docker is busy' }
  await h.run(h.a, 3, ...SETUP, '--app-folder', h.a)
  assert.equal(h.state().app?.path, h.a)
  h.stops.length = 0
  h.world.stop = { kind: 'stopped' }
  const next = await h.run(h.a, 4, ...SETUP)
  assert.deepEqual(h.stops, [], next.data.message)
})

test('back to an app whose lab files are unchanged asks nothing', async t => {
  const h = await finished(t)
  h.toAddress({ left: false })
  h.world.live = null
  const back = await h.run(h.a, 3, ...SETUP, '--app-folder', h.a)
  assert.equal(back.data.complete, true, back.stdout)
})

test('a lab the user booted with `kovo lab boot` is trusted when setup is then told its app', async t => {
  const h = await finished(t)
  h.toAddress({ left: false })
  const b = h.app('app-b', 3)
  const booted = await h.lab(b, 4, 'lab', 'boot', '--json', '--repo', b)
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  const told = await h.run(b, 5, ...SETUP, '--app-folder', b)
  assert.equal(told.data.complete, true, told.data.message)
})
