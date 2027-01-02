// A setup that an older Kovo left on the address of a running app, and the way back to an app with a lab.
// Hermetic: the real commands over temp homes; sandbox and lab engine are fakes.
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import test from 'node:test'
import { gitTopLevel, listCandidates, resolveChoice } from '../packages/cli/src/app-pick.mjs'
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

const FULL = [...SETUP, '--full']

/** Setup had finished on an address, as an older Kovo did; the real app pick runs. */
async function onAddress(t) {
  const h = harness(t)
  mkdirSync(join(h.repo, '.git'))
  const done = await h.cli([...FULL, '--app-folder', h.repo])
  assert.equal(done.data.complete, true, done.stdout)
  Object.assign(h.setup, { gitTopLevel, listCandidates, resolveChoice })
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  writeFileSync(
    h.stateFile,
    JSON.stringify({ ...state(), app: { kind: 'url', url: 'http://localhost:3000' } }),
    { mode: 0o600 },
  )
  return { ...h, read: state }
}

test('a folder that setup refused is not tried again: the next plain setup asks which app, with the current repository', async t => {
  const h = await onAddress(t)
  const typo = await h.cli([...FULL, '--app-folder', join(h.repo, 'no-such-folder')])
  assert.equal(typo.envelope.status, 'needs_human', typo.stdout)
  assert.match(typo.data.message, /is not a folder/)
  const next = await h.cli(FULL)
  assert.match(next.data.message, /Which app should Kovo test\?/, next.data.message)
  assert.doesNotMatch(next.data.message, /no-such-folder/)
})

test('a folder refused in this terminal: the next `kovo setup` opens the menu', async t => {
  const h = await onAddress(t)
  await h.cli(['setup', '--skip-model-key', '--app-folder', join(h.repo, 'no-such-folder')])
  let asked = 0
  h.setup.ask = async () => (asked++, '1')
  const next = await h.cli(['setup', '--skip-model-key'])
  assert.ok(asked > 0, next.stderr + next.stdout)
})

test('status does not ask for the app again once it is chosen, when Kovo could not start in that call', async t => {
  const h = await onAddress(t)
  const { checkHealth, startStack } = h.setup
  h.setup.checkHealth = async () => ({ ok: false, status: 0 })
  h.setup.startStack = async () => {
    throw new Error('Docker is not running')
  }
  const told = await h.cli([...FULL, '--app-folder', h.repo])
  assert.notEqual(told.data.complete, true, told.stdout)
  Object.assign(h.setup, { checkHealth, startStack })
  const status = await h.cli(['status', '--json', '--full'])
  assert.doesNotMatch(
    status.stdout,
    /Which app should Kovo test/,
    JSON.stringify([h.read().app, status.data.next]),
  )
})

test('a lab booted in another terminal while the menu waits stays trusted', async t => {
  const h = await onAddress(t)
  const file = join(h.repo, '.kovo', 'lab.compose.yml')
  mkdirSync(join(h.repo, '.kovo'))
  writeFileSync(file, 'services: {}\n')
  const later = new Date(Date.now() + 60_000)
  utimesSync(file, later, later)
  const now = () => Date.now() + 120_000
  const asked = []
  let noted
  h.setup.ask = async question => {
    asked.push(question)
    if (asked.length > 1) return '1'
    const booted = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], { now })
    assert.equal(booted.envelope.status, 'ok', booted.stdout)
    noted = h.read().labBoots
    return '1'
  }
  await h.cli(['setup', '--skip-model-key'], { now })
  assert.ok(noted?.[h.repo], 'the boot was noted')
  assert.doesNotMatch(asked.join('\n'), /the lab has not started with them yet/)
})

const URL_APP = 'https://github.com/acme/app-a'
const CLONE_FAILED = {
  kind: 'invalid',
  reason: 'git clone failed: fatal: early EOF',
  hint: 'Check the URL is a public repository.',
}

test('a lab booted in another terminal while a clone runs stays trusted when that clone then fails', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.git'))
  const done = await h.cli([...FULL, '--app-folder', h.repo])
  assert.equal(done.data.complete, true, done.stdout)
  Object.assign(h.setup, { gitTopLevel, listCandidates, resolveChoice })
  const read = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  // What an older Kovo left: the address of a running app.
  const old = { ...read(), app: { kind: 'url', url: 'http://localhost:3000' } }
  writeFileSync(h.stateFile, JSON.stringify(old), { mode: 0o600 })
  const file = join(h.repo, '.kovo', 'lab.compose.yml')
  mkdirSync(join(h.repo, '.kovo'))
  writeFileSync(file, 'services: {}\n')
  const later = new Date(Date.now() + 60_000)
  utimesSync(file, later, later)
  const now = () => Date.now() + 120_000
  let noted
  h.setup.resolveChoice = async (ctx, choice) => {
    if (choice.kind !== 'github') return resolveChoice(ctx, choice)
    const booted = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], { now })
    assert.equal(booted.envelope.status, 'ok', booted.stdout)
    noted = read().labBoots
    return CLONE_FAILED
  }
  const refused = await h.cli([...FULL, '--app-github', URL_APP], { now })
  assert.match(refused.data.message, /clone failed.*Nothing was changed/s)
  assert.ok(noted?.[h.repo], 'the boot was noted while the clone ran')
  const told = await h.cli([...FULL, '--app-folder', h.repo], { now })
  assert.equal(told.data.complete, true, told.data.message)
})

test('the time of the app step counts the clone that failed before the one that worked', async t => {
  const h = harness(t)
  let at = Date.now()
  const now = () => at
  let tries = 0
  h.setup.resolveChoice = async () => {
    tries++
    at += tries === 1 ? 300_000 : 60_000
    return tries === 1 ? CLONE_FAILED : { kind: 'resolved', app: { kind: 'repo', path: h.repo } }
  }
  const first = await h.cli([...FULL, '--app-github', URL_APP], { now })
  assert.match(first.data.message, /clone failed/)
  const second = await h.cli([...FULL, '--app-github', URL_APP], { now })
  assert.equal(second.data.complete, true, second.stdout)
  const status = await h.cli(['status', '--json', '--full'], { now })
  const step = status.data.steps.find(({ step }) => step === 'app')
  assert.equal(step.tookMs, 360_000)
})
