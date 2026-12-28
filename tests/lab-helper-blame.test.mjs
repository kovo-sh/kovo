/**
 * A failure of Kovo's own lab helpers is never blamed on the lab file. A failed build of the fake-vendor image is Kovo's
 * to fix, and so is a fake that stops after `compose up` was content with it (it has no healthcheck), on a boot and on a
 * restart, unless the seed the lab file gave it is the cause. A failed build of the user's own service stays the lab
 * file's. Fake engine and temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { labBootFixes } from '../packages/cli/src/setup-job-report.mjs'
import { noProjects, blockedLine, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
const FAKE_IP = '172.30.0.5'
const SEED = { github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true } }

const SERVING = 'kovo-compat service=github listening=0.0.0.0:4001 emulate=127.0.0.1:9\n'
const CRASHED = `${SERVING}kovo-compat emulate exited (code=1 signal=null); stopping\n`
const BAD_SEED =
  'kovo-compat lab-file-fault: Emulate exited before it listened on its internal port 9, and it starts without the ' +
  'seed: the seed holds something Emulate cannot read\n'

/**
 * A lab with an app and Kovo's fake GitHub, on a fake engine. `state.fake`: the fake's compose state, `state.log` its log;
 * `state.stopsWhenAsked`: it stops at Kovo's first request; `state.app`: whether the app answers; `state.build`: the
 * service whose build fails, with `state.buildLog`.
 */
function lab(t, emulate = {}, build = {}, egress = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-helper-blame-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  const seed = join(repo, '.kovo', 'emulate.config.json')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    build: ..\n')
  writeFileSync(join(repo, 'Dockerfile'), 'FROM scratch\n')
  writeFileSync(seed, JSON.stringify(SEED))
  const project = labProjectName(repo)
  const network = `${project}_default`
  const model = {
    name: project,
    services: {
      web: { build: { context: repo }, expose: ['3000'], networks: { default: null } },
      emulate: {
        build: { context: join(repo, '.kovo', 'emulate'), dockerfile: 'Dockerfile', ...build },
        command: ['start', '--host', '0.0.0.0', '--seed', '/cfg/seed.json', '--service', 'github'],
        networks: { default: null },
        volumes: [{ type: 'bind', source: seed, target: '/cfg/seed.json', read_only: true }],
        ...emulate,
      },
    },
    networks: { default: { name: network } },
  }
  const state = {
    ...{ fake: 'running', log: SERVING, stopsWhenAsked: false, app: true },
    ...{ build: null, buildLog: '', probes: 0, downs: 0 },
  }
  const row = (Service, State) => JSON.stringify({ Service, State, Health: '', ExitCode: 0 })
  const engine = withEgressFakes(
    {
      kovoProject: 'kovo',
      compose: async args => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        if (args.includes('build')) return args.at(-1) === state.build ? fail(state.buildLog) : ok()
        if (args.includes('ps'))
          return ok(`${row('web', 'running')}\n${row('emulate', state.fake)}`)
        if (args.includes('logs')) return ok(args.at(-1) === 'emulate' ? state.log : 'app log\n')
        if (args.includes('down')) state.downs++
        return ok()
      },
      docker: async args => {
        const cmd = args.join(' ')
        if (cmd.startsWith('ps -q --filter') && cmd.endsWith('service=emulate'))
          return ok(state.fake === 'exited' ? '' : 'emulate0beef\n')
        if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
        if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
        if (cmd.includes('.NetworkSettings.Networks')) {
          const IPAddress = state.fake === 'running' ? FAKE_IP : ''
          return ok(
            cmd.endsWith('emulate0beef') ? JSON.stringify({ [network]: { IPAddress } }) : '{}',
          )
        }
        if (args[0] === 'exec' && args[2] === 'node' && args[5]?.startsWith(`http://${FAKE_IP}:`)) {
          state.probes++
          if (state.stopsWhenAsked) state.fake = 'exited'
          return state.fake === 'running' ? ok('{"status":401}') : fail('ECONNREFUSED')
        }
        if (args[0] === 'exec' && args[2] === 'node')
          return state.app ? ok('200\n') : fail('ECONNREFUSED')
        if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
        return ok()
      },
    },
    egress,
  )
  let time = 0
  const clock = { now: () => time, sleep: async ms => void (time += ms) }
  const home = join(root, 'home')
  const labSource = async () => ({ kind: 'host', path: repo })
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        ...{
          repo,
          labSource,
          composeFile: LAB_COMPOSE_FILE,
          service: 'web',
          port: 3000,
          engine,
          home,
        },
        rpc: async name => {
          if (name === 'createProject') return { id: '00000000-0000-4000-8000-0000000000eb' }
          if (name === 'registerLabVendorRoutes') return { hosts: [] }
          if (name === 'workspaceData') return { projects: [] }
          return assert.fail(name)
        },
        enableLocalLab: async () => assert.fail('consent given'),
        onProgress: () => {},
        knownProjectId: null,
        learnBuildHosts: false,
        fetch: async () => assert.fail('no network'),
      },
    )
  /** Boot the healthy lab, then restart it with `change`. */
  const restart = async change => {
    const ready = await boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    Object.assign(state, change)
    return labRestore(clock, {
      repo,
      labSource,
      engine,
      rpc: noProjects,
      home,
      onProgress: () => {},
    })
  }
  return { state, boot, restart }
}

function blamesKovo(result) {
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.fixBy, 'kovo', result.hint)
  assert.match(result.hint, /not a mistake in the lab file: change nothing there/)
  assert.doesNotMatch(result.hint, /Fix |lab\.compose|emulate\.config/)
  assert.deepEqual(
    result.services.map(s => s.name),
    ['emulate'],
  )
}

function blamesSeed(result) {
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.fixBy, 'compose_file', result.hint)
  assert.match(result.hint, /the seed holds something Emulate cannot read/)
  assert.match(result.hint, /\.kovo\/emulate\.config\.json/)
  assert.deepEqual(
    result.services.map(s => s.name),
    ['emulate'],
  )
}

// ---- A failed build ----

const NPM_FAILED =
  '#9 [4/5] RUN cd /opt/emulate && npm ci\n#9 12.1 npm error code EAI_AGAIN\n#9 ERROR: process "/bin/sh -c npm ci" exit code: 1\n'

test("a failed build of Kovo's fake-vendor image is Kovo's: check the network, then upgrade", async t => {
  const { state, boot } = lab(t)
  Object.assign(state, { build: 'emulate', buildLog: NPM_FAILED })
  const result = await boot()
  blamesKovo(result)
  assert.equal(result.stage, 'build')
  assert.match(result.hint, /Kovo's own image/)
  assert.match(result.hint, /network.*`kovo lab boot --json`.*`npx @kovo-sh\/cli@latest upgrade`/)
  assert.ok(result.services[0].logTail.some(line => line.includes('EAI_AGAIN')))
  assert.deepEqual(
    labBootFixes(result).map(f => f.command),
    ['npx @kovo-sh/cli@latest upgrade', 'kovo lab boot --json'],
  )
})

test("a failed build of the user's service, or of the fake with the lab file's own build settings, is the lab file's", async t => {
  for (const [name, build] of [
    ['web', {}],
    ['emulate', { target: 'missing' }],
  ]) {
    const { state, boot } = lab(t, {}, build)
    Object.assign(state, { build: name, buildLog: NPM_FAILED })
    const result = await boot()
    assert.equal(result.stage, 'build')
    assert.equal(result.fixBy, 'compose_file')
    assert.ok(
      result.hint.startsWith(`Building ${name} failed. Fix .kovo/lab.compose.yml`),
      result.hint,
    )
    assert.deepEqual(result.fixes, [])
  }
})

test("a host the gate refused another build does not explain the failed build of Kovo's image", async t => {
  const buildLog = blockedLine('build', 'telemetry.example.com')
  const { state, boot } = lab(t, {}, {}, { buildLog })
  Object.assign(state, { build: 'emulate', buildLog: NPM_FAILED })
  blamesKovo(await boot())
  state.buildLog = `${NPM_FAILED}connect telemetry.example.com refused\n`
  assert.equal((await boot()).fixBy, 'build_hosts')
})

// ---- A fake that stops after it started ----

test('a fake that stops after it started, on a boot: Kovo’s with a good seed, the lab file’s with a bad one', async t => {
  for (const how of [
    { fake: 'exited' },
    { fake: 'restarting' },
    { stopsWhenAsked: true },
    { fake: 'exited', app: false },
  ])
    for (const [log, blames] of [
      [CRASHED, blamesKovo],
      [BAD_SEED, blamesSeed],
    ]) {
      const { state, boot } = lab(t)
      Object.assign(state, { ...how, log })
      const result = await boot()
      blames(result)
      assert.equal(result.stage, 'health')
      assert.match(result.hint, /\(emulate\) stopped just after it started[.:]/)
      assert.ok(state.probes <= 1, 'a stopped fake is not asked again until the boot deadline')
    }
})

test('the same on a restart, whether or not the app answers without the fake', async t => {
  for (const app of [true, false])
    for (const [log, blames] of [
      [CRASHED, blamesKovo],
      [BAD_SEED, blamesSeed],
    ]) {
      const { state, restart } = lab(t)
      const result = await restart({ fake: 'exited', app, log })
      blames(result)
      assert.match(result.hint, /stopped just after it started again[.:].*`kovo lab boot --json`/)
      assert.equal(
        state.downs,
        app ? 1 : 0,
        'a lab whose app answers is not left running without its fakes',
      )
    }
})

test("a running fake leaves a silent app with the app's own diagnosis", async t => {
  const booted = lab(t)
  booted.state.app = false
  const restarted = lab(t)
  for (const result of [await booted.boot(), await restarted.restart({ app: false })]) {
    assert.equal(result.kind, 'failed')
    assert.deepEqual(
      result.services.map(s => s.name),
      ['web'],
    )
    assert.doesNotMatch(result.hint, /fake vendor/)
  }
})

test("a stopped fake that does not run Kovo's image stays the lab file's", async t => {
  const { state, boot } = lab(t, { entrypoint: ['npx', 'emulate'] })
  Object.assign(state, { fake: 'exited', log: 'npm error\n' })
  const result = await boot()
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /no running emulate container.*Fix emulate using its log tail/)
})
