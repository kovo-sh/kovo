/**
 * No download runs on the clock of the step after it. Each case lets one download take 20 minutes, four times as long as a lab has to
 * start, and then a step that is slow but within its own limit: the build gate, the app, the Kovo server. The limits stay what they
 * are. Fake engines, registry and clocks: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { BUILDKIT_IMAGE } from '../packages/cli/src/lab-build.mjs'
import { LAB_BOOT_WAIT_MS } from '../packages/cli/src/lab-engine.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { SUPABASE_IMAGES } from '../packages/cli/src/lab-supabase.mjs'
import { GATE_IMAGE } from '../packages/cli/src/node-image.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { fakeRegistry } from './helpers/fake-registry.mjs'
import { ENGINE_ROUTES, startsBuildGate, withEgressFakes } from './helpers/lab-egress-engine.ts'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'

const DOWNLOAD_MS = 20 * 60_000
const BASE_IMAGE = 'node:22-alpine'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })
const TIMED_OUT = failed('dial tcp 192.0.2.1:443: i/o timeout')

/**
 * Boot a lab with one service. `build`: it is built, from {@link BASE_IMAGE}; `slow`: the image whose download takes
 * {@link DOWNLOAD_MS}; `broken`: how many of its downloads end in a broken connection first; `gateIn` and `appIn`: how long the build
 * gate and the app take to start; `consentMs`: how long Kovo takes to turn local labs on, null when they are on.
 */
async function boot(
  t,
  { build = false, slow = '', broken = 0, gateIn = 0, appIn = 0, consentMs = null },
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-deadlines-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  writeFileSync(join(repo, 'Dockerfile'), `FROM ${BASE_IMAGE}\n`)
  const project = labProjectName(repo)
  const web = { expose: ['3000'], networks: { default: null } }
  const model = {
    name: project,
    services: { web: build ? { ...web, build: { context: repo } } : { ...web, image: 'app-a' } },
    networks: { default: { name: `${project}_default` } },
  }
  const here = new Set(['app-a', BASE_IMAGE, GATE_IMAGE, BUILDKIT_IMAGE])
  here.delete(slow)
  const state = { now: 0, arrivedAt: 0, gateAt: 0, upAt: 0, consented: consentMs === null, broken }
  const fakes = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) state.upAt = state.now
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env'))
        return ok(state.consented ? '["KOVO_ALLOW_LOCAL_LAB=1"]\n' : '[]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node')
        return state.now - state.upAt - (consentMs ?? 0) >= appIn
          ? ok('200\n')
          : failed('ECONNREFUSED')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const engine = {
    ...fakes,
    sandbox: { sleep: async ms => void (state.now += ms) },
    compose: async (args, options) => {
      if (startsBuildGate(args)) state.gateAt = state.now
      return fakes.compose(args, options)
    },
    docker: async (args, options) => {
      const image = args.at(-1)
      if (args[0] === 'image' && args[1] === 'inspect')
        return here.has(image) ? ok('{"Id":"sha256:1"}\n') : failed(`No such image: ${image}`)
      if (args[0] === 'run' && image === '/proc/net/route')
        return here.has(GATE_IMAGE) ? ok(ENGINE_ROUTES) : failed(`No such image: ${GATE_IMAGE}`)
      if (args[0] === 'pull') {
        assert.equal(image, slow, 'the only download')
        state.now += DOWNLOAD_MS
        if (state.broken-- > 0) return TIMED_OUT
        state.arrivedAt = state.now
        here.add(image)
        return ok()
      }
      if (args[0] === 'logs' && args[1].endsWith('-build') && state.now - state.gateAt < gateIn)
        return ok()
      return fakes.docker(args, options)
    },
  }
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  const clock = { now: () => state.now, sleep: async ms => void (state.now += ms) }
  const runner = async () => assert.fail('a plain folder never runs git')
  const result = await labBoot(
    { cwd: repo, platform: 'linux', ...clock, runner },
    {
      ...{ repo, engine, home: join(root, 'home'), composeFile: LAB_COMPOSE_FILE },
      ...{ service: 'web', port: 3000, knownProjectId: null, learnBuildHosts: false, force: false },
      labSource: async () => ({ kind: 'host', path: repo }),
      rpc: async name => answers[name] ?? assert.fail(name),
      enableLocalLab: async () => {
        state.now += consentMs ?? assert.fail('consent given')
        state.consented = true
        return { kind: 'enabled' }
      },
      onProgress: () => {},
      fetch: fakeRegistry,
    },
  )
  return { result, state }
}

for (const [what, slow] of [
  ["Kovo's image builder", BUILDKIT_IMAGE],
  ['a base image', BASE_IMAGE],
  ["Kovo's network helper", GATE_IMAGE],
])
  test(`a long download of ${what} leaves the build gate all its time to start`, async t => {
    const { result, state } = await boot(t, { build: true, slow, gateIn: LAB_BOOT_WAIT_MS / 2 })
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.ok(state.arrivedAt >= DOWNLOAD_MS, 'control: it was downloaded')
  })

test('a download that breaks and is tried again uses up none of that time either', async t => {
  const how = { build: true, slow: BUILDKIT_IMAGE, broken: 2, gateIn: LAB_BOOT_WAIT_MS / 2 }
  const { result, state } = await boot(t, how)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.ok(state.arrivedAt > 3 * DOWNLOAD_MS, 'control: three tries')
})

test('a build gate that never starts still ends the boot after the same time as ever', async t => {
  const how = { build: true, slow: BUILDKIT_IMAGE, gateIn: Number.POSITIVE_INFINITY }
  const { result, state } = await boot(t, how)
  assert.deepEqual([result.kind, result.stage], ['failed', 'build'], JSON.stringify(result))
  assert.match(result.hint, /build egress gate did not start/)
  assert.equal(state.now - state.arrivedAt, LAB_BOOT_WAIT_MS)
})

test('images that Kovo downloads to turn local labs on use up none of the time of the app', async t => {
  const slowApp = await boot(t, { consentMs: DOWNLOAD_MS, appIn: LAB_BOOT_WAIT_MS / 2 })
  assert.equal(slowApp.result.kind, 'ready', JSON.stringify(slowApp.result))
  const deadApp = await boot(t, { consentMs: DOWNLOAD_MS, appIn: Number.POSITIVE_INFINITY })
  assert.deepEqual([deadApp.result.kind, deadApp.result.stage], ['failed', 'health'])
  assert.equal(deadApp.state.now, DOWNLOAD_MS + LAB_BOOT_WAIT_MS)
})

test('a restart downloads the Supabase images that are gone before the time of the app starts', async t => {
  const gone = new Set()
  const { restore, state, repo, home } = await booted(
    t,
    MANIFEST,
    undefined,
    image => !gone.has(image),
  )
  // Booted by an older Kovo, which pinned another version: that one is what the restart runs.
  const project = labProjectName(repo)
  const record = readLabRecord(home, project)
  const older = 'postgrest/postgrest:v0.0.1'
  const override = record.restore.override.replaceAll(SUPABASE_IMAGES.rest, older)
  assert.notEqual(override, record.restore.override)
  writeLabRecord(home, project, { ...record, restore: { ...record.restore, override } })
  for (const image of [older, SUPABASE_IMAGES.rest, SUPABASE_IMAGES.kong]) gone.add(image)
  Object.assign(state, { pullMs: DOWNLOAD_MS, startsIn: LAB_BOOT_WAIT_MS / 2 })
  const result = await restore()
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(state.pulled, [older, SUPABASE_IMAGES.kong])
  assert.ok(state.upAt >= 2 * DOWNLOAD_MS, 'both were here before anything of the lab started')
})

test('a server that comes back after a long download has all its time to answer', async t => {
  const h = harness(t)
  let now = 0
  let startedAt = 0
  let enabled = null
  const deps = {
    ...h.setup,
    labEngine: () => ({}),
    enableLocalLab: async () => {
      now += DOWNLOAD_MS
      startedAt = now
      return { kind: 'enabled' }
    },
    checkHealth: async () =>
      now - startedAt >= 60_000 ? { ok: true, status: 200 } : { ok: false, error: 'ECONNREFUSED' },
    labBoot: async (_ctx, input) => {
      enabled = await input.enableLocalLab()
      return {
        kind: 'failed',
        stage: 'start',
        fixBy: 'kovo',
        services: [],
        hint: 'stopped here',
        fixes: [],
      }
    },
  }
  const ctx = {
    platform: 'linux',
    env: {},
    homedir: h.home,
    now: () => now,
    sleep: async ms => void (now += ms),
  }
  const task = {
    kind: 'lab_boot',
    repo: h.repo,
    composeFile: LAB_COMPOSE_FILE,
    service: null,
    port: null,
    projectId: null,
  }
  await runJobTask(
    ctx,
    h.home,
    'lab-app-a',
    { ...task, learnBuildHosts: false, force: false },
    deps,
    0,
  )
  assert.deepEqual(enabled, { kind: 'enabled' })
})
