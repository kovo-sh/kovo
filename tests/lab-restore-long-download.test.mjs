/**
 * The time a lab has to start begins once its missing images are here, on a restart as on a boot: a download that takes longer
 * than that time leaves the app all of it. The limit itself stays what it is. A helper image of Kovo's own that is gone too is
 * downloaded before anything starts, and a download that fails is told as that. Fake engine, registry and clock: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_BOOT_WAIT_MS } from '../packages/cli/src/lab-engine.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { GATE_IMAGE } from '../packages/cli/src/node-image.mjs'
import { fakeRegistry } from './helpers/fake-registry.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const DB_IMAGE = 'postgres:16-alpine'
const LONG_DOWNLOAD_MS = 2 * LAB_BOOT_WAIT_MS
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })

/**
 * A booted lab that is stopped, and whose database image is gone from the engine: downloading it takes {@link LONG_DOWNLOAD_MS}.
 * The app answers `state.startsIn` ms after `compose up`; `state.arrivedAt`: when the download ended;
 * `state.missingHelpers`: Kovo's own images that are gone too; `state.gateStarts`: how often the gate was started.
 */
async function stoppedLab(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-long-download-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  const project = labProjectName(repo)
  const networks = { default: null }
  const model = {
    name: project,
    services: {
      web: { image: 'app-a', expose: ['3000'], networks },
      db: { image: DB_IMAGE, networks },
    },
    networks: { default: { name: `${project}_default` } },
  }
  const images = new Set(['app-a', DB_IMAGE])
  const state = { now: 0, startsIn: 0, upAt: 0, arrivedAt: null, gateStarts: 0, missingHelpers: [] }
  const fakes = withEgressFakes(
    {
      kovoProject: 'kovo',
      compose: async args => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        if (args.includes('up')) state.upAt = state.now
        if (!args.includes('ps')) return ok()
        const rows = Object.keys(model.services).map(Service => ({ Service, State: 'running' }))
        return ok(rows.map(row => JSON.stringify({ ...row, Health: '' })).join('\n'))
      },
      docker: async args => {
        const cmd = args.join(' ')
        if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
        if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
        if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
        if (args[0] === 'exec' && args[2] === 'node')
          return state.now - state.upAt >= state.startsIn ? ok('200\n') : failed('ECONNREFUSED')
        if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
        return ok()
      },
    },
    {
      missingHelpers: state.missingHelpers,
      pull: () => failed('dial tcp 192.0.2.1:443: i/o timeout'),
      baseImage: ref =>
        images.has(ref) ? ok('{"Id":"sha256:1"}\n') : failed(`No such image: ${ref}`),
    },
  )
  const engine = {
    ...fakes,
    compose: async (args, options) => {
      if (args.includes('up') && args.at(-1) === 'kovo-egress') state.gateStarts += 1
      return fakes.compose(args, options)
    },
    sandbox: { sleep: async () => {} },
    docker: async (args, options) => {
      if (args[0] !== 'pull' || args.at(-1) !== DB_IMAGE) return fakes.docker(args, options)
      state.now += LONG_DOWNLOAD_MS
      state.arrivedAt = state.now
      images.add(DB_IMAGE)
      return ok()
    },
  }
  const clock = { now: () => state.now, sleep: async ms => void (state.now += ms) }
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  const input = {
    ...{ repo, engine, home: join(root, 'home'), composeFile: LAB_COMPOSE_FILE },
    ...{ service: 'web', port: 3000, knownProjectId: null, learnBuildHosts: false, force: false },
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async name => answers[name] ?? assert.fail(name),
    enableLocalLab: async () => assert.fail('consent given'),
    onProgress: () => {},
    fetch: fakeRegistry,
  }
  const runner = async () => assert.fail('a plain folder never runs git')
  const ready = await labBoot({ cwd: repo, ...clock, runner }, input)
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.equal(state.arrivedAt, null, 'the first boot had every image')
  images.delete(DB_IMAGE)
  return { state, restore: () => labRestore(clock, input) }
}

test('a download longer than the time to start leaves a slow app all of that time', async t => {
  const { state, restore } = await stoppedLab(t)
  state.startsIn = LAB_BOOT_WAIT_MS / 2
  const result = await restore()
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.ok(state.now - state.arrivedAt >= state.startsIn, 'Kovo waited for the app')
})

test('after the download the time to start is the same as ever', async t => {
  const { state, restore } = await stoppedLab(t)
  state.startsIn = Number.POSITIVE_INFINITY
  const result = await restore()
  assert.deepEqual([result.kind, result.stage], ['failed', 'health'], JSON.stringify(result))
  assert.equal(state.now - state.arrivedAt, LAB_BOOT_WAIT_MS)
})

test("a restart that cannot download the gate's image says so, before anything starts", async t => {
  const { state, restore } = await stoppedLab(t)
  const { gateStarts } = state
  state.missingHelpers.push(GATE_IMAGE)
  const result = await restore()
  assert.deepEqual([result.kind, result.fixBy], ['failed', 'network'], JSON.stringify(result))
  assert.match(result.hint, /^Kovo could not download Kovo's network helper from Docker Hub: /)
  assert.equal(state.gateStarts, gateStarts)
})
