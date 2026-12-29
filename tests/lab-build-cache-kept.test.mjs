/**
 * `kovo lab down` keeps the lab's image build cache, so the next boot downloads nothing again; `--purge` and
 * `kovo uninstall` delete it. A cache a learning build filled opens nothing: the next build's gate, run for real on
 * 127.0.0.1, still refuses every host beyond the locked list. Docker is a stateful stand-in (no engine, no network).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { startGate } from '../packages/cli/assets/lab-egress/gate.mjs'
import {
  labBoot,
  LAB_COMPOSE_FILE,
  labDown,
  labDownAll,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { buildProgress } from '../packages/cli/src/lab-build-progress.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })
const PROJECT = 'kovo-lab-app-a-00000001'
const cacheOf = project => `buildx_buildkit_${project}-build0_state`

/** An engine holding builders, build gates and volumes, as `buildx rm`, `rm` and `volume rm` change them. */
function dockerState({ builders = [], gates = [], volumes = [] }) {
  const state = {
    builders: new Set(builders),
    gates: new Set(gates),
    volumes: new Set(volumes),
  }
  const docker = async args => {
    const cmd = args.join(' ')
    if (cmd.startsWith('buildx rm ')) {
      const name = args.at(-1)
      if (!state.builders.delete(name)) return failed(`ERROR: no builder "${name}" found\n`)
      if (!args.includes('--keep-state')) state.volumes.delete(`buildx_buildkit_${name}0_state`)
      return ok()
    }
    if (cmd.startsWith('ps -aq --filter label=sh.kovo.lab-build='))
      return ok([...state.gates].join('\n'))
    if (cmd.startsWith('rm -f ')) for (const id of args.slice(2)) state.gates.delete(id)
    if (cmd.startsWith('volume ls -q --filter name=')) {
      const part = args.at(-1).slice('name='.length)
      return ok([...state.volumes].filter(v => v.includes(part)).join('\n'))
    }
    if (cmd.startsWith('volume rm -f ')) for (const v of args.slice(3)) state.volumes.delete(v)
    return ok()
  }
  const left = () => ({
    builders: [...state.builders],
    gates: [...state.gates],
    volumes: [...state.volumes],
  })
  return {
    engine: { kovoProject: 'kovo', docker, compose: async () => assert.fail('no compose') },
    /** The same engine, with the sandbox of this Kovo home. */
    at(home) {
      return { ...this.engine, sandbox: idleSandbox(home) }
    },
    left,
  }
}

const builtLab = () =>
  dockerState({
    builders: [`${PROJECT}-build`],
    gates: ['gate1'],
    volumes: [cacheOf(PROJECT), cacheOf(`${PROJECT}2`)],
  })

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-build-cache-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

test('lab down removes the builder and its gate, and keeps the build cache', async t => {
  const home = tempHome(t)
  const built = builtLab()
  const { left } = built
  const down = await labDown(built.at(home), home, PROJECT, 'keep')
  assert.deepEqual(down, { kind: 'down', project: PROJECT, removed: [] })
  assert.deepEqual(left(), {
    builders: [],
    gates: [],
    volumes: [cacheOf(PROJECT), cacheOf(`${PROJECT}2`)],
  })
})

test("a purge removes the builder, its gate and the cache, also after a plain down, and no other lab's", async t => {
  const home = tempHome(t)
  const only = { builders: [], gates: [], volumes: [cacheOf(`${PROJECT}2`)] }
  const built = builtLab()
  const { left } = built
  const purged = await labDown(built.at(home), home, PROJECT, 'remove')
  assert.deepEqual(purged, { kind: 'down', project: PROJECT, removed: ['build cache'] })
  assert.deepEqual(left(), only)

  const later = builtLab()
  const engine = later.at(home)
  await labDown(engine, home, PROJECT, 'keep')
  assert.deepEqual((await labDown(engine, home, PROJECT, 'remove')).removed, ['build cache'])
  assert.deepEqual(later.left(), only)
  assert.deepEqual((await labDown(engine, home, PROJECT, 'remove')).removed, [])
})

test('uninstall removes the build caches of labs that are already down, and no other builder cache', async t => {
  const foreign = ['buildx_buildkit_mine0_state', 'buildx_buildkit_team-build0_state']
  const home = tempHome(t)
  const state = dockerState({ volumes: [cacheOf(PROJECT), ...foreign] })
  const { left } = state
  const results = await labDownAll(state.at(home), home)
  assert.deepEqual(results, [{ kind: 'down', project: PROJECT, removed: ['build cache'] }])
  assert.deepEqual(left().volumes, foreign)
})

test('kovo lab down keeps the cache and kovo lab down --purge removes it', async t => {
  const h = harness(t)
  const fates = []
  const fake = async (_engine, _home, project, buildCache) => {
    fates.push(buildCache)
    return { kind: 'down', project, removed: [] }
  }
  for (const flags of [[], ['--purge']]) {
    const args = ['lab', 'down', ...flags, '--json', '--repo', h.repo]
    const out = await h.cli(args, { setup: { labDown: fake } })
    assert.equal(out.envelope?.status, 'ok', out.stdout)
  }
  assert.deepEqual(fates, ['keep', 'remove'])
})

test('the advice for a stalled build says the cache is kept', () => {
  const subject = { image: 'app-a', dockerfile: 'Dockerfile', services: ['web'] }
  const activity = { step: '2/4', output: 'downloaded 1134/1135' }
  const { label } = buildProgress({ label: 'building' }, 960_000, false, subject, activity, 840_000)
  assert.match(label, /run `kovo lab down --json`, then boot again \(the build cache is kept/)
})

/** The answer of a proxy on 127.0.0.1 to `CONNECT authority`. */
const connectVia = (port, authority) =>
  new Promise((done, fail) => {
    const socket = net.connect(port, '127.0.0.1', () =>
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nhost: ${authority}\r\n\r\n`),
    )
    socket.once('data', chunk => {
      socket.destroy()
      done(Number(String(chunk).split(' ')[1]))
    })
    socket.on('error', fail)
  })

test('a sealed build on the cache a learning build filled reaches only the locked hosts', async t => {
  const root = tempHome(t)
  const home = join(root, 'home')
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    build: ..\n')
  const project = labProjectName(repo)
  const cache = cacheOf(project)
  const web = { build: { context: repo }, expose: ['3000'], networks: { default: null } }
  const networks = { default: { name: `${project}_default` } }
  const model = { name: project, services: { web }, networks }
  const { engine: state, left } = dockerState({ volumes: [cache] })
  const engine = {
    kovoProject: 'kovo',
    sandbox: idleSandbox(home),
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      const web = { Service: 'web', State: 'running', Health: '' }
      return ok(args.includes('ps') ? JSON.stringify(web) : '')
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return state.docker(args)
    },
  }
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  /** Boot, and return the calls and the config the build gate was started with. */
  const boot = async (reached = []) => {
    const calls = []
    const buildLog = reached
      .map(host => JSON.stringify({ kovoEgress: 'reached', phase: 'build', host, via: 'proxy' }))
      .join('\n')
    const ctx = {
      cwd: repo,
      now: () => 0,
      sleep: async () => {},
      runner: async () => assert.fail('a plain folder never runs git'),
    }
    const result = await labBoot(ctx, {
      ...{
        repo,
        labSource: async () => ({ kind: 'host', path: repo }),
        composeFile: LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
      },
      engine: withEgressFakes(engine, { calls, buildLog: `${buildLog}\n` }),
      rpc: async name => answers[name] ?? assert.fail(name),
      home,
      enableLocalLab: async () => assert.fail('consent given'),
      onProgress: () => {},
      knownProjectId: null,
      learnBuildHosts: false,
      fetch: async () => assert.fail('no network'),
    })
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    const run = calls.find(c => c[0] === 'run' && c.includes('-d'))
    const gate = JSON.parse(run[run.indexOf('-e') + 1].replace(/^KOVO_EGRESS_GATE=/, ''))
    return { calls: calls.map(c => c.join(' ')), gate }
  }

  const learning = await boot(['files.example'])
  assert.equal(learning.gate.beyond.kind, 'learn')
  assert.equal((await labDown(engine, home, project, 'keep')).kind, 'down')
  assert.deepEqual(left().volumes, [cache], 'the learning build left its cache')

  const sealed = await boot()
  assert.deepEqual(sealed.gate.beyond, { kind: 'follow', except: [] })
  const added = sealed.gate.allow.filter(h => !learning.gate.allow.includes(h))
  assert.deepEqual(added, ['files.example'], 'only the recorded host joined the allow list')
  // The same name, so buildx mounts the kept cache; the network it joins is new and has no route out.
  const created = sealed.calls.find(c => c.startsWith('buildx create '))
  assert.ok(created.includes(`--name ${project}-build `))
  assert.ok(created.includes(`network=${project}_kovo-build `))
  const network = sealed.calls.find(c => c.startsWith('network create '))
  assert.ok(network.includes(' --internal ') && network.endsWith(`${project}_kovo-build`))

  // That very policy on a real gate: a host outside the list is refused before any lookup.
  const asked = []
  const policy = {
    ...sealed.gate,
    port: 0,
    relays: [],
    dns: [],
    tls: null,
    http: null,
    resolve: [],
  }
  const gate = await startGate(
    policy,
    () => {},
    async host => {
      asked.push(host)
      return null
    },
  )
  t.after(() => gate.close())
  const { port } = gate.proxy.address()
  for (const host of ['cdn.example', 'sub.files.example', '169.254.169.254'])
    assert.equal(await connectVia(port, `${host}:443`), 403, host)
  assert.deepEqual(asked, [])
})
