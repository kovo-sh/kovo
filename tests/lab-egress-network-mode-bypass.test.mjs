/**
 * Proof (P1 candidate): a lab reaches only hosts someone allowed. A non-entry lab service that sets
 * `network_mode: bridge` sits on the engine's default bridge, outside every lab network the egress gate seals, so it
 * would have a direct, unlogged route out. Boot must refuse such a lab file rather than report it ready.
 * Fake engine and temp dirs only (no Docker, no outside network).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const CLI = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const lab = await import(pathToFileURL(join(CLI, 'src', 'lab-boot.mjs')).href)
const PROJECT_ID = '00000000-0000-4000-8000-0000000000ea'
const KOVO_ID = 'kovo0000eaea'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** A repo whose lab has entry `web` plus a `worker` that may opt out of the lab networks via `network_mode`. */
function fixture(t, worker) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-netmode-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app\n')
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ externalServices: [] }))
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: {
      web: { image: 'app:1', networks: { default: null }, expose: ['3000'] },
      worker: { image: 'app:1', command: ['node', 'worker.js'], ...worker },
    },
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home: join(user, '.kovo-home'), project, model }
}

function engineFor(f) {
  const overrides = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (args.includes('-')) overrides.push(options?.input?.toString() ?? '')
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'up' || rest[0] === 'build') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      if (rest[0] === 'logs') return ok('web log\n')
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter')) return ok('')
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume', 'info'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine: withEgressFakes(engine), overrides }
}

function boot(f, engine) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now: () => 0,
      sleep: async () => {},
      runner: async () => assert.fail('a plain folder never runs git'),
    },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      engine,
      rpc: async name =>
        name === 'createProject'
          ? { id: PROJECT_ID }
          : name === 'registerLabVendorRoutes'
            ? { hosts: [] }
            : name === 'workspaceData'
              ? { projects: [] }
              : assert.fail(name),
      home: f.home,
      enableLocalLab: async () => assert.fail('consent already given'),
      onProgress: () => {},
      knownProjectId: null,
    },
  )
}

test('clean twin: a worker on the lab network boots ready behind the sealed egress gate', async t => {
  const f = fixture(t, { networks: { default: null } })
  const { engine } = engineFor(f)
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
})

test('a non-entry service with network_mode: bridge is refused, since it would bypass the egress gate', async t => {
  const f = fixture(t, { network_mode: 'bridge' })
  const { engine, overrides } = engineFor(f)
  const result = await boot(f, engine)
  const up = overrides.at(-1)
  assert.notEqual(
    result.kind,
    'ready',
    `boot reported ready while worker runs on the default bridge with a direct route out; up override networks: ${
      up ? JSON.stringify(JSON.parse(up.replaceAll('!reset []', '"RESET"')).networks) : 'none'
    }`,
  )
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.match(result.hint, /network_mode/)
})

// --- Regression cases beyond the proof: every other way out, and teardown when a lab network is not sealed.

const restore = await import(pathToFileURL(join(CLI, 'src', 'lab-restore.mjs')).href)
const egress = await import(pathToFileURL(join(CLI, 'src', 'lab-egress.mjs')).href)

/** {@link engineFor} with egress-fake options, answering `compose down` and recording every compose verb. */
function engineWith(f, egressOptions) {
  const { engine: inner, overrides } = engineFor(f)
  const verbs = []
  const base = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      verbs.push({ verb: rest[0], stdin: options?.input?.toString() ?? null })
      return rest[0] === 'down' ? ok() : inner.compose(args, options)
    },
    docker: inner.docker,
  }
  /** The gate starts first, alone: that `up` creates the networks, so it is the one a teardown follows. */
  const gateUp = stdin => {
    verbs.push({ verb: 'up', stdin })
    return ok()
  }
  return { engine: withEgressFakes(base, { ...egressOptions, gateUp }), overrides, verbs }
}

for (const mode of ['default', 'container:kovo', 'host', 'service:missing']) {
  test(`a non-entry service with network_mode: ${mode} is refused at validate`, async t => {
    const f = fixture(t, { network_mode: mode })
    const result = await boot(f, engineFor(f).engine)
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.equal(result.stage, 'validate')
    assert.match(result.hint, /network_mode/)
  })
}

test('clean twins: network_mode none and service:<lab service> stay inside the lab and boot ready', async t => {
  for (const mode of ['none', 'service:web']) {
    const f = fixture(t, { network_mode: mode })
    const result = await boot(f, engineFor(f).engine)
    assert.equal(result.kind, 'ready', `${mode}: ${JSON.stringify(result)}`)
  }
})

test('egressOverride refuses to write an override around a service with a bypassing network_mode', () => {
  const model = {
    services: { web: { networks: { default: null } }, worker: { network_mode: 'bridge' } },
    networks: { default: { name: 'p_default' } },
  }
  const nets = {
    default: {
      subnet: '10.0.0.0/24',
      ipRange: '10.0.0.0/25',
      gateway: '10.0.0.1',
      gate: '10.0.0.2',
    },
  }
  assert.throws(
    () => egress.egressOverride('{}', model, [], nets, { kind: 'off' }),
    /worker use a network_mode outside the sealed lab networks/,
  )
})

test('boot: a lab network left with a route out after up is torn down before the boot fails', async t => {
  const f = fixture(t, { networks: { default: null } })
  const { engine, verbs } = engineWith(f, { internal: () => false })
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'start')
  assert.match(result.hint, /still have a direct route out/)
  const down = verbs.find(v => v.verb === 'down')
  assert.ok(down, 'compose down ran')
  assert.match(down.stdin ?? '', /kovo-egress/, 'down sees the gate service from the up override')
  assert.ok(verbs.findIndex(v => v.verb === 'up') < verbs.indexOf(down))
})

test('restore: a lab whose networks come back with a route out is torn down and never reported ready', async t => {
  const f = fixture(t, { networks: { default: null } })
  let open = false
  const { engine, verbs } = engineWith(f, { internal: () => !open })
  assert.equal((await boot(f, engine)).kind, 'ready')
  open = true
  verbs.length = 0
  const result = await restore.labRestore(
    { now: () => 0, sleep: async () => {} },
    { repo: f.repo, engine, rpc: noProjects, home: f.home, onProgress: () => {} },
  )
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'start')
  assert.match(result.hint, /still have a direct route out/)
  assert.deepEqual(
    verbs.map(v => v.verb),
    ['config', 'up', 'down'],
  )
})

test('restore: a lab file changed to a bypassing network_mode since the boot is refused before up', async t => {
  const f = fixture(t, { networks: { default: null } })
  const { engine, verbs } = engineWith(f, {})
  assert.equal((await boot(f, engine)).kind, 'ready')
  f.model.services.worker = { image: 'app:1', network_mode: 'bridge' }
  verbs.length = 0
  const result = await restore.labRestore(
    { now: () => 0, sleep: async () => {} },
    { repo: f.repo, engine, rpc: noProjects, home: f.home, onProgress: () => {} },
  )
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'validate')
  assert.match(result.hint, /worker.*network_mode/)
  assert.ok(!verbs.some(v => v.verb === 'up'), 'nothing started')
})

test('restore clean twin: a sealed lab restarts ready', async t => {
  const f = fixture(t, { networks: { default: null } })
  const { engine } = engineWith(f, {})
  assert.equal((await boot(f, engine)).kind, 'ready')
  const result = await restore.labRestore(
    { now: () => 0, sleep: async () => {} },
    { repo: f.repo, engine, rpc: noProjects, home: f.home, onProgress: () => {} },
  )
  assert.equal(result.kind, 'ready', JSON.stringify(result))
})
