/**
 * Proof (P1 candidate): `kovo lab restore` re-reads the current lab compose file before `compose up`, so it must
 * refuse everything a boot refuses, not only a bypassing `network_mode`. A lab file edited after a clean boot to run a
 * service privileged, with the Docker socket, or in the host pid namespace must never be restarted.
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
const restore = await import(pathToFileURL(join(CLI, 'src', 'lab-restore.mjs')).href)
const PROJECT_ID = '00000000-0000-4000-8000-0000000000eb'
const KOVO_ID = 'kovo0000ebeb'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const clock = { now: () => 0, sleep: async () => {} }

function fixture(t) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-restore-policy-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app\n')
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ externalServices: [] }))
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: {
      web: { image: 'app:1', networks: { default: null }, expose: ['3000'] },
      worker: { image: 'app:1', command: ['node', 'worker.js'], networks: { default: null } },
    },
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home: join(user, '.kovo-home'), model }
}

/** Fake engine answering compose/docker like a healthy lab; records every compose verb. */
function engineFor(f) {
  const verbs = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      verbs.push(rest[0])
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (['up', 'build', 'down'].includes(rest[0])) return ok()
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
  return { engine: withEgressFakes(engine), verbs }
}

function boot(f, engine) {
  return lab.labBoot(
    { cwd: f.repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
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

const EDITS = {
  'privileged: true': { privileged: true },
  'a docker.sock bind': {
    volumes: [{ type: 'bind', source: '/var/run/docker.sock', target: '/var/run/docker.sock' }],
  },
  'pid: host': { pid: 'host' },
}

for (const [label, edit] of Object.entries(EDITS)) {
  test(`restore: a lab file edited after boot to add ${label} is refused before up, as boot refuses it`, async t => {
    const f = fixture(t)
    const { engine, verbs } = engineFor(f)
    assert.equal((await boot(f, engine)).kind, 'ready', 'the clean lab boots')
    Object.assign(f.model.services.worker, edit)
    // Parity anchor: a fresh boot of the edited file is refused at validate.
    const reboot = await boot(f, engineFor(f).engine)
    assert.equal(reboot.kind, 'failed', `boot refuses ${label}: ${JSON.stringify(reboot)}`)
    assert.equal(reboot.stage, 'validate')
    verbs.length = 0
    const result = await restore.labRestore(clock, {
      repo: f.repo,
      rpc: noProjects,
      engine,
      home: f.home,
      onProgress: () => {},
    })
    assert.ok(
      !verbs.includes('up'),
      `restore ran compose up on a lab with ${label}: verbs=${verbs.join(',')}`,
    )
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.equal(result.stage, 'validate')
  })
}

test('restore clean twin: an unchanged sealed lab restarts ready', async t => {
  const f = fixture(t)
  const { engine } = engineFor(f)
  assert.equal((await boot(f, engine)).kind, 'ready')
  const result = await restore.labRestore(clock, {
    repo: f.repo,
    rpc: noProjects,
    engine,
    home: f.home,
    onProgress: () => {},
  })
  assert.equal(result.kind, 'ready', JSON.stringify(result))
})

// Parity beyond the proof: every other boot refusal (a gate-bypassing network_mode, the egress gate's own names, a lab
// subnet the gate cannot own) is refused identically by a restore, from the one shared `validateLabCompose` gate.
const MODEL_EDITS = {
  'network_mode: bridge': model => {
    model.services.worker = { image: 'app:1', network_mode: 'bridge' }
  },
  'network_mode: host': model => {
    model.services.worker = { image: 'app:1', network_mode: 'host' }
  },
  'a service named kovo-egress': model => {
    model.services['kovo-egress'] = { image: 'app:1', networks: { default: null } }
  },
  'a lab network with its own ipam subnet': model => {
    model.networks.default.ipam = { config: [{ subnet: '172.30.0.0/24' }] }
  },
}

for (const [label, edit] of Object.entries(MODEL_EDITS)) {
  test(`restore parity: ${label} is refused by restore with the same validate failure a boot gives`, async t => {
    const f = fixture(t)
    const { engine, verbs } = engineFor(f)
    assert.equal((await boot(f, engine)).kind, 'ready', 'the clean lab boots')
    edit(f.model)
    const reboot = await boot(f, engineFor(f).engine)
    assert.equal(reboot.kind, 'failed', `boot refuses ${label}: ${JSON.stringify(reboot)}`)
    assert.equal(reboot.stage, 'validate')
    verbs.length = 0
    const result = await restore.labRestore(clock, {
      repo: f.repo,
      rpc: noProjects,
      engine,
      home: f.home,
      onProgress: () => {},
    })
    assert.ok(
      !verbs.includes('up'),
      `restore ran compose up on a lab with ${label}: verbs=${verbs.join(',')}`,
    )
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.equal(result.stage, 'validate')
    assert.equal(result.fixBy, reboot.fixBy)
    assert.equal(result.hint, reboot.hint, 'restore and boot refuse with one hint')
    assert.deepEqual(result.services, reboot.services)
  })
}
