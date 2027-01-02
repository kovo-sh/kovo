/**
 * Proof (P1 candidate 3): `kovo lab restore` runs `compose up` without `--no-build`. A lab file edited after a clean
 * boot to add a `build:` service (only safe build keys, so the shared policy passes) makes Compose build that image
 * with the engine's default builder on the open default bridge, around boot's sealed build gate (`startLabBuild`),
 * build-host allowlist and base-image plan. Correct: restore never builds outside the gate — it either refuses or
 * starts with `--no-build`. Fake engine and temp dirs only (no Docker, no outside network).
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
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-restore-build-'))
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
  const ups = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      verbs.push(rest[0])
      ups.push(rest)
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
  return { engine: withEgressFakes(engine), verbs, ups }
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

const restoreInput = (f, engine) => ({
  repo: f.repo,
  engine,
  rpc: noProjects,
  home: f.home,
  onProgress: () => {},
})

test('restore: a build service added after boot is never built by a plain compose up outside the build gate', async t => {
  const f = fixture(t)
  const { engine, verbs, ups } = engineFor(f)
  assert.equal((await boot(f, engine)).kind, 'ready', 'the clean lab boots')
  f.model.services.tool = {
    build: { context: join(f.repo, 'tool'), dockerfile: 'Dockerfile' },
    networks: { default: null },
  }
  verbs.length = 0
  ups.length = 0
  const result = await restore.labRestore(clock, restoreInput(f, engine))
  const ungated = ups.filter(rest => rest[0] === 'up' && !rest.includes('--no-build'))
  assert.deepEqual(
    ungated,
    [],
    `restore ran compose up able to build tool with the default builder: result=${result.kind} verbs=${verbs.join(',')}`,
  )
})

test('restore clean twin: an unchanged image-only lab restarts ready', async t => {
  const f = fixture(t)
  const { engine } = engineFor(f)
  assert.equal((await boot(f, engine)).kind, 'ready')
  const result = await restore.labRestore(clock, restoreInput(f, engine))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
})
