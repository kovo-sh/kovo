/**
 * Proof (P1 candidate): `kovo lab restore` runs the network seal check on the compose model normalized WITH the
 * recorded egress override on stdin. Real `docker compose -f - config` merges that override, whose `networks` adds the
 * gate's own `kovo-egress-out` network (declared `{}`, deliberately not internal: it is the gate's only route out).
 * Boot checks the base model (no gate network), so a sealed lab boots ready; restore must also come back ready
 * instead of reading the gate's own network as a route around the gate and tearing the lab down.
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
const GATE_NET = 'kovo-egress-out'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

function fixture(t) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-restore-seal-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app\n')
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ externalServices: [] }))
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: { web: { image: 'app:1', networks: { default: null }, expose: ['3000'] } },
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home: join(user, '.kovo-home'), project, model }
}

/** The override's top-level `networks` keys, as compose would merge them (YAML tags stubbed to JSON). */
function overrideNetworks(stdin) {
  const doc = JSON.parse(stdin.replaceAll('!reset []', '"RESET"').replaceAll('!override', ''))
  return doc?.networks ?? {}
}

function engineFor(f) {
  const verbs = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      const stdin = args.includes('-') ? (options?.input?.toString() ?? '') : null
      verbs.push(rest[0])
      if (rest[0] === 'config') {
        // Like real compose: a stdin override's networks are merged into the normalized model with project names.
        const extra = stdin === null || !stdin.includes(GATE_NET) ? {} : overrideNetworks(stdin)
        const merged = { ...f.model.networks }
        for (const key of Object.keys(extra))
          merged[key] = { name: `${f.project}_${key}`, ...(extra[key] ?? {}) }
        return ok(JSON.stringify({ ...f.model, networks: merged }))
      }
      if (rest[0] === 'up' || rest[0] === 'build' || rest[0] === 'down') return ok()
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
  // Docker reports the lab networks internal (the override sets `internal: true`) and the gate's out network not.
  const internal = name => !name.endsWith(`_${GATE_NET}`)
  return { engine: withEgressFakes(engine, { internal }), verbs }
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

test('restore of a sealed lab running the egress gate comes back ready (gate out-network is not a lab route out)', async t => {
  const f = fixture(t)
  const { engine, verbs } = engineFor(f)
  const booted = await boot(f, engine)
  assert.equal(booted.kind, 'ready', `clean twin boot: ${JSON.stringify(booted)}`)
  const record = lab.readLabRecord(f.home, f.project)
  assert.ok(record?.restore, 'boot recorded how to restore')
  const gateNet = overrideNetworks(record.restore.override)[GATE_NET]
  assert.ok(
    gateNet !== undefined && gateNet.internal !== true,
    'premise: override declares a non-internal gate out-network',
  )
  verbs.length = 0
  const result = await restore.labRestore(
    { now: () => 0, sleep: async () => {} },
    { repo: f.repo, engine, rpc: noProjects, home: f.home, onProgress: () => {} },
  )
  assert.equal(
    result.kind,
    'ready',
    `restore torn down (compose verbs ${verbs.join(',')}): ${JSON.stringify(result)}`,
  )
  assert.ok(!verbs.includes('down'), 'restore never stops the lab it just started')
})
