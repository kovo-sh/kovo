/**
 * Every container Kovo itself adds to a lab ends at once when it is told to stop. A program as PID 1 ignores a stop signal that it has
 * no handler for, and then Docker waits 10 seconds and kills it. When the computer shuts down, that time is missing for the app's
 * database. So all of them run under the engine's init. The health checks of the same services are here too: each starts a program, so
 * they run every second only until the service is up. Fake engine and temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  currentOverride,
  EGRESS_SERVICE,
  readOverride,
  startBuildGate,
} from '../packages/cli/src/lab-egress.mjs'
import { readLabRecord } from '../packages/cli/src/lab-record.mjs'
import { publishPorts } from '../packages/cli/src/lab-vm.mjs'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** The override and the `docker run` calls of a boot of `services` that fails at its start. */
async function startOf(t, services, manifest = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-stops-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify(manifest))
  const project = labProjectName(repo)
  const networks = { default: { name: `${project}_default` } }
  const model = { name: project, services, networks }
  const calls = []
  let override = null
  const engine = withEgressFakes(
    {
      kovoProject: 'kovo',
      compose: async (args, options) => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        if (!args.includes('up')) return ok()
        override = options.input.toString()
        return { code: 1, stdout: '', stderr: 'the test ends here' }
      },
      docker: async args => ok(args.join(' ').startsWith('ps -q --filter') ? 'kovo0000f00d\n' : ''),
    },
    { calls },
  )
  const result = await labBoot(
    { cwd: repo, now: () => 0, sleep: async () => {}, runner: async () => assert.fail('git') },
    {
      ...{ repo, engine, home: join(root, 'home'), composeFile: LAB_COMPOSE_FILE },
      ...{ service: 'web', port: 3000, knownProjectId: null, learnBuildHosts: false, force: false },
      labSource: async () => ({ kind: 'host', path: repo }),
      rpc: async () => ({ projects: [] }),
      ...{ enableLocalLab: async () => assert.fail('consent'), onProgress: () => {} },
      fetch: async () => assert.fail('no network'),
    },
  )
  assert.ok(override !== null, JSON.stringify(result))
  return { override, runs: calls.filter(args => args[0] === 'run') }
}

/** Every second until the first success, then every 10 s: what a lab that runs for days costs. */
const TIMING = { interval: '10s', timeout: '2s', start_period: '60s', start_interval: '1s' }
/** The services with a health check, each with Kovo's one timing. */
const checked = services =>
  Object.keys(services).filter(name => {
    if (services[name].healthcheck === undefined) return false
    const { test: command, ...timing } = services[name].healthcheck
    assert.deepEqual(timing, TIMING, name)
    // `kovo lab boot` runs these itself, as they are written here.
    assert.ok(command[0] === 'CMD' && !command.join().includes('$'), name)
    return true
  })

const WEB = { image: 'app-a', expose: ['3000'], networks: { default: null } }

test("every service that Kovo adds to a lab has the engine's init, and the app's own keep what they say", async t => {
  const signIn = {
    signIn: {
      accounts: [{ email: 'ada@app-a.test', password: 'lab-ada' }],
      google: { redirectUris: ['/auth/callback'] },
    },
  }
  for (const manifest of [{}, signIn]) {
    const { override } = await startOf(t, { web: WEB, db: { ...WEB, init: false } }, manifest)
    const { services } = readOverride(override)
    const { web, db, ...added } = services
    assert.deepEqual(checked(services).sort(), [EGRESS_SERVICE, 'kovo-ext'])
    for (const [name, service] of Object.entries(added)) assert.equal(service.init, true, name)
    // An image whose own init has to be PID 1 would not start under another one.
    for (const service of [web, db]) assert.ok(!Object.hasOwn(service, 'init'))
  }
})

test("so has each service of the lab's Supabase", async t => {
  const { repo, home } = await booted(t, MANIFEST)
  const { override } = readLabRecord(home, labProjectName(repo)).restore
  const { web, ...added } = readOverride(override).services
  assert.ok(Object.keys(added).filter(name => name.includes('supabase')).length > 8)
  for (const [name, service] of Object.entries(added)) assert.equal(service.init, true, name)
  assert.ok(!Object.hasOwn(web, 'init'))
  const names = ['db', 'auth', 'storage', 'rest', 'kong'].map(name => `supabase-${name}`)
  const checks = checked(added)
  for (const name of names) assert.ok(checks.includes(name), `${name}: ${checks}`)
})

test('so has every container Kovo starts by itself beside the lab', async t => {
  const { runs } = await startOf(t, { web: WEB })
  const buildGates = []
  const docker = withEgressFakes({ kovoProject: 'kovo', docker: async () => ok() }, { buildGates })
  const gate = await startBuildGate({ now: () => 0, sleep: async () => {} }, docker, {
    ...{ project: 'p', externalServices: [], reach: { kind: 'locked', hosts: [] }, fakedHosts: [] },
    ...{ network: 'p_kovo-build', net: { gate: '10.9.9.254' }, deadline: 0 },
  })
  assert.equal(gate.kind, 'started')
  assert.deepEqual(
    buildGates.map(({ container_name, init }) => [container_name, init]),
    [['p-kovo-egress-build', true]],
  )
  const relays = []
  const Ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '3000' }] }
  const vmDocker = async args => {
    relays.push(args)
    if (args[0] === 'inspect') return ok(JSON.stringify([{ NetworkSettings: { Ports } }]))
    return ok(args[0] === 'ps' && args[1] === '-q' ? 'web0001\n' : '')
  }
  await publishPorts(vmDocker, 'p', async () => ({ kind: 'ok' }), 'kovo')
  const lasting = [...runs, ...relays].filter(args => args[0] === 'run' && args.includes('-d'))
  const names = lasting.map(args => args[args.indexOf('--name') + 1])
  for (const part of ['kovo-host-check', 'kovo-relay'])
    assert.ok(
      names.some(name => name.includes(part)),
      `${part} did not start: ${names}`,
    )
  for (const args of lasting) assert.ok(args.includes('--init'), args.slice(0, 8).join(' '))
})

test('a lab that an older Kovo started gets a gate that stops and rarer health checks, when it starts again', () => {
  const healthcheck = { test: ['CMD', 'true'], interval: '1s', timeout: '2s', start_period: '60s' }
  const older = JSON.stringify({
    services: { web: {}, [EGRESS_SERVICE]: { image: 'gate', healthcheck } },
    networks: {},
  })
  const { services } = readOverride(currentOverride(older))
  assert.equal(services[EGRESS_SERVICE].init, true)
  assert.deepEqual(services[EGRESS_SERVICE].healthcheck, { test: ['CMD', 'true'], ...TIMING })
  assert.ok(!Object.hasOwn(services.web, 'healthcheck'))
})
