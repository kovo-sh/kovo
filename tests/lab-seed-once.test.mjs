/**
 * A seed labelled `sh.kovo.one-shot: once` runs once per lab data (`packages/cli/src/lab-seed-once.mjs`): many seed scripts stop on
 * a database that is filled already, and a boot runs every other one-shot again. The fake engine keeps containers and volumes, and
 * its seed exits 1 when the volume holds its rows, as such a script does. Real boots and restarts; no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
const NET = { networks: { default: null } }
const needs = (service, condition) => ({ depends_on: { [service]: { condition, required: true } } })
const LABEL = value => ({ labels: { 'sh.kovo.one-shot': value } })
const DATA = [{ type: 'volume', source: 'data', target: '/var/lib/postgresql/data' }]
/** The app waits for the seed. */
const WAITED_ON = value => ({
  db: { image: 'postgres:16', volumes: DATA, ...NET },
  seed: { image: 'app-a', ...NET, ...needs('db', 'service_healthy'), ...LABEL(value) },
  web: {
    image: 'app-a',
    expose: ['3000'],
    ...NET,
    ...needs('seed', 'service_completed_successfully'),
  },
})
/** Nobody waits for the seed, which signs accounts up through the app. */
const THROUGH_THE_APP = value => ({
  db: { image: 'postgres:16', volumes: DATA, ...NET },
  seed: { image: 'app-a', ...NET, ...needs('web', 'service_started'), ...LABEL(value) },
  web: { image: 'app-a', expose: ['3000'], ...NET, ...needs('db', 'service_healthy') },
})

function computer(t, services) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-seed-once-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  const project = labProjectName(repo)
  const volume = `${project}_data`
  const model = {
    name: project,
    services,
    networks: { default: { name: `${project}_default` } },
    volumes: { data: { name: volume } },
  }
  /** `rows`: the containers; `volumes`: each with the times it was seeded; `webExits`: the app crashes at its start. */
  const it = { rows: new Map(), volumes: new Map(), seedRuns: 0, webExits: false, ups: [] }
  const run = name => {
    it.rows.set(name, { State: 'running', ExitCode: 0 })
    if (name === 'web' && it.webExits) it.rows.set(name, { State: 'exited', ExitCode: 1 })
    if (name !== 'seed') return
    it.seedRuns++
    const filled = it.volumes.get(volume)
    it.volumes.set(volume, filled + 1)
    it.rows.set(name, { State: 'exited', ExitCode: filled === 0 ? 0 : 1 })
  }
  const up = args => {
    it.ups.push(args)
    const at = args.indexOf('--no-deps')
    const known = Object.keys(model.services)
    const names = at === -1 ? known : args.slice(at + 1).filter(name => known.includes(name))
    if (!it.volumes.has(volume)) it.volumes.set(volume, 0)
    for (const name of ['db', 'seed', 'web'].filter(n => names.includes(n))) {
      if (it.rows.get(name)?.State === 'running') continue
      const waits = Object.entries(model.services[name].depends_on ?? {})
      const stuck = waits.some(
        ([on, { condition }]) =>
          condition === 'service_completed_successfully' &&
          names.includes(on) &&
          it.rows.get(on)?.ExitCode !== 0,
      )
      if (stuck) it.rows.set(name, { State: 'created', ExitCode: 0 })
      else run(name)
    }
    const failed = names.find(name => (it.rows.get(name)?.ExitCode ?? 0) !== 0)
    return failed === undefined ? ok() : fail(`container ${project}-${failed}-1 exited (1)`)
  }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) return up(args.slice(args.indexOf('up')))
      if (args.includes('down')) it.rows.clear()
      if (args.includes('logs')) return ok(`${args.at(-1)}: duplicate key value\n`)
      if (!args.includes('ps')) return ok()
      const rows = [...it.rows].map(([Service, row]) => ({ Service, Health: '', ...row }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('volume ls -q')) {
        if (it.volumesFail) return fail('volumes broke')
        return ok([...it.volumes.keys()].join('\n'))
      }
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const clock = { now: () => 0, sleep: async () => {} }
  const labSource = async () => ({ kind: 'host', path: repo })
  const shared = { repo, labSource, engine, home: join(root, 'home'), onProgress: () => {} }
  it.boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        ...shared,
        ...{ composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
        ...{ knownProjectId: null, learnBuildHosts: false },
        rpc: async name =>
          name === 'createProject'
            ? { id: '00000000-0000-4000-8000-0000000005ee' }
            : name === 'workspaceData'
              ? { projects: [] }
              : { hosts: [] },
      },
    )
  it.restart = () => labRestore({ ...clock, platform: 'linux' }, { ...shared, rpc: noProjects })
  /** The computer went down: nothing runs, and everything is there. */
  it.halt = () => {
    for (const [name, row] of it.rows)
      if (row.State === 'running') it.rows.set(name, { State: 'exited', ExitCode: 137 })
  }
  /** What `kovo lab down` deletes. */
  it.delete = () => {
    it.rows.clear()
    it.volumes.clear()
  }
  it.model = model
  return it
}
const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))

for (const [who, services] of Object.entries({
  'the app waits for': WAITED_ON,
  'nobody waits for': THROUGH_THE_APP,
}))
  test(`a seed ${who} runs once per lab data, and again after the data is deleted`, async t => {
    const lab = computer(t, services('once'))
    isReady(await lab.boot())
    isReady(await lab.boot())
    lab.halt()
    isReady(await lab.boot())
    lab.halt()
    isReady(await lab.restart())
    assert.equal(lab.seedRuns, 1)

    // Kovo itself can remove the containers of a lab and keep its volumes.
    lab.rows.clear()
    isReady(await lab.boot())
    lab.rows.clear()
    isReady(await lab.restart())
    assert.equal(lab.seedRuns, 1)
    // Whatever starts without the seed is named, Kovo's own services too: compose starts no other then.
    assert.ok(lab.ups.at(-2).includes('--no-deps') && lab.ups.at(-2).includes('kovo-ext'))

    lab.delete()
    isReady(await lab.boot())
    assert.equal(lab.seedRuns, 2)
  })

test('a seed that finished in a boot that failed later does not run again', async t => {
  const lab = computer(t, WAITED_ON('once'))
  lab.webExits = true
  const broken = await lab.boot()
  assert.equal(broken.kind, 'failed')
  assert.equal(lab.seedRuns, 1)
  lab.webExits = false
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 1)
})

test('a seed that failed runs again', async t => {
  const lab = computer(t, WAITED_ON('once'))
  lab.volumes.set(`${lab.model.name}_data`, 1)
  assert.equal((await lab.boot()).kind, 'failed')
  lab.volumes.set(`${lab.model.name}_data`, 0)
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})

test('without the label every boot runs the seed, and this one stops on its own rows', async t => {
  const lab = computer(t, WAITED_ON('true'))
  isReady(await lab.boot())
  lab.halt()
  const again = await lab.boot()
  assert.equal(again.kind, 'failed')
  assert.equal(lab.seedRuns, 2)
})

test('the label needs data in a named volume, and an engine that tells which volumes there are', async t => {
  const services = WAITED_ON('once')
  const lab = computer(t, { ...services, db: { image: 'postgres:16', ...NET } })
  const refused = await lab.boot()
  assert.equal(refused.kind, 'failed')
  assert.equal(refused.stage, 'validate')
  assert.match(
    refused.hint,
    /^seed is labelled `sh\.kovo\.one-shot: once`, but no service .* named volume/,
  )
  assert.equal(lab.seedRuns, 0)

  const silent = computer(t, services)
  isReady(await silent.boot())
  silent.volumesFail = true
  const unsure = await silent.boot()
  assert.equal(unsure.kind, 'failed')
  assert.match(unsure.hint, /could not list the lab's volumes: volumes broke/)
  assert.equal(silent.seedRuns, 1)
})
