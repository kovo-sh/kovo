/**
 * A container keeps running the file it was started with. So a boot starts the services again that mount a file which changed since
 * the lab last came up (`packages/cli/src/lab-mounted-files.mjs`), in the lab's order and with their data kept, and `--force` starts
 * all of them again. The fake engine remembers which version of the file each container read when it started, and like the real
 * Compose its `up` leaves a running container alone. Real boots; no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { cmdLabBoot } from '../packages/cli/src/setup-lab-commands.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const NET = { networks: { default: null } }
const ORDER = ['db', 'stand-in', 'sidecar', 'seed', 'worker', 'web']

/**
 * An app whose lab mounts files. `it.started`: which services the last boot started, in order; `it.reads(service)`: the text of
 * the file its container runs with.
 */
function labOf(t, { at = '/', mounts = {}, more = {} } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-changed-file-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'shop')
  const write = (rel, text) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  write(LAB_COMPOSE_FILE, 'services:\n  web:\n    image: app-a\n')
  write('.kovo/stand-in.js', 'v1')
  write('.kovo/worker/jobs.js', 'v1')
  write('src/main.js', 'v1')
  const project = labProjectName(repo)
  // Where the engine sees the app: on some engines not where it lies on this computer.
  const seen = at === '/' ? repo : at
  const bind = (source, target) => ({ type: 'bind', source: `${seen}/${source}`, target })
  const files = {
    'stand-in': '.kovo/stand-in.js',
    worker: '.kovo/worker',
    ...mounts,
  }
  const service = name => ({
    image: 'app-a',
    ...NET,
    ...(files[name] === undefined ? {} : { volumes: [bind(files[name], '/app/file')] }),
    ...more[name],
  })
  const names = ORDER.filter(
    name => name !== 'sidecar' || more.sidecar !== undefined || files.sidecar,
  )
  const model = {
    name: project,
    services: Object.fromEntries(names.map(name => [name, service(name)])),
    networks: { default: { name: `${project}_default` } },
    secrets: { key: { file: `${seen}/.kovo/key.txt` } },
  }
  model.services.web.expose = ['3000']
  const it = {
    repo,
    write,
    model,
    rows: new Map(),
    started: [],
    stops: [],
    labels: [],
    upFails: false,
  }
  const fileOf = name => {
    const rel = files[name]
    if (rel === undefined) return null
    return readFileSync(join(repo, rel === '.kovo/worker' ? '.kovo/worker/jobs.js' : rel), 'utf8')
  }
  it.reads = name => it.rows.get(name)?.file
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async (args, options) => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('stop')) {
        const stopped = args.slice(args.indexOf('stop') + 1)
        assert.ok(options.input.length > 0, 'the stop knows no lab')
        it.stops.push(stopped)
        for (const name of stopped) if (it.rows.has(name)) it.rows.get(name).State = 'exited'
      }
      if (args.includes('up')) {
        for (const name of names) {
          if (it.rows.get(name)?.State === 'running') continue
          const { data = `data of ${name}` } = it.rows.get(name) ?? {}
          it.rows.set(name, { State: 'running', file: fileOf(name), data })
          it.started.push(name)
        }
        if (it.upFails) return { code: 1, stdout: '', stderr: 'container web exited (1)' }
      }
      if (!args.includes('ps')) return ok()
      const rows = [...it.rows].map(([Service, { State }]) => ({ Service, State, Health: '' }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd === `ps -aq --filter label=com.docker.compose.project=${project}`)
        return ok([...it.rows.keys()].map(name => `id-${name}\n`).join(''))
      if (args[0] === 'inspect' && cmd.includes('OOMKilled'))
        return ok(
          [...it.rows.keys()]
            .map(name => `id-${name} ${name} false 0 0001-01-01T00:00:00Z\n`)
            .join(''),
        )
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const home = join(root, 'home')
  it.mountsFile = join(home, 'labs', `${project}.mounts.json`)
  it.boot = async ({ force = false } = {}) => {
    Object.assign(it, { started: [], stops: [], labels: [] })
    const answers = {
      workspaceData: { projects: [] },
      createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
      registerLabVendorRoutes: { hosts: [] },
    }
    return labBoot(
      {
        cwd: repo,
        now: () => 0,
        sleep: async () => {},
        runner: async () => assert.fail('a plain folder never runs git'),
      },
      {
        ...{ repo, engine, home, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, force },
        labSource: async () => {
          await it.duringCopy?.()
          return { kind: 'host', path: seen }
        },
        rpc: async name => answers[name] ?? assert.fail(name),
        enableLocalLab: async () => assert.fail('consent given'),
        onProgress: p => it.labels.push(p.label),
        ...{ knownProjectId: null, learnBuildHosts: false },
        fetch: async () => assert.fail('no network'),
      },
    )
  }
  it.ready = async options => {
    const result = await it.boot(options)
    assert.equal(result.kind, 'ready', JSON.stringify(result))
  }
  return it
}

test('a changed mounted file starts its service again, and no other, with its data kept', async t => {
  const lab = labOf(t)
  await lab.ready()
  assert.deepEqual([lab.stops, lab.reads('stand-in')], [[], 'v1'], 'a first boot stops nothing')
  lab.rows.get('stand-in').data = 'written meanwhile'
  lab.write('.kovo/stand-in.js', 'v2')
  await lab.ready()
  assert.deepEqual([lab.stops, lab.started], [[['stand-in']], ['stand-in']])
  assert.equal(lab.reads('stand-in'), 'v2')
  assert.equal(lab.rows.get('stand-in').data, 'written meanwhile', 'the container was replaced')
  assert.ok(
    lab.labels.some(l => /waiting for stand-in to stop.*changed files/.test(l)),
    lab.labels,
  )
  await lab.ready()
  assert.deepEqual([lab.stops, lab.started], [[], []], 'the same change counted twice')
})

test('a change in a mounted folder, a new file in it and one that is gone count too', async t => {
  const lab = labOf(t)
  await lab.ready()
  const changes = [
    () => lab.write('.kovo/worker/jobs.js', 'v2'),
    () => lab.write('.kovo/worker/deep/new.js', 'new'),
    () => rmSync(join(lab.repo, '.kovo/worker/deep/new.js')),
  ]
  for (const change of changes) {
    change()
    await lab.ready()
    assert.deepEqual(lab.started, ['worker'], String(change))
  }
  lab.write('src/main.js', 'v2')
  await lab.ready()
  assert.deepEqual(lab.started, [], 'nobody mounts that file')
})

test('several services start again in the order of the lab', async t => {
  const lab = labOf(t, { mounts: { web: '.kovo/stand-in.js' } })
  await lab.ready()
  lab.write('.kovo/stand-in.js', 'v2')
  await lab.ready()
  assert.deepEqual(lab.started, ['stand-in', 'web'])
})

test('a service in the network of one that starts again starts again with it', async t => {
  const lab = labOf(t, { more: { sidecar: { network_mode: 'service:stand-in', networks: {} } } })
  await lab.ready()
  lab.write('.kovo/stand-in.js', 'v2')
  await lab.ready()
  assert.deepEqual(lab.started, ['stand-in', 'sidecar'])
})

test('a file handed over as a secret, and one mounted through a link in the app, count', async t => {
  const lab = labOf(t, {
    mounts: { web: 'conf/app.js' },
    more: { seed: { secrets: [{ source: 'key', target: '/run/secrets/key' }] } },
  })
  lab.write('.kovo/key.txt', 'one')
  symlinkSync('src', join(lab.repo, 'conf'))
  lab.write('src/app.js', 'v1')
  await lab.ready()
  lab.write('.kovo/key.txt', 'two')
  await lab.ready()
  assert.deepEqual(lab.started, ['seed'])
  lab.write('src/app.js', 'v2')
  await lab.ready()
  assert.deepEqual([lab.started, lab.reads('web')], [['web'], 'v2'])
})

test('when Kovo cannot tell what changed, every service that mounts something of the app starts again', async t => {
  const lab = labOf(t)
  await lab.ready()
  // As after an update from a Kovo that did not keep it.
  rmSync(lab.mountsFile)
  await lab.ready()
  assert.deepEqual(lab.started, ['stand-in', 'worker'])
  const packages = labOf(t, { mounts: { web: 'node_modules/lib.js' } })
  packages.write('node_modules/lib.js', 'v1')
  await packages.ready()
  await packages.ready()
  assert.deepEqual(packages.started, ['web'], 'Kovo does not look into that folder')
})

test('--force starts every service of the lab again', async t => {
  const lab = labOf(t)
  await lab.ready()
  await lab.ready({ force: true })
  assert.deepEqual(lab.started, Object.keys(lab.model.services))
  assert.ok(lab.labels.some(l => /waiting for the lab to stop/.test(l)))
})

test('an engine that reads the app elsewhere, and an edit made while Kovo copies the app for it', async t => {
  const lab = labOf(t, { at: '/var/lib/kovo/apps/shop' })
  lab.duringCopy = () => lab.write('.kovo/stand-in.js', 'v2')
  await lab.ready()
  lab.duringCopy = undefined
  await lab.ready()
  assert.deepEqual(lab.started, ['stand-in'], 'the copy may not have the edit')
  await lab.ready()
  assert.deepEqual(lab.started, [])
})

test('a start that failed leaves the change open for the next one', async t => {
  const lab = labOf(t)
  await lab.ready()
  lab.write('.kovo/stand-in.js', 'v2')
  lab.upFails = true
  assert.equal((await lab.boot()).kind, 'failed')
  lab.upFails = false
  await lab.ready()
  assert.deepEqual(lab.started, ['stand-in'])
})

test('kovo lab boot hands --force to the boot', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'))
  writeFileSync(join(h.repo, LAB_COMPOSE_FILE), 'services: {}\n')
  const forced = []
  const labBootFake = async (ctx, input) => {
    forced.push(input.force)
    return h.setup.labBoot(ctx, input)
  }
  const ctx = createContext({
    ...{ env: {}, cwd: h.repo, homedir: dirname(h.home), platform: 'linux' },
    runner: async command => assert.fail(command),
    ...{ stdout: () => {}, stderr: () => {} },
  })
  for (const force of [true, undefined])
    await cmdLabBoot(ctx, { json: true, repo: h.repo, force }, { ...h.setup, labBoot: labBootFake })
  assert.equal(forced[0], true)
  assert.ok(forced.slice(1).every(value => value === false))
})
