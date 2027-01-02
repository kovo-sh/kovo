/**
 * `KOVO_LAB_COPIES=1` starts the lab copy gate beside the Kovo server (`packages/cli/src/lab-copy-gate.mjs`), and `kovo lab boot`
 * writes down the labs it may copy. Without the switch, or where Kovo has no machine of its own, the stack is what it was.
 *
 * Docker is a fake that knows compose files, containers and volumes, but the program that changes the record runs for real, in
 * a temp folder that stands for the volume. What it writes is read by the gate's own code. No Docker, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { runCli } from '../packages/cli/src/cli.mjs'
import {
  LAB_COMPOSE_FILE,
  labBoot,
  labDown,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { labAlias } from '../packages/cli/src/lab-engine.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { GATE_IMAGE } from '../packages/cli/src/node-image.mjs'
import { compose, resolveStackConfig } from '../packages/cli/src/stack-engine.mjs'
import {
  BUNDLED_COMPOSE,
  materializeStack,
  renderPinFile,
  stackPaths,
  writeAtomic,
  writeState,
} from '../packages/cli/src/stack-files.mjs'
import { LAB_COPY_GATE_MEMORY_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import { isLabName } from '../src/domain/lab-copies.ts'
import { recordedLab } from '../src/server/runtime/lab-copy-gate/lab-record.ts'
import { readSettings } from '../src/server/runtime/lab-copy-gate/settings.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { fittingRunner } from './helpers/windows-command-line.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const GATE = 'lab-copy-gate'
const GATE_ID = '9a7e'.padEnd(64, '0')
const VOLUMES = ['kovo_lab_copies_record', 'kovo_lab_copies_state']
const UP = ['up', '-d', '--no-build']

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-copies-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The volume with the record, and the container that writes it: its real program, in this folder. */
function recordVolume(dir) {
  const file = join(dir, 'labs.json')
  return {
    dir,
    file,
    labs: () => (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).labs : null),
    write(args, input) {
      const words = args.slice(args.indexOf('--entrypoint'))
      assert.deepEqual(words.slice(3, 6), ['/given/lock', 'node', '-e'])
      const wrote = spawnSync(process.execPath, words.slice(5), { cwd: dir, input })
      return { code: wrote.status, stdout: '', stderr: String(wrote.stderr) }
    },
  }
}

/** The files compose got as one model: maps join, lists add up, as compose does it. */
function modelOf(texts) {
  const join = (a, b) => {
    if (Array.isArray(a) && Array.isArray(b)) return [...a, ...b]
    if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return b ?? a
    const both = Object.keys(b).map(key => [key, key in a ? join(a[key], b[key]) : b[key]])
    return { ...a, ...Object.fromEntries(both) }
  }
  return texts.map(text => yaml.load(text)).reduce(join)
}

/** A Kovo home and a Docker. `answer(words)` may answer a command in place of the fake. */
function kovo(t, { engine = 'wsl-kovo', answer = () => undefined } = {}) {
  const home = tempDir(t)
  const record = recordVolume(tempDir(t))
  const paths = stackPaths(home)
  const calls = []
  const said = []
  const volumes = new Set()
  const ups = []
  const runner = fittingRunner(async (command, args, { env, input }) => {
    // Compose's files, on their way into the distro: this Docker reads them here.
    if (command === 'wsl') return ok()
    assert.equal(command, 'docker')
    const words = args[0] === 'compose' ? args.slice(args.lastIndexOf('-f') + 2) : args
    calls.push(args[0] === 'compose' ? `compose ${words.join(' ')}` : args.join(' '))
    const answered = answer(words)
    if (answered !== undefined) return answered
    if (args[0] === 'compose') {
      if (words[0] === 'up') {
        const files = args.flatMap((arg, i) => (args[i - 1] === '-f' ? [arg] : []))
        ups.push({ args, env, model: modelOf(files.map(file => readFileSync(file, 'utf8'))) })
      }
      return ok()
    }
    if (args[0] === 'run' && args.includes('flock')) return record.write(args, input)
    if (args[0] === 'volume' && args[1] === 'create') volumes.add(args.at(-1))
    if (args[0] === 'volume' && args[1] === 'rm') for (const name of args) volumes.delete(name)
    return ok()
  })
  const run = async (command, env = {}) => {
    calls.length = 0
    said.length = 0
    const ctx = {
      ...{ env, homedir: home, platform: 'linux', installSource: () => ({ kind: 'package' }) },
      ...{ runner, err: line => said.push(line), now: () => 0 },
      stackRuntime: {
        engine,
        dockerArgv: args => ['docker', ...args],
        composeArgv: args => ['docker', 'compose', ...args],
        publish: async () => ({ kind: 'ok' }),
      },
    }
    const config = resolveStackConfig(ctx, home)
    if (command[0] === 'up') {
      materializeStack(home)
      writeAtomic(paths.pin, renderPinFile(config))
      writeState(home, { project: config.project, kovoImage: config.kovoImage })
    }
    const result = await compose(ctx, config, command)
    return { result, calls: [...calls], said: said.join('\n'), up: ups.at(-1), config }
  }
  return { home, paths, record, volumes, run }
}
const ON = { KOVO_LAB_COPIES: '1' }
const aboutCopies = calls => calls.filter(call => /copies|copy|flock/.test(call))

test('without the switch the whole stack is today’s: files, model, commands and messages', async t => {
  const outcomes = []
  for (const env of [{}, { KOVO_LAB_COPIES: '' }, { KOVO_LAB_COPIES: '0' }]) {
    const k = kovo(t)
    const up = await k.run(UP, env)
    const pin = renderPinFile(up.config)
    const today = modelOf([readFileSync(BUNDLED_COMPOSE, 'utf8'), pin])
    assert.deepEqual(up.up.model, today)
    assert.deepEqual(Object.keys(today.services), ['docker-proxy', 'kovo'])
    const files = up.up.args.filter((_, i, all) => all[i - 1] === '-f')
    assert.deepEqual(files, [k.paths.compose, k.paths.pin])
    const down = await k.run(['down'], env)
    assert.deepEqual([up.said, down.said, ...k.volumes], ['', ''])
    assert.deepEqual(aboutCopies([...up.calls, ...down.calls]), [])
    assert.deepEqual(readdirSync(k.home).sort(), [
      ...['compose.kovo-cli.yml', 'docker', 'docker-compose.yml', 'kovo-cli.json'],
    ])
    outcomes.push([up.calls, down.calls])
  }
  assert.deepEqual(outcomes[1], outcomes[0])
  assert.deepEqual(outcomes[2], outcomes[0])
})

for (const engine of ['wsl-kovo', 'kovo-vm', 'Kovo Colima profile'])
  test(`with the switch the gate is a closed-off service of its own (${engine})`, async t => {
    const k = kovo(t, { engine })
    const { up, said, config } = await k.run(UP, ON)
    assert.equal(said, '')
    const { [GATE]: gate, ...services } = up.model.services
    // The engine ends the gate at the one registered number, without swap, and Node never ends itself before that.
    const memory = LAB_COPY_GATE_MEMORY_BYTES / 2 ** 20
    const { KOVO_COPIES_GIVEN, ...env } = gate.environment
    assert.match(KOVO_COPIES_GIVEN, /^[0-9a-f]{64}$/)
    assert.deepEqual(env, {})
    assert.deepEqual(
      { ...gate, environment: undefined },
      {
        image: config.kovoImage,
        command: [
          ...['node', `--max-old-space-size=${memory}`],
          ...['/app/src/server/runtime/lab-copy-gate/main.ts', '/given/settings.json'],
        ],
        ...{ mem_limit: `${memory}m`, memswap_limit: `${memory}m` },
        ...{ restart: 'unless-stopped', init: true, user: '0:0', read_only: true },
        ...{ cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'] },
        ...{ environment: undefined, healthcheck: { disable: true } },
        volumes: [
          '${KOVO_DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock',
          ...['lab_copies_record:/given:ro', 'lab_copies_state:/state'],
        ],
        networks: ['lab_copies_gate'],
      },
    )
    // Beside it, the server gets two networks and an address, and nothing else of the stack changes.
    const { networks, volumes, ...rest } = up.model
    const closed = {
      ...{ driver: 'bridge', internal: true, enable_ipv6: false },
      driver_opts: { 'com.docker.network.bridge.inhibit_ipv4': 'true' },
    }
    const { lab_copies_gate, lab_copies_reach, ...oldNetworks } = networks
    assert.deepEqual([lab_copies_gate, lab_copies_reach], [closed, closed])
    const { lab_copies_record, lab_copies_state, ...oldVolumes } = volumes
    assert.deepEqual([lab_copies_record, lab_copies_state], [null, null])
    const { kovo: server } = services
    assert.equal(server.environment.KOVO_LAB_COPY_GATE_URL, 'http://lab-copy-gate:7070/')
    delete server.environment.KOVO_LAB_COPY_GATE_URL
    assert.deepEqual(server.networks.splice(-2), ['lab_copies_gate', 'lab_copies_reach'])
    const today = modelOf([readFileSync(BUNDLED_COMPOSE, 'utf8'), renderPinFile(config)])
    assert.deepEqual({ ...rest, services, networks: oldNetworks, volumes: oldVolumes }, today)
    const holders = Object.entries({ ...services, [GATE]: gate })
      .filter(([, { volumes: mounts = [] }]) => mounts.some(m => m.includes('docker.sock')))
      .map(([name]) => name)
    assert.deepEqual(holders.sort(), ['docker-proxy', GATE])
  })

test('the server finds the gate by the settings the switch adds to its service', async t => {
  const k = kovo(t)
  const without = (await k.run(UP)).up.model.services.kovo.environment
  const given = (await k.run(UP, ON)).up.model.services.kovo.environment
  const added = Object.fromEntries(Object.entries(given).filter(([name]) => !(name in without)))
  const lab = labProjectName('/home/u/shop')
  const origin = `http://${labAlias(lab, 'web')}:3000`
  assert.deepEqual(labRunAttachScope(false, origin), { kind: 'no_lab' })
  const held = holdEnv(added)
  t.after(() => held[Symbol.dispose]())
  assert.deepEqual(labRunAttachScope(false, origin), {
    ...{ kind: 'installed_lab', origin, lab, gate: 'http://lab-copy-gate:7070/', reads: ['/'] },
  })
})

test('the gate can read what it is given, and an empty record of labs', async t => {
  const k = kovo(t)
  const { config } = await k.run(UP, ON)
  const { dir } = k.record
  // The paths are the container's.
  const text = readFileSync(join(dir, 'settings.json'), 'utf8').replaceAll('/given/', `${dir}/`)
  writeFileSync(join(dir, 'here.json'), text)
  const { host, port, setup } = readSettings(join(dir, 'here.json'))
  assert.deepEqual([host, port], ['0.0.0.0', 7070])
  assert.equal(setup.helperImage, GATE_IMAGE)
  assert.equal(setup.reachNetwork, `${config.project}_lab_copies_reach`)
  assert.equal(setup.recordFile, k.record.file)
  assert.match(setup.egressProgram, /KOVO_EGRESS_GATE/)
  assert.deepEqual(k.record.labs(), [])
  assert.deepEqual([...k.volumes].sort(), VOLUMES)
})

test('in a Docker that is not a machine of Kovo’s, Kovo says so and starts as usual', async t => {
  for (const engine of ['system docker', 'docker-desktop', 'kovo-rootless-docker']) {
    const [on, off] = [kovo(t, { engine }), kovo(t, { engine })]
    const [withSwitch, without] = [await on.run(UP, ON), await off.run(UP)]
    assert.match(withSwitch.said, /No private copies of labs: they are only offered in Kovo's own/)
    assert.match(withSwitch.said, /Kovo starts as usual/)
    assert.deepEqual(withSwitch.up.model, without.up.model)
    assert.deepEqual(aboutCopies(withSwitch.calls), [])
    assert.equal(existsSync(on.paths.copies), false)
  }
})

test('an older server image without the gate starts as usual, also in place of one that had it', async t => {
  let older = true
  const k = kovo(t, {
    answer: words => (older && words.includes('test') ? { ...no(''), code: 1 } : undefined),
  })
  const first = await k.run(UP, ON)
  assert.match(first.said, /the server image \S+ is older than they are\. Kovo starts as usual/)
  assert.deepEqual(Object.keys(first.up.model.services), ['docker-proxy', 'kovo'])
  older = false
  assert.ok(GATE in (await k.run(UP, ON)).up.model.services)
  older = true
  const again = await k.run(UP, ON)
  assert.deepEqual(Object.keys(again.up.model.services), ['docker-proxy', 'kovo'])
  assert.deepEqual([...k.volumes], [])
})

const RECOVER = `compose run --rm --no-deps -T ${GATE} node /app/src/server/runtime/lab-copy-gate/recover.ts /given/settings.json`
const mainSteps = calls => calls.filter(call => /^compose |^volume rm/.test(call))

test('`kovo down` stops the gate, has it clear up, and leaves nothing of it; so does a start without the switch', async t => {
  const cleared = [
    ...[`compose stop ${GATE}`, RECOVER, 'compose down'],
    `volume rm -f ${VOLUMES.join(' ')}`,
  ]
  const k = kovo(t)
  await k.run(UP, ON)
  assert.deepEqual(mainSteps((await k.run(['down'])).calls), cleared)
  assert.deepEqual([[...k.volumes], existsSync(k.paths.copies)], [[], false])
  assert.deepEqual(mainSteps((await k.run(['down'])).calls), ['compose down'])

  await k.run(UP, ON)
  const off = await k.run(UP)
  assert.deepEqual(mainSteps(off.calls), [...cleared, `compose ${UP.join(' ')}`])
  assert.deepEqual(Object.keys(off.up.model.services), ['docker-proxy', 'kovo'])
  assert.deepEqual([[...k.volumes], existsSync(k.paths.copies)], [[], false])

  // `kovo uninstall --purge` first only stops the stack.
  await k.run(UP, ON)
  assert.deepEqual(mainSteps((await k.run(['stop'])).calls), [
    ...cleared.slice(0, 2),
    'compose stop',
  ])
  assert.deepEqual([...k.volumes].sort(), VOLUMES)
})

test('copies that cannot be removed are named, and the journal that knows them stays', async t => {
  let broken = true
  const k = kovo(t, {
    answer: words =>
      broken && words[0] === 'run' && words.includes(GATE) ? no('disk is full') : undefined,
  })
  await k.run(UP, ON)
  const down = await k.run(['down'])
  assert.match(down.said, /could not remove the private copies of your labs: disk is full/)
  assert.deepEqual([[...k.volumes].sort(), existsSync(k.paths.copies)], [VOLUMES, true])
  // Off means off: Kovo does not start with a gate that it could not clear away.
  await assert.rejects(k.run(UP), /private copies of labs are turned off/)
  broken = false
  await k.run(['down'])
  assert.deepEqual([[...k.volumes], existsSync(k.paths.copies)], [[], false])
})

// Compose takes the stack's things at once; beside a container of the user's own, Kovo removes its own one by one.
for (const besideUsers of [false, true])
  test(`\`kovo down --volumes\` keeps the journal of copies that it could not remove (${besideUsers ? 'one by one' : 'compose'})`, async t => {
    let broken = true
    let started = false
    const label = 'com.docker.compose'
    const users = {
      ...{ Id: 'u1', Name: '/kovo-db-1', Image: 'postgres:16', Ref: 'postgres:16', Created: '' },
      Labels: { [`${label}.project`]: 'kovo', [`${label}.service`]: 'db' },
      ...{ Mounts: [], Networks: {} },
    }
    const k = kovo(t, {
      answer: words => {
        if (broken && words[0] === 'run' && words.includes(GATE)) return no('disk is full')
        // As compose does it: the volumes of the copies file are the stack's too.
        if (words[0] === 'down' && words.includes('--volumes')) k.volumes.clear()
        if (!besideUsers || !started) return undefined
        const cmd = words.join(' ')
        if (cmd.startsWith('ps -aq')) return ok('u1\n')
        if (cmd.startsWith('container inspect')) return ok(`${JSON.stringify(users)}\n`)
        if (cmd === 'volume ls -q') return ok([...k.volumes].join('\n'))
        if (!cmd.startsWith('volume inspect')) return undefined
        const rows = [...k.volumes].map(Name => ({
          Name,
          Labels: { [`${label}.project`]: 'kovo', [`${label}.volume`]: Name.replace('kovo_', '') },
        }))
        return ok(rows.map(row => JSON.stringify(row)).join('\n'))
      },
    })
    await k.run(UP, ON)
    started = true
    await assert.rejects(k.run(['down', '--volumes']), /stopped, but Kovo deleted no volumes/)
    assert.deepEqual([[...k.volumes].sort(), existsSync(k.paths.copies)], [VOLUMES, true])
    broken = false
    const { calls } = await k.run(['down', '--volumes'])
    assert.equal(calls.includes('compose down --volumes'), !besideUsers)
    assert.deepEqual([[...k.volumes], existsSync(k.paths.copies)], [[], false])
  })

const OTHER = {
  ...{ lab: 'kovo-lab-other-00000001', app: { container: 'e'.repeat(64), port: 80 } },
  ...{ services: [], kovo: [] },
}

/** A lab with a database and a stack whose gate runs. `during`: what the record held at each `compose up` of the lab. */
function labOf(t, { on = true, gateSays = { kind: 'removed' }, more = [] } = {}) {
  const root = tempDir(t)
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(home)
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  writeState(home, { kovoImage: 'kovo:here' })
  if (on) writeFileSync(stackPaths(home).copies, '')
  const project = labProjectName(repo)
  const record = recordVolume(tempDir(t))
  if (on) writeFileSync(record.file, JSON.stringify({ version: 1, labs: [OTHER] }))
  const networks = { default: null }
  const model = {
    name: project,
    services: {
      web: { image: 'app-a', expose: ['3000'], networks },
      db: { image: 'postgres:16', networks },
    },
    networks: { default: { name: `${project}_default` } },
  }
  const state = {
    ...{ during: [], asked: [], runs: 0, upFails: false, touched: [] },
    // The gate: `answers`: it gives any; `gateStays`: Docker cannot stop it. `steps`: its stops and starts among those of the lab.
    ...{ gateRuns: on, answers: true, answersAfterMs: 0, gateStays: false, writesFail: 0 },
    steps: [],
  }
  let now = 0
  const idOf = name => `${name.length}${state.runs}`.padEnd(64, 'a')
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    sandbox: idleSandbox(root),
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) {
        state.during.push(record.labs())
        state.steps.push('up')
        state.runs += 1
        if (state.upFails) return no('the lab does not start')
      }
      const rows = ['web', 'db'].map(Service => ({ Service, State: 'running', Health: '' }))
      return ok(args.includes('ps') ? rows.map(row => JSON.stringify(row)).join('\n') : '')
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      if (aboutCopies([cmd]).length > 0) state.touched.push(cmd)
      if (args[0] === 'run' && args.includes('flock')) {
        assert.ok(args.includes('kovo_lab_copies_record:/given') && args.includes('kovo:here'))
        if (state.writesFail > 0) {
          state.writesFail -= 1
          return no('no space left on device')
        }
        return record.write(args, options.input)
      }
      if (cmd.startsWith('volume ls') && cmd.includes('volume=lab_copies_record'))
        return ok(on ? `${VOLUMES[0]}\n` : '')
      if (cmd.startsWith('ps -q') && cmd.includes(`service=${GATE}`))
        return ok(state.gateRuns ? `${GATE_ID}\n` : '')
      if (args[1] === GATE_ID && (args[0] === 'stop' || args[0] === 'start')) {
        if (state.gateStays) return no('the engine is busy')
        state.gateRuns = args[0] === 'start'
        state.steps.push(`${args[0]} gate`)
        return ok()
      }
      if (args[0] === 'exec' && args[1] === GATE_ID) {
        state.asked.push(JSON.parse(args.at(-1)))
        now += state.answersAfterMs
        return state.answers ? ok(JSON.stringify(gateSays)) : no('Error: socket hang up')
      }
      if (cmd.startsWith('ps --no-trunc')) {
        const names = ['web', 'db', ...more, 'kovo-egress', 'kovo-ext']
        return ok(names.map(name => `${idOf(name)} ${name}\n`).join(''))
      }
      if (cmd.startsWith('ps -q --filter')) return ok('kovo1\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000c0' },
  }
  const input = {
    ...{ repo, home, engine, onProgress: () => {} },
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async name => answers[name] ?? { hosts: [] },
    fetch: async () => assert.fail('no network'),
  }
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder') },
      {
        ...{ ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
        ...{ knownProjectId: null, learnBuildHosts: false, force: false },
        enableLocalLab: async () => assert.fail('consent given'),
      },
    )
  const entry = () => ({
    ...{ lab: project, app: { container: idOf('web'), port: 3000 }, services: [idOf('db')] },
    kovo: [idOf('kovo-egress'), idOf('kovo-ext')],
  })
  return {
    ...{ state, record, project, entry, boot },
    restore: () => labRestore(clock, input),
    down: () => labDown(engine, home, project, 'keep'),
  }
}
const mine = (labs, project) => labs.filter(({ lab }) => lab === project)

test('a lab is in the record only while it is ready: not during a boot, a restore or after `lab down`', async t => {
  const { state, record, project, entry, boot, restore, down } = labOf(t)
  const removal = { kind: 'remove', what: { kind: 'lab', lab: project } }
  for (const start of [boot, boot, restore]) {
    state.during.length = state.asked.length = 0
    const result = await start()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.deepEqual(result.warnings, [])
    assert.ok(state.during.length > 0)
    // Another lab's entry is there all the time.
    for (const labs of state.during) assert.deepEqual(labs, [OTHER])
    assert.deepEqual(state.asked, [removal], 'the copies of the lab as it was are gone')
    assert.deepEqual(record.labs(), [OTHER, entry()])
    // The gate's own reader takes it, name and ids.
    assert.ok(isLabName(project))
    assert.deepEqual(recordedLab(record.file, project), { ok: true, value: entry() })
  }
  state.upFails = true
  assert.equal((await boot()).kind, 'failed')
  assert.deepEqual(record.labs(), [OTHER])
  state.upFails = false
  assert.equal((await boot()).kind, 'ready')

  state.asked.length = 0
  assert.equal((await down()).kind, 'down')
  assert.deepEqual([record.labs(), state.asked], [[OTHER], [removal]])
  assert.deepEqual(readdirSync(record.dir), ['labs.json'], 'no half-written file is left')
})

test("Kovo's copy of a vendor is recorded as a service, so the gate never takes the lab for one it can copy", async t => {
  const { record, entry, boot } = labOf(t, { more: ['kovo-firebase', 'supabase-auth'] })
  assert.equal((await boot()).kind, 'ready')
  const { services, kovo } = record.labs().at(-1)
  assert.equal(services.length, 3)
  assert.deepEqual([services[0], kovo], [entry().services[0], entry().kovo])
})

test('without a gate a lab boots, restores and goes as ever', async t => {
  const { state, record, boot, restore, down } = labOf(t, { on: false })
  assert.equal((await boot()).kind, 'ready')
  assert.equal((await restore()).kind, 'ready')
  assert.equal((await down()).kind, 'down')
  assert.deepEqual([state.touched, state.asked, record.labs()], [[], [], null])
})

test('a gate that cannot remove its copies costs the lab its copies and nothing else', async t => {
  const reason = 'The container engine did not do a step of this request.'
  const lab = labOf(t, { gateSays: { kind: 'engine_error', reason } })
  const result = await lab.boot()
  assert.equal(result.kind, 'ready')
  assert.deepEqual(
    result.warnings.map(({ code }) => code),
    ['lab_copies_not_ready'],
  )
  assert.match(result.warnings[0].message, /run without private copies.*did not do a step/)
  assert.deepEqual(mine(lab.record.labs(), lab.project), [])
  // `lab down` does not say that all is gone.
  const down = await lab.down()
  assert.equal(down.kind, 'failed')
  assert.ok(down.reason.includes(reason))
})

test('a boot changes no container while the gate may still work on the lab', async t => {
  for (const start of ['boot', 'restore']) {
    const lab = labOf(t)
    const { state, record, project, entry } = lab
    assert.equal((await lab.boot()).kind, 'ready')

    // It answers late: that uses up none of the time the lab has to start.
    state.answersAfterMs = 6 * 60_000
    assert.equal((await lab[start]()).kind, 'ready')
    state.answersAfterMs = 0

    // It gives no answer: only a gate that has stopped holds nothing.
    state.steps.length = 0
    state.answers = false
    const result = await lab[start]()
    assert.deepEqual([result.kind, result.warnings], ['ready', []])
    assert.deepEqual(state.steps.slice(0, 3), ['stop gate', 'start gate', 'up'])
    assert.deepEqual(record.labs(), [OTHER, entry()])

    // It does not even stop.
    state.steps.length = 0
    state.gateStays = true
    const held = await lab[start]()
    assert.deepEqual([held.kind, held.fixBy, state.steps], ['failed', 'kovo', []])
    assert.match(held.hint, /a private copy of it may be under way.*the engine is busy/)
    assert.equal((await lab.down()).kind, 'failed')

    // It is gone, and the boot goes on.
    state.gateRuns = false
    assert.equal((await lab[start]()).kind, 'ready')
    assert.deepEqual(mine(record.labs(), project), [entry()])
  }
})

test('a lab that Kovo says has no private copies is out of the record, also when the record could not be written', async t => {
  for (const start of ['boot', 'restore'])
    for (const [writesFail, isOut] of [
      [1, true],
      // Also the second time: then no gate runs that could read the record.
      [2, false],
    ]) {
      const lab = labOf(t)
      const { state, record, project } = lab
      assert.equal((await lab.boot()).kind, 'ready')
      assert.equal(mine(record.labs(), project).length, 1)
      state.steps.length = 0
      state.writesFail = writesFail
      const result = await lab[start]()
      assert.equal(result.kind, 'ready')
      assert.deepEqual(
        result.warnings.map(({ code }) => code),
        ['lab_copies_not_ready'],
      )
      assert.match(result.warnings[0].message, /run without private copies.*no space left/)
      assert.match(result.warnings[0].message, /for every lab, until the next `kovo up`/)
      assert.deepEqual(state.steps.slice(0, 2), ['stop gate', 'up'])
      assert.equal(state.gateRuns, false)
      assert.equal(mine(record.labs(), project).length === 0, isOut)
    }
})

/** The gate's container as `docker inspect` shows it, once `change` had its way. */
function gateContainer(change) {
  const gate = {
    State: { Running: true, Restarting: false },
    HostConfig: { Privileged: false, CapDrop: ['ALL'], ReadonlyRootfs: true, PortBindings: {} },
    Mounts: [{ Destination: '/given', RW: false }],
    NetworkSettings: { Networks: { kovo_lab_copies_gate: {} } },
  }
  change(gate)
  return JSON.stringify(gate)
}

test('`kovo doctor` tells of a gate that runs, one that does not, and one that is not closed off', async t => {
  const rowOf = async (on, gate) => {
    const home = tempDir(t)
    materializeStack(home)
    if (on) writeFileSync(stackPaths(home).copies, '')
    let stdout = ''
    await runCli(['doctor', '--dir', home, '--json'], {
      ...{ env: { DOCKER_HOST: 'tcp://127.0.0.1:2375' }, homedir: home, platform: 'linux' },
      nodeVersion: '24.1.0',
      runner: async (_command, args) => {
        const cmd = args.join(' ')
        if (args[0] === 'info') return ok('27.3.1\n')
        if (cmd.startsWith('ps -q') && cmd.includes(`service=${GATE}`))
          return ok(gate === null ? '' : `${GATE_ID}\n`)
        return ok(cmd.startsWith('container inspect') && cmd.endsWith(GATE_ID) ? gate : '')
      },
      request: async () => ({ status: 200, headers: {}, text: 'ok' }),
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      stdout: line => void (stdout += line),
      stderr: () => {},
    })
    return JSON.parse(stdout).data.checks.find(({ id }) => id === GATE)
  }
  assert.equal(await rowOf(false, null), undefined)
  assert.equal(
    (
      await rowOf(
        true,
        gateContainer(() => {}),
      )
    ).status,
    'PASS',
  )
  for (const gate of [null, gateContainer(({ State }) => void (State.Restarting = true))]) {
    const { status, required } = await rowOf(true, gate)
    assert.deepEqual([status, required], ['WARN', false])
  }
  for (const [change, what] of [
    [g => void (g.HostConfig.PortBindings = { '7070/tcp': [{}] }), /published port/],
    [g => void (g.HostConfig.CapDrop = null), /capabilities/],
    [g => void (g.HostConfig.ReadonlyRootfs = false), /its own files/],
    [g => void (g.HostConfig.Privileged = true), /privileged/],
    [g => void (g.NetworkSettings.Networks.kovo_default = {}), /networks .*kovo_default/],
    [g => void (g.Mounts[0].RW = true), /record of the labs/],
  ]) {
    const { status, required, detail } = await rowOf(true, gateContainer(change))
    assert.deepEqual([status, required], ['FAIL', true])
    assert.match(detail, what)
  }
})
