// A plain `kovo uninstall` stops the labs and keeps them with their data, in Kovo's own engine and in a Docker of the user's. It
// names them, a later install restores the lab of the app the user chooses, and only `--purge` removes them. The app folders
// with lab files stay on the list until a purge has named them.
// Hermetic: the real CLI over a temp home and an in-memory Docker that, like the real one, removes whatever it is told to.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs, { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { join } from 'node:path'
import test from 'node:test'
import { publishJob, JOB_SCHEMA } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import {
  heldRestarts,
  labsToBringBack,
  markStoppedByDown,
  rememberLabFolder,
} from '../packages/cli/src/lab-folders.mjs'
import { stopLabs } from '../packages/cli/src/sandbox-folders.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { materializeStack, resolveStackConfig, writeState } from '../packages/cli/src/stack.mjs'
import { cmdUninstall } from '../packages/cli/src/setup-uninstall.mjs'
import { uninstallLocal } from '../packages/cli/src/uninstall.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

const PROJECT = 'com.docker.compose.project'
const SERVICE = 'com.docker.compose.service'
const FOLDER = 'com.docker.compose.project.working_dir'
const DATA = 'kovo_kovo_data'
const SCRATCH = 'kovo_scratch'
const MARKER = 'rows the user entered'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const lines = rows => ok(rows.map(row => `${row}\n`).join(''))
const cacheOf = lab => `buildx_buildkit_${lab}-build0_state`

/** An in-memory Docker. `stuck`: containers that do not stop. */
function fakeDocker() {
  const state = { container: [], volume: [], network: [], image: [] }
  const engine = { state, stuck: new Set(), calls: [], closed: false }
  const drop = (kind, gone) => (state[kind] = state[kind].filter(row => !gone(row)))
  const list = (rows, args) => {
    const filters = args.filter((_, i) => args[i - 1] === '--filter')
    const found = rows.filter(row =>
      filters.every(filter => {
        const [by, key, value] = filter.split('=')
        if (by === 'name') return row.name.includes(key)
        if (by === 'dangling') return !state.container.some(c => c.volumes.includes(row.name))
        assert.equal(by, 'label', `unexpected filter ${filter}`)
        return key in row.labels && (value === undefined || row.labels[key] === value)
      }),
    )
    const label = /\{\{\.Label "([^"]+)"\}\}/.exec(args.at(-1))?.[1]
    return lines(found.map(row => (label === undefined ? row.name : (row.labels[label] ?? ''))))
  }
  const compose = args => {
    if (args.includes('version')) return ok('2.40.0\n')
    if (args.includes('config')) return lines(['kovo', 'docker-proxy'])
    const mine = row => row.labels[PROJECT] === 'kovo'
    if (args.includes('stop')) for (const c of state.container.filter(mine)) c.running = false
    if (!args.includes('down')) return ok()
    drop('container', mine)
    drop('network', mine)
    if (args.includes('--volumes')) drop('volume', mine)
    return ok()
  }
  const mounts = c => c.volumes.map(Name => ({ Type: 'volume', Name }))
  const shown = {
    container: c => ({
      ...{ Id: c.name, Name: `/${c.name}`, Image: '', Ref: 'app:1', Labels: c.labels, Created: '' },
      Mounts: mounts(c),
      Networks: Object.fromEntries(c.networks.map(n => [n, {}])),
      ...{ id: c.name, policy: { Name: c.restart ?? 'no', MaximumRetryCount: 0 } },
      state: { Status: c.running ? 'running' : 'exited', ExitCode: 0, Error: '', StartedAt: '' },
    }),
    volume: v => ({ Name: v.name, Labels: v.labels, CreatedAt: '' }),
    network: n => ({ Name: n.name, Labels: n.labels }),
    image: i => ({ Id: i.name, RepoTags: [i.name], Config: { Labels: i.labels } }),
  }
  engine.run = args => {
    engine.calls.push(args.join(' '))
    if (engine.closed) return no('Cannot connect to the Docker daemon')
    const [group, verb] = args
    const named = row => args.includes(row.name)
    if (group === 'compose') return compose(args)
    if (group === 'context') return ok('unix:///var/run/docker.sock\n')
    if (group === 'info') return ok('[]\n')
    if (group === 'version') return ok('29.0.0\n')
    if (group === 'system') return no('not measured')
    if (group === 'buildx') return no('no builder')
    if (group === 'ps') {
      const all = args.some(arg => ['-a', '-aq'].includes(arg))
      return list(
        state.container.filter(c => all || c.running),
        args,
      )
    }
    if (group === 'inspect')
      return lines(state.container.filter(named).map(c => JSON.stringify(mounts(c))))
    if (group === 'stop') {
      const stuck = state.container.find(c => named(c) && engine.stuck.has(c.name))
      if (stuck !== undefined) return no(`cannot stop container: ${stuck.name}: tried to kill`)
      for (const c of state.container.filter(named)) c.running = false
      return ok()
    }
    if (group === 'update') {
      for (const c of state.container.filter(named)) c.restart = args[2]
      return ok()
    }
    if (group === 'rm') {
      drop('container', named)
      return ok()
    }
    assert.ok(group in shown, `unexpected docker ${args.join(' ')}`)
    if (verb === 'ls') return list(state[group], args)
    if (verb === 'inspect')
      return lines(state[group].filter(named).map(row => JSON.stringify(shown[group](row))))
    assert.equal(verb, 'rm', `unexpected docker ${args.join(' ')}`)
    drop(group, named)
    return ok()
  }
  return engine
}

/** Kovo's running stack in `home`. */
function addStack({ state }, home) {
  const container = (service, volumes) => ({
    name: `kovo-${service}-1`,
    labels: { [PROJECT]: 'kovo', [SERVICE]: service, [FOLDER]: home },
    volumes,
    networks: ['kovo_default'],
    running: true,
  })
  state.container.push(container('kovo', [DATA, SCRATCH]), container('docker-proxy', []))
  state.network.push({ name: 'kovo_default', labels: { [PROJECT]: 'kovo' } })
  for (const [name, key] of [
    [DATA, 'kovo_data'],
    [SCRATCH, 'kovo_scratch'],
  ]) {
    const labels = { [PROJECT]: 'kovo', 'com.docker.compose.volume': key }
    if (!state.volume.some(v => v.name === name)) state.volume.push({ name, labels })
  }
}

/** The lab of the app in `repo`: containers, a database, a network, an image and a build cache, with what Kovo wrote down. */
function addLab({ state }, home, repo, running) {
  const lab = labProjectName(repo)
  const labels = { [PROJECT]: lab }
  const container = (service, volumes) => ({
    ...{ name: `${lab}-${service}-1`, labels: { ...labels, [SERVICE]: service }, volumes },
    ...{ networks: [`${lab}_default`], running },
  })
  state.container.push(container('web', []), container('db', [`${lab}_db`]))
  state.volume.push(
    { name: `${lab}_db`, labels, holds: MARKER },
    { name: cacheOf(lab), labels: {} },
  )
  state.network.push({ name: `${lab}_default`, labels })
  state.image.push({ name: `${lab}-web:latest`, labels })
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  rememberLabFolder(home, lab, repo)
  const restore = {
    ...{ args: ['-p', lab], override: '{}', service: 'web', network: `${lab}_default` },
    ...{ alias: 'web', root: repo, composeFile: '.kovo/lab.compose.yml' },
  }
  const projectId = '00000000-0000-4000-8000-0000000000eb'
  recordStartedLab(home, lab, repo, {
    projectId,
    origin: 'http://web:3000',
    restore,
    hostPorts: [],
  })
  return lab
}

const labThings = ({ state }) =>
  Object.values(state)
    .flat()
    .filter(({ name }) => name.includes('kovo-lab-'))
const labContainers = ({ state }) => state.container.filter(c => c.name.startsWith('kovo-lab-'))
/** What the labs are made of, without whether they run. */
const made = engine => labThings(engine).map(({ running, ...thing }) => thing)

/** An installed Kovo with two apps in a lab: `repo` (running) and `second` (its lab is stopped). */
function computer(t) {
  const h = harness(t)
  const second = join(h.home, '..', 'second app')
  mkdirSync(second)
  const engine = fakeDocker()
  const homedir = join(h.home, '..')
  const bin = join(homedir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), '')
  chmodSync(join(bin, 'docker'), 0o755)
  /** `kovo` and its stack, as an install and setup leave them. */
  const install = () => {
    mkdirSync(h.home, { recursive: true })
    materializeStack(h.home)
    writeState(h.home, { project: 'kovo' })
    addStack(engine, h.home)
  }
  install()
  const labs = [addLab(engine, h.home, h.repo, true), addLab(engine, h.home, second, false)]
  const host = {
    env: { PATH: bin },
    homedir,
    runner: async (command, args) => (command === 'docker' ? engine.run(args) : no('not found')),
    sleep: async () => {},
  }
  const kovo = (...args) => h.cli([...args, '--json'], host)
  /** The same without the harness, which refuses an answer that says a fact twice, as every failed uninstall does. */
  const failing = async (...args) => {
    let stdout = ''
    const output = { stdout: text => (stdout += text), stderr: () => {} }
    await runCli([...args, '--json'], { ...host, platform: 'linux', ...output })
    return JSON.parse(stdout)
  }
  /** The engine Kovo installed for itself. */
  const ownContext = (stdout = () => {}) => {
    const ctx = createContext({ ...host, platform: 'linux', stdout, stderr: () => {} })
    const argv = prefix => args => [...prefix, ...args]
    ctx.stackRuntime = {
      ...{ kind: 'ready', engine: 'kovo-rootless-docker' },
      ...{ dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) },
    }
    return ctx
  }
  const uninstallOwn = purge => uninstallLocal(ownContext(), h.home, purge)
  /** The answer of the plain uninstall on that engine. */
  const answerOwn = async () => {
    let stdout = ''
    await cmdUninstall(
      ownContext(text => (stdout += text)),
      { json: true },
    )
    return JSON.parse(stdout).data
  }
  return { ...h, second, engine, labs, install, kovo, failing, uninstallOwn, answerOwn }
}

/** Nothing of a lab was removed, and none runs. */
function assertKept(pc, before) {
  assert.deepEqual(made(pc.engine), before)
  assert.deepEqual(
    labContainers(pc.engine).filter(c => c.running),
    [],
  )
  assert.ok(pc.engine.state.volume.some(v => v.name === DATA))
}

test("a plain uninstall on Kovo's own engine stops a running and a stopped lab, keeps all of both, and names them", async t => {
  const pc = computer(t)
  const before = made(pc.engine)
  const { result, docker } = await pc.uninstallOwn(false)
  assert.equal(result.kind, 'uninstalled', JSON.stringify(result))
  assertKept(pc, before)
  const [note, ...others] = docker.notes
  assert.deepEqual(others, [])
  assert.match(note, /^Stopped, and kept with their data: /)
  for (const repo of [pc.repo, pc.second]) assert.ok(note.includes(`the lab of ${repo}`), note)
  assert.doesNotMatch(note, /docker compose|your Docker/)
  const { result: step } = result.steps.find(s => s.step === 'stop_labs')
  assert.deepEqual(step, { kind: 'done', detail: 'Stopped and kept 2 lab(s).' })
})

test("a plain uninstall in the user's Docker keeps the labs too, and says which commands delete them", async t => {
  const pc = computer(t)
  const before = made(pc.engine)
  const { envelope, data } = await pc.kovo('uninstall')
  assert.equal(envelope.status, 'ok', JSON.stringify(envelope))
  assertKept(pc, before)
  for (const repo of [pc.repo, pc.second])
    assert.ok(data.message.includes(`the lab of ${repo}`), data.message)
  for (const lab of pc.labs) {
    assert.match(data.message, new RegExp(`\`docker rm -f -v [^\`]*${lab}-web-1`))
    assert.match(data.message, new RegExp(`\`docker network rm [^\`]*${lab}_default`))
    assert.match(data.message, new RegExp(`\`docker volume rm [^\`]*${lab}_db`))
    assert.match(data.message, new RegExp(`\`docker volume rm [^\`]*${cacheOf(lab)}`))
  }
  assert.match(data.message, /or run `kovo uninstall --purge` after a new install/)
})

test("after a plain uninstall the user's Docker starts no kept lab again by itself, whatever its restart policy", async t => {
  const pc = computer(t)
  for (const c of labContainers(pc.engine)) c.restart = 'always'
  assert.equal((await pc.kovo('uninstall')).envelope.status, 'ok')
  assert.deepEqual(
    labContainers(pc.engine).map(c => [c.running, c.restart]),
    labContainers(pc.engine).map(() => [false, 'no']),
  )
  // The next start of a lab puts them back.
  for (const lab of pc.labs)
    assert.deepEqual(heldRestarts(pc.home, lab), {
      [`${lab}-web-1`]: 'always',
      [`${lab}-db-1`]: 'always',
    })
})

test('the advised commands delete the labs, and read nothing of the folder they are run in', async t => {
  const pc = computer(t)
  const { data } = await pc.kovo('uninstall')
  const advised = [...data.message.matchAll(/`(docker [^`]+)`/g)].map(match => match[1])
  const folder = join(pc.home, '..', 'any folder')
  mkdirSync(folder)
  // Like Compose, which quotes a broken `.env` of the folder it runs in; and it keeps what it was asked.
  const program = `#!/bin/sh
case " $* " in *" compose "*) cat .env >&2; exit 1 ;; esac
echo "$@" >>asked
`
  writeFileSync(join(folder, 'docker'), program, { mode: 0o755 })
  const secret = 'harbor-lantern-42'
  writeFileSync(join(folder, '.env'), `PASSWORD="${secret}\${bad x}\nCOMPOSE_FILE=other.yml\n`)
  for (const command of advised) {
    const env = { PATH: `${folder}:/usr/bin:/bin` }
    const ran = spawnSync('/bin/sh', ['-c', command], { cwd: folder, env, encoding: 'utf8' })
    assert.equal((ran.stdout + ran.stderr).includes(secret), false, 'a command quotes the file')
    assert.equal(ran.status, 0, 'a command fails over the file')
  }
  const asked = readFileSync(join(folder, 'asked'), 'utf8').trim().split('\n')
  assert.equal(asked.length, advised.length)
  for (const args of asked) assert.equal(pc.engine.run(args.split(' ')).code, 0)
  const left = labThings(pc.engine).map(({ name }) => name)
  assert.deepEqual(
    left,
    pc.engine.state.image.map(({ name }) => name),
  )
})

test('a builder and a build gate that a stopped boot left running are stopped too', async t => {
  const pc = computer(t)
  const [lab] = pc.labs
  const left = (name, labels) => ({ name, labels, volumes: [], networks: [], running: true })
  pc.engine.state.container.push(
    left(`buildx_buildkit_${lab}-build0`, {}),
    left(`${lab}-kovo-build-gate`, { 'sh.kovo.lab-build': lab }),
  )
  assert.equal((await pc.kovo('uninstall')).envelope.status, 'ok')
  assert.deepEqual(
    pc.engine.state.container.filter(c => c.running),
    [],
  )
})

test('a lab that does not stop fails the uninstall by name, keeps the command, and a retry works', async t => {
  const pc = computer(t)
  const before = made(pc.engine)
  pc.engine.stuck.add(`${pc.labs[0]}-db-1`)
  const { status, data, remediation } = await pc.failing('uninstall')
  assert.equal(status, 'error')
  assert.ok(data.message.includes(`could not stop the lab of ${pc.repo} (`), data.message)
  assert.equal(remediation[0].command, 'kovo uninstall --json')

  pc.engine.stuck.clear()
  assert.equal((await pc.kovo('uninstall')).envelope.status, 'ok')
  assertKept(pc, before)
})

/** Jobs of Kovo on record whose process number a program of the user has now, and a system that does not say whose process it is. */
function unsureJobs(t, pc, ...names) {
  const own = { cwd: pc.home, env: process.env }
  const { child: program } = startForTest(t, 'sleep', ['300'], own)
  const { readFileSync: read } = fs
  const silent = t.mock.method(fs, 'readFileSync', (path, ...more) => {
    if (path !== '/proc/sys/kernel/random/boot_id') return read(path, ...more)
    throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
  })
  syncBuiltinESMExports()
  t.after(() => {
    silent.mock.restore()
    syncBuiltinESMExports()
  })
  for (const name of names)
    publishJob(pc.home, name, {
      ...{ schema: JOB_SCHEMA, pid: program.pid, identity: 'of the job', startedAt: Date.now() },
      task: name === 'labs' ? { kind: 'labs' } : { kind: 'lab_boot', repo: pc.repo },
      ...{ kind: 'running', progress: { label: 'building web', step: 1, total: 3 } },
    })
  const told = name =>
    `he background job "${name}" of Kovo (process ${program.pid}, last at: building web) may still run; Kovo did not end it, ` +
    'because the system does not say whose process that is, and a restart of the computer ends it.'
  const assertTold = message => {
    for (const name of names) assert.equal(message.split(told(name)).length, 2, message)
    assert.doesNotMatch(message, /\bkill\b/)
    assert.deepEqual([program.exitCode, program.signalCode], [null, null], 'the program still runs')
  }
  return { assertTold }
}
const LINUX_ONLY = { skip: process.platform !== 'linux' && 'the silent system here is a Linux one' }

test(
  'commands that stop a lab say once which job may still run, and do not say that it stopped',
  LINUX_ONLY,
  async t => {
    const pc = computer(t)
    const lab = labJobName(pc.repo)
    const { assertTold } = unsureJobs(t, pc, lab)
    for (const args of [
      ['lab', 'stop', '--app-folder', pc.repo],
      ['lab', 'down', '--repo', pc.repo],
    ]) {
      const { envelope, data } = await pc.kovo(...args)
      assert.equal(envelope.status, 'error', data.message)
      assertTold(data.message)
      assert.ok(
        labContainers(pc.engine).some(c => c.running),
        'its job could start it again',
      )
    }
  },
)

test('kovo down says once which jobs may still run, and fails', LINUX_ONLY, async t => {
  const pc = computer(t)
  const { assertTold } = unsureJobs(t, pc, 'labs', labJobName(pc.repo))
  const { envelope, data } = await pc.kovo('down')
  assert.equal(envelope.status, 'error', data.message)
  assertTold(data.message)
  assert.ok(
    data.message.startsWith(
      `The stack was stopped, but Kovo could not stop the background job that starts the labs; the lab of ${pc.repo}.`,
    ),
    data.message,
  )
})

test('kovo down says it too when Docker does not list the labs', LINUX_ONLY, async t => {
  const pc = computer(t)
  const { assertTold } = unsureJobs(t, pc, 'labs')
  const { run } = pc.engine
  pc.engine.run = args =>
    args[0] === 'ps' && args.at(-1).includes(PROJECT)
      ? no('Cannot connect to the Docker daemon')
      : run(args)
  const { envelope, data } = await pc.kovo('down')
  assert.equal(envelope.status, 'error', data.message)
  assert.match(
    data.message,
    /the background job that starts the labs; the labs, because Docker did not list them/,
  )
  assertTold(data.message)
})

test('a stop of the sandbox names every job that may still run', LINUX_ONLY, async t => {
  const pc = computer(t)
  const { assertTold } = unsureJobs(t, pc, 'labs', labJobName(pc.repo))
  const runner = async (_, args) => pc.engine.run(args)
  const silent = { stdout: () => {}, stderr: () => {} }
  const ctx = createContext({
    env: {},
    homedir: join(pc.home, '..'),
    platform: 'linux',
    runner,
    ...silent,
  })
  const argv = prefix => args => [...prefix, ...args]
  ctx.stackRuntime = {
    ...{ kind: 'ready', engine: 'kovo-rootless-docker' },
    ...{ dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) },
  }
  const why = await stopLabs(ctx, resolveStackConfig(ctx, pc.home))
  // Each is a clause here.
  assertTold(String(why).replaceAll('ends it', 'ends it.'))
})

test(
  'kovo uninstall goes on, stops the labs, and says once which jobs may still run',
  LINUX_ONLY,
  async t => {
    const pc = computer(t)
    const before = made(pc.engine)
    const { assertTold } = unsureJobs(t, pc, 'labs', labJobName(pc.repo))
    const { envelope, data } = await pc.kovo('uninstall')
    assert.equal(envelope.status, 'ok', data.message)
    assertTold(data.message)
    assertKept(pc, before)
    assert.ok(!existsSync(join(pc.home, 'bin')))
  },
)

test('an uninstall that is blocked says it too', LINUX_ONLY, async t => {
  const pc = computer(t)
  const { assertTold } = unsureJobs(t, pc, 'labs')
  pc.engine.closed = true
  const { status, data } = await pc.failing('uninstall')
  assert.equal(status, 'error')
  assertTold(data.message)
})

/** A new install and its setup. Kovo's restore starts the lab's containers, a boot is not expected. */
function reinstall(pc, choice = ['--app-current']) {
  const started = []
  pc.install()
  Object.assign(pc.setup, {
    labEngine: () => ({ docker: async args => pc.engine.run(args) }),
    labRestore: async (_ctx, { repo }) => {
      started.push(repo)
      const lab = labProjectName(repo)
      for (const c of labContainers(pc.engine)) if (c.labels[PROJECT] === lab) c.running = true
      return {
        ...{
          kind: 'ready',
          origin: 'http://web:3000',
          projectId: 'project-1',
          vendors: [],
          warnings: [],
        },
        ...{
          services: [{ name: 'web', healthy: true }],
          blockedHosts: [],
          baseImageRegistries: [],
        },
        buildHosts: { kind: 'not_built' },
      }
    },
  })
  const setup = () => pc.cli(['setup', '--json', '--skip-model-key', ...choice])
  return { started, setup }
}

test('a reinstall restores the lab of the chosen app with its data, and starts no other lab', async t => {
  const pc = computer(t)
  // `kovo down` before the uninstall would bring this one back at the next start, whatever app is chosen then.
  markStoppedByDown(pc.home, pc.labs[1], pc.second)
  const before = made(pc.engine)
  await pc.kovo('uninstall')
  assert.deepEqual(labsToBringBack(pc.home), [])
  const { started, setup } = reinstall(pc)
  const done = await setup()
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(started, [pc.repo])
  assert.ok(!pc.calls.includes('lab_boot'), 'a boot would run the seeds again')
  assert.deepEqual(made(pc.engine), before)
  const running = labContainers(pc.engine).filter(c => c.running)
  assert.deepEqual(new Set(running.map(c => c.labels[PROJECT])), new Set([pc.labs[0]]))
  assert.equal(pc.engine.state.volume.find(v => v.name === `${pc.labs[0]}_db`).holds, MARKER)

  assert.equal((await setup()).data.complete, true)
  assert.deepEqual(started, [pc.repo], 'once')
})

test('a restore that ends between two setup calls counts, and the lab is not booted after it', async t => {
  const pc = computer(t)
  await pc.kovo('uninstall')
  const { started, setup } = reinstall(pc)
  // The job outlives the call that started it, and its end is read by the next one.
  const { spawnJob } = pc.setup
  pc.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.kind !== 'lab_restore') return spawnJob(ctx, deps)(home, name, task, startedAt)
    publishJob(home, name, {
      ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, task, startedAt },
      ...{ kind: 'running', progress: { label: 'restarting the lab', step: 1, total: 3 } },
    })
    pc.finish = () => spawnJob(ctx, deps)(home, name, task, startedAt)
    return process.pid
  }
  let now = Date.now()
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const first = await pc.cli(['setup', '--json', '--skip-model-key', '--app-current'], clock)
  assert.equal(first.data.next.kind, 'running', first.stdout)
  await pc.finish()
  assert.deepEqual(started, [pc.repo])
  const done = await setup()
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(started, [pc.repo])
  assert.ok(!pc.calls.includes('lab_boot'))
  assert.ok(!existsSync(join(pc.home, 'run', `${labJobName(pc.repo)}.json`)))
})

test('a kept lab whose containers are gone by the next install is booted', async t => {
  const pc = computer(t)
  await pc.kovo('uninstall')
  pc.engine.state.container = []
  const { started, setup } = reinstall(pc)
  const done = await setup()
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(started, [])
  assert.ok(pc.calls.includes('lab_boot'))
})

for (const own of [true, false]) {
  test(`a purge after a reinstall removes the kept labs, ${own ? "on Kovo's own engine" : "in the user's Docker"}`, async t => {
    const pc = computer(t)
    if (own) await pc.uninstallOwn(false)
    else await pc.kovo('uninstall')
    assert.notDeepEqual(labThings(pc.engine), [])
    pc.install()
    if (own) assert.equal((await pc.uninstallOwn(true)).result.kind, 'uninstalled')
    else assert.equal((await pc.kovo('uninstall', '--purge')).envelope.status, 'ok')
    // The images of Kovo's own engine go with its disk.
    assert.deepEqual(
      labThings(pc.engine).filter(({ name }) => !own || !name.endsWith(':latest')),
      [],
    )
  })
}

test('the purge after an uninstall and a new install names the lab folder of every app', async t => {
  const pc = computer(t)
  const folders = [pc.repo, pc.second].map(repo => join(repo, '.kovo'))
  const assertNamed = ({ message }) => {
    for (const folder of folders) assert.ok(message.includes(`${folder} (the lab files`), message)
  }
  assertNamed((await pc.kovo('uninstall')).data)
  // The records of the labs do not name them any more.
  for (const lab of pc.labs)
    writeFileSync(join(pc.home, 'labs', `${lab}.json`), '{}', { mode: 0o600 })
  pc.install()
  assertNamed((await pc.kovo('uninstall', '--purge')).data)
  assert.ok(!existsSync(pc.home))
})

// ---- Where the data is after a plain uninstall ----

const volumesOf = ({ state }) => state.volume.map(({ name }) => name).sort()
const RM_STACK = `docker volume rm ${DATA} ${SCRATCH}`

/** A computer whose Docker has no lab. */
function withoutLabs(t) {
  const pc = computer(t)
  for (const [kind, rows] of Object.entries(pc.engine.state))
    pc.engine.state[kind] = rows.filter(({ name }) => !name.includes('kovo-lab-'))
  return pc
}

test("the answer names both volumes in the user's Docker, and how to delete them, in the text and in the JSON", async t => {
  const pc = withoutLabs(t)
  const before = volumesOf(pc.engine)
  const { message, kept } = (await pc.kovo('uninstall')).data
  assert.deepEqual(volumesOf(pc.engine), before)
  assert.deepEqual(kept, [
    { kind: 'folder', path: pc.home, holds: "Kovo's settings" },
    {
      ...{ kind: 'volumes', of: 'kovo', names: [DATA, SCRATCH] },
      remove: [RM_STACK.split(' ')],
    },
  ])
  assert.ok(message.includes(`${pc.home} (Kovo's settings, for a later install)`), message)
  assert.ok(
    message.includes(`the volumes ${DATA}, ${SCRATCH} (Kovo's accounts and scans)`),
    message,
  )
  assert.ok(message.includes(`Deleting ${pc.home} deletes nothing in your Docker.`), message)
  assert.ok(
    message.includes(`\`${RM_STACK}\`; or run \`kovo uninstall --purge\` after a new`),
    message,
  )
  assert.doesNotMatch(message, /scan data/)
})

test('the volumes of a kept lab are named too, and the commands delete every named volume and nothing else', async t => {
  const pc = computer(t)
  const users = { name: 'shop_db', labels: { [PROJECT]: 'shop' } }
  pc.engine.state.volume.push(users)
  // The worker of a scan that was cut off still uses the scratch volume.
  const worker = { name: 'worker-1', labels: { 'dev.kovo.run': '1' }, volumes: [SCRATCH] }
  pc.engine.state.container.push({ ...worker, networks: [], running: false })
  const { message, kept } = (await pc.kovo('uninstall')).data
  const volumes = kept.filter(({ kind }) => kind === 'volumes')
  assert.deepEqual(
    volumes.map(({ of }) => of),
    ['labs', 'kovo'],
  )
  assert.deepEqual(
    volumes[0].names.sort(),
    pc.labs.flatMap(lab => [`${lab}_db`, cacheOf(lab)]).sort(),
  )
  for (const { names, remove } of volumes) {
    for (const name of names) assert.ok(message.includes(name), name)
    for (const [program, ...args] of remove) {
      assert.ok(message.includes(`\`${[program, ...args].join(' ')}\``), message)
      // Docker keeps a volume that a container still uses.
      const inUse = pc.engine.state.container.flatMap(c => c.volumes)
      if (args[0] === 'volume')
        assert.deepEqual(
          args.filter(name => inUse.includes(name)),
          [],
        )
      assert.equal(pc.engine.run(args).code, 0)
    }
  }
  assert.deepEqual(pc.engine.state.volume, [users])
  assert.deepEqual(pc.engine.state.container, [])
})

test('a volume of another project with a similar name is not named, nor one of Kovo that is not there', async t => {
  const pc = withoutLabs(t)
  const { state } = pc.engine
  state.volume = state.volume.filter(({ name }) => name !== SCRATCH)
  const similar = [`my${DATA}`, `${DATA}_backup`, 'my_kovo_scratch']
  const labels = { [PROJECT]: 'mykovo', 'com.docker.compose.volume': 'kovo_data' }
  for (const name of similar) state.volume.push({ name, labels })
  const { message, kept } = (await pc.kovo('uninstall')).data
  assert.deepEqual(
    kept.flatMap(({ names = [] }) => names),
    [DATA],
  )
  for (const name of [...similar, SCRATCH]) assert.ok(!message.includes(name), message)
  assert.deepEqual(volumesOf(pc.engine), [DATA, ...similar].sort())
})

test("a volume that only the running stack shows to be Kovo's is named", async t => {
  const pc = withoutLabs(t)
  // Docker made it for a container that asked for it, so it has no label.
  pc.engine.state.volume.find(({ name }) => name === SCRATCH).labels = {}
  const { kept } = (await pc.kovo('uninstall')).data
  assert.deepEqual(kept[1].names, [DATA, SCRATCH])
})

test('while Docker is closed the answer says that data may still be there, and which names to look for', async t => {
  const pc = computer(t)
  const before = volumesOf(pc.engine)
  pc.engine.closed = true
  const { status, data } = await pc.failing('uninstall')
  assert.equal(status, 'error')
  assert.equal(data.kept.length, 1)
  const [{ kind, volumes, labs }] = data.kept
  assert.deepEqual([kind, volumes, labs.sort()], ['look_for', [DATA, SCRATCH], [...pc.labs].sort()])
  assert.match(data.message, /data may still be in your Docker/)
  for (const name of [DATA, SCRATCH, ...pc.labs]) assert.ok(data.message.includes(name), name)
  assert.doesNotMatch(data.message, /docker volume rm/)
  assert.deepEqual(volumesOf(pc.engine), before)
})

test('after an uninstall that did not finish, the way to delete the data is a purge without a new install', async t => {
  const pc = computer(t)
  pc.engine.stuck.add(`${pc.labs[0]}-db-1`)
  const { data } = await pc.failing('uninstall')
  assert.ok(data.message.includes(RM_STACK), data.message)
  assert.match(data.message, /or run `kovo uninstall --purge`, which deletes all of it/)
})

test("on Kovo's own engine the folder holds the data, and no volume is named", async t => {
  const pc = computer(t)
  const before = volumesOf(pc.engine)
  const { message, kept } = await pc.answerOwn()
  assert.deepEqual(kept, [
    { kind: 'folder', path: pc.home, holds: "Kovo's settings and scan data" },
  ])
  assert.ok(message.includes(`${pc.home} (Kovo's settings and scan data, for a later install)`))
  assert.doesNotMatch(message, /your Docker|docker volume/)
  assert.deepEqual(volumesOf(pc.engine), before)
})
