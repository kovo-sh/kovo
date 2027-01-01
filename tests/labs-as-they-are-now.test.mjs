// @linux-only: the stand-in computers run Kovo's real host code, which reads /proc
/**
 * Whether a lab runs, waits, stays off or comes back, as each command says it: the same of one lab in every answer, and so as it is. The
 * real commands and jobs on the stand-in computer; only the start of the containers is a stand-in.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, renameSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { publishJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { joinNetwork } from '../packages/cli/src/lab-network.mjs'
import { labLive } from '../packages/cli/src/lab-restore.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { GONE, READY } from './helpers/lab-jobs.mjs'
import { startForTest } from './helpers/spawn-async.ts'

const server = { url: 'http://127.0.0.1:8000', origin: 'http://127.0.0.1:8000' }

/**
 * Setup is finished for `shop`; `app` and `zoo` have labs too, and all run. Jobs run beside the command, as the detached process does.
 * `start(repo)`: what a start of that lab does.
 */
async function threeLabs(t, start) {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  pc.labs.remove(pc.deskProject)
  const [app, zoo] = ['app', 'zoo'].map(name => join(pc.homedir, name))
  const projects = new Map([[pc.shop, pc.shopProject]])
  for (const repo of [app, zoo]) {
    projects.set(repo, pc.lab(repo))
    recordStart(pc.home, projects.get(repo), repo, LAB_COMPOSE_FILE)
  }
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  const isOn = repo => pc.labs.runs(projects.get(repo))
  const begin = async repo => {
    await beginStart(pc.labs.engine, pc.home, projects.get(repo), repo, LAB_COMPOSE_FILE)
    pc.labs.up(projects.get(repo))
    return READY
  }
  const ends = []
  const spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    const run = async (_ctx, { repo }) => start(repo, begin)
    const ports = { ...deps, labBoot: run, labRestore: run, labEngine: () => pc.labs.engine }
    const own = { ...ctx, sleep: () => delay(5) }
    ends.push(delay(1).then(() => runJobTask(own, home, name, task, ports, startedAt)))
    return process.pid
  }
  pc.world.setup = {
    ...pc.world.setup,
    checkHealth: async () => ({ ok: true, status: 200 }),
    scanWorkerReady: async () => ({ kind: 'started' }),
    ...{ removeOlderImages: async () => {}, imageDownloads: async () => [] },
    startStack: async () => ({ config: server, note: null }),
    publishLabPorts: async () => ({ kind: 'ports', ports: [] }),
    readContainerSessionToken: async () => 'b'.repeat(64),
    labLive: async (_ctx, _engine, _home, repo) =>
      isOn(repo) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' },
    liveProof: {
      ...{ observe: async () => ({ kind: 'unknown' }), save: async () => {} },
      holds: async () => false,
    },
    spawnJob,
  }
  const jobsEnd = async () => {
    for (const end of ends) await end
  }
  return { pc, app, zoo, isOn, jobsEnd, project: repo => projects.get(repo) }
}

const replaceFolder = repo => {
  renameSync(repo, `${repo}-before`)
  mkdirSync(join(repo, '.kovo'), { recursive: true })
}

test('a person whose setup outlasts several looks at a job reads each warning about another lab once', async t => {
  let skipped = 0
  let letGo
  const answered = new Promise(resolve => (letGo = resolve))
  const { pc, app, isOn, jobsEnd } = await threeLabs(t, async (repo, begin) => {
    // The lab of setup takes two minutes; the next one is still starting when setup answers.
    if (repo === pc.shop) while (skipped < 120_000) await delay(2)
    else await answered
    return begin(repo)
  })
  assert.equal((await pc.cli('down')).code, 0)
  let text = ''
  const add = more => (text += more)
  const code = await runCli(['setup'], {
    env: { PATH: join(pc.homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform },
    now: () => Date.now() + skipped,
    sleep: async ms => {
      skipped += ms
      await delay(2)
    },
    readTextFile: () => {
      throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
    },
    request: async () => ({ status: 200, text: '{"status":"ok"}' }),
    ...{ runner: pc.world.runner, stdout: add, stderr: add },
    setup: { ...pc.world.setup, interactive: true, ask: async () => '1' },
  })
  const wasOn = isOn(pc.shop)
  letGo()
  await jobsEnd()
  t.diagnostic(text)
  assert.deepEqual([code, wasOn], [0, true], text)
  const lines = text.split('\n').filter(line => line.startsWith('The lab of '))
  assert.deepEqual(lines, [...new Set(lines)])
  assert.ok(app)
})

test('kovo status does not say that a lab stays off, with the command to boot it, while that very boot is at work', async t => {
  const { pc, zoo } = await threeLabs(t, (repo, begin) => begin(repo))
  assert.equal((await pc.cli('down')).code, 0)
  replaceFolder(zoo)
  const first = await pc.cli('up', '--no-wait', '--json')
  assert.ok(first.said.includes(`kovo lab boot --repo ${zoo}`), first.said)
  pc.labs.up(pc.shopProject)
  // The user runs the command that it named, and its build takes minutes.
  const { child } = startForTest(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    ...{ cwd: pc.homedir, env: process.env },
  })
  publishJob(pc.home, labJobName(zoo), {
    ...{ schema: 'kovo.job/v1', pid: child.pid, identity: identityOf(child.pid) },
    startedAt: Date.now(),
    task: {
      ...{ kind: 'lab_boot', repo: zoo, source: { kind: 'not_copied' }, sameApp: null },
      ...{ composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: null },
      ...{ learnBuildHosts: false, force: false },
    },
    kind: 'running',
    progress: { label: 'building', step: 1, total: 3 },
  })
  const { envelope } = await pc.cli('status', '--json')
  const about = envelope.warnings.filter(({ message }) => message.includes(zoo))
  assert.deepEqual(about, [])
})

test('a lab whose restore was killed before Kovo joined its network can be reached after the next kovo up', async t => {
  let isKilled = false
  const networks = {}
  const { pc, zoo, project } = await threeLabs(t, async (repo, begin) => {
    const ready = await begin(repo)
    const joined = await joinNetwork(pc.labs.engine, 'kovo-1', 'n', 'a')
    assert.equal(joined.kind, 'joined')
    return ready
  })
  const { docker } = pc.labs.engine
  // Kovo's own container, for the real look whether the lab is live.
  pc.labs.engine.docker = async args => {
    const ok = stdout => ({ code: 0, stdout, stderr: '' })
    const cmd = args.join(' ')
    if (cmd.startsWith('ps -q --filter label=com.docker.compose.project=kovo '))
      return ok('kovo-1\n')
    if (!args.includes('kovo-1')) return docker(args)
    if (args[0] === 'inspect') return ok(JSON.stringify({ default: {}, ...networks }))
    if (args[0] === 'network' && args[1] === 'connect') networks[args[2]] = {}
    if (args[0] !== 'exec') return ok('')
    return 'n' in networks ? ok('200') : { code: 1, stdout: '', stderr: 'ENOTFOUND' }
  }
  // The look that setup makes, too, and not the stand-in, to which every container that runs is a live lab.
  pc.world.setup.labLive = (ctx, engine, home, repo, deadline) =>
    labLive(ctx, engine, home, repo, async () => true, deadline)
  pc.labs.remove(pc.shopProject)
  pc.labs.remove(project(join(pc.homedir, 'app')))
  assert.equal((await pc.cli('down')).code, 0)
  const { spawnJob } = pc.world.setup
  pc.world.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.repo !== zoo || isKilled) return spawnJob(ctx, deps)(home, name, task, startedAt)
    // Its containers run, and then the process is killed (the memory was short, or the user logged out).
    isKilled = true
    await beginStart(pc.labs.engine, home, project(zoo), zoo, LAB_COMPOSE_FILE)
    pc.labs.up(project(zoo))
    return GONE
  }
  const settle = async () => {
    for (let i = 0; i < 100; i++) await delay(10)
  }
  await pc.cli('up', '--no-wait', '--json')
  await settle()
  assert.equal(isKilled, true)
  assert.equal(existsSync(join(pc.home, 'labs', `${project(zoo)}.stopped-by-down`)), true)
  await pc.cli('up', '--no-wait', '--json')
  await settle()
  const ctx = { now: Date.now, sleep: () => delay(1), platform: 'linux' }
  const live = await labLive(ctx, pc.labs.engine, pc.home, zoo, async () => true, Date.now())
  assert.deepEqual(live, { kind: 'live' })
})

for (const command of [
  ['status', '--json'],
  ['setup', '--json'],
  ['up', '--no-wait', '--json'],
])
  test(`kovo ${command[0]} names the lab whose start record this user may not read, and does not fail`, async t => {
    if (process.getuid() === 0) return t.skip('root reads everything')
    const { pc, zoo, project, jobsEnd } = await threeLabs(t, (repo, begin) => begin(repo))
    assert.equal((await pc.cli('down')).code, 0)
    // As `sudo kovo lab boot` leaves it.
    const record = join(pc.home, 'labs', `${project(zoo)}.started-in`)
    chmodSync(record, 0)
    if (command[0] === 'status') pc.labs.up(pc.shopProject)
    const { envelope, said } = await pc.cli(...command)
    await jobsEnd()
    chmodSync(record, 0o600)
    assert.equal(envelope.status, 'ok', said)
    assert.ok(said.includes(record), said)
  })

test('kovo down does not promise the return of a lab that waited and whose folder is another one now', async t => {
  const { pc, zoo } = await threeLabs(t, (repo, begin) => begin(repo))
  assert.equal((await pc.cli('down')).code, 0)
  // Every job is a process of its own that takes its time.
  pc.world.setup.spawnJob = () => async () => {
    const { child } = startForTest(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
      ...{ cwd: pc.homedir, env: process.env, detached: true },
    })
    return child.pid
  }
  await pc.cli('up', '--no-wait', '--json')
  replaceFolder(zoo)
  const { said } = await pc.cli('down')
  const line = said.split('\n').filter(one => one.includes(zoo) && one.includes('starts it again'))
  assert.deepEqual(line, [])
})
