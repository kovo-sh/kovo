// `kovo setup --runtime` that fails on its way: the user runs the same command again, and however often it failed before, the old
// sandbox is stopped before Kovo goes on with the new one, or Kovo says that it is not. The jobs are real processes.
import assert from 'node:assert/strict'
import fs, { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { discardJob, JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import { startDetachedNode } from '../packages/cli/src/detached-process.mjs'
import { isPidAlive, osProcessPort } from '../packages/cli/src/openrouter-signin.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import {
  initialSetupState,
  loadSetupState,
  saveSetupState,
} from '../packages/cli/src/setup-state.mjs'
import { stackPaths } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import './helpers/linux-system-files.mjs'

const SETUP = ['setup', '--json', '--skip-model-key', '--app-current']
const change = to => ['setup', '--json', '--runtime', to]
const NAMES = { vm: 'the Kovo VM', native: 'Docker' }
const DIRECTIONS = [
  { from: 'native', to: 'vm' },
  { from: 'vm', to: 'native' },
]
const ENDS = 'setTimeout(() => {}, 60_000)'
const IGNORES_SIGTERM = `process.on('SIGTERM', () => {}); ${ENDS}`
const tick = (ms = 5) => new Promise(resolve => setTimeout(resolve, ms))

/** The clock of a call: a wait of 25 s for a job runs fast. @param {number} pause real ms of each sleep */
function fastClock(pause) {
  let now = Date.now()
  return {
    now: () => now,
    sleep: async ms => {
      now += ms
      await tick(pause)
    },
  }
}

/** A sandbox `from` whose install is at work in a real process that runs `script`, and `sandboxes`: which ones run. */
async function installing(t, from, script = ENDS) {
  const h = harness(t)
  // On a busy computer a job that ends needs real time for it; only one that never ends uses the whole wait.
  const clock = fastClock(script === ENDS ? 20 : 5)
  const inline = h.setup.spawnJob
  let pid = null
  const ready = join(h.repo, 'job-is-up')
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (pid !== null) return inline(ctx, deps)(home, name, task, startedAt)
    const entry = join(h.repo, 'install.mjs')
    writeFileSync(
      entry,
      `import { writeFileSync } from 'node:fs'; ${script}; writeFileSync(${JSON.stringify(ready)}, '')`,
    )
    pid = await startDetachedNode({ entry, payload: {}, env: process.env })
    t.after(() => isPidAlive(pid) && process.kill(pid, 'SIGKILL'))
    while (!existsSync(ready)) await tick()
    const owner = { schema: JOB_SCHEMA, pid, identity: identityOf(pid), task, startedAt }
    publishJob(home, name, {
      ...owner,
      kind: 'running',
      progress: { label: 'installing', step: 2, total: 3 },
    })
    return pid
  }
  const run = args => h.cli(args, clock)
  const first = await run([...SETUP, '--runtime', from])
  assert.equal(first.data.next.step, 'runtime', first.stdout)
  assert.equal(first.data.next.kind, 'running')
  // What the install had started already.
  const sandboxes = new Set([from])
  h.setup.stopSandbox = async (_ctx, _home, engine) => {
    h.vm.push(`stop:${engine}`)
    sandboxes.delete(engine)
    return { kind: 'stopped' }
  }
  const saved = () => loadSetupState(h.home, 0).runtime.engine
  return { ...h, clock, run, sandboxes, saved, pid, alive: () => isPidAlive(pid) }
}

/** The change is through: the old sandbox is stopped, and Kovo runs on the other one. */
function assertChanged(h, call, { from, to }) {
  assert.equal(call.envelope.status, 'ok', call.stdout)
  assert.equal(call.data.complete, true, call.stdout)
  assert.match(call.data.message, new RegExp(`Kovo now runs on ${NAMES[to]}`))
  assert.equal(
    h.sandboxes.has(from),
    false,
    `the old sandbox (${from}) still runs, and Kovo does not say so`,
  )
  assert.equal(h.saved(), to)
}

for (const direction of DIRECTIONS) {
  const { from, to } = direction
  const name = `${from} to ${to}`

  test(`${name}: a stop that failed is done by the next try, however often it failed`, async t => {
    const h = await installing(t, from)
    const stop = h.setup.stopSandbox
    h.setup.stopSandbox = async () => {
      throw new Error('it does not stop')
    }
    for (const attempt of [1, 2, 3]) {
      const failed = await h.run(change(to))
      assert.equal(failed.envelope.status, 'error', `try ${attempt}: ${failed.stdout}`)
      assert.match(failed.data.message, /it does not stop/)
      assert.equal(h.alive(), false, 'the job of the old sandbox has ended')
      assert.equal(h.saved(), from, 'Kovo still knows which sandbox runs')
    }
    h.setup.stopSandbox = stop
    assertChanged(h, await h.run(change(to)), direction)
  })

  test(`${name}: a job that outlives the wait and then ends does not hide the old sandbox`, async t => {
    const h = await installing(t, from, IGNORES_SIGTERM)
    for (const attempt of [1, 2]) {
      const failed = await h.run(change(to))
      assert.equal(failed.envelope.status, 'error', `try ${attempt}: ${failed.stdout}`)
      assert.match(failed.data.message, /background job "runtime" for the old one is still running/)
      assert.ok(h.alive())
      assert.deepEqual(h.vm, [], 'nothing stops under a job at work')
    }
    process.kill(h.pid, 'SIGKILL')
    while (h.alive()) await tick()
    assertChanged(h, await h.run(change(to)), direction)
  })

  test(`${name}: a crash after the job ended, or after the sandbox stopped, is made good by the next try`, async t => {
    for (const stopped of [false, true]) {
      const h = await installing(t, from)
      // What a call that dies there leaves: no job any more, and nothing saved.
      const port = { ...osProcessPort, kill: pid => osProcessPort.kill(pid, 'SIGTERM'), ...h.clock }
      assert.equal((await discardJob(h.home, 'runtime', port, 'by the test')).kind, 'ended')
      if (stopped) h.sandboxes.delete(from)
      assertChanged(h, await h.run(change(to)), direction)
    }
  })

  test(`${name}: once it is through, a further try stops nothing`, async t => {
    const h = await installing(t, from)
    assertChanged(h, await h.run(change(to)), direction)
    const stops = h.vm.filter(line => line.startsWith('stop:'))
    assert.deepEqual(stops, [`stop:${from}`])
    assert.equal((await h.run(change(to))).envelope.status, 'ok')
    assert.deepEqual(
      h.vm.filter(line => line.startsWith('stop:')),
      stops,
    )
  })
}

test('giving the change up after a failed try keeps the old sandbox', async t => {
  const h = await installing(t, 'native')
  const stop = h.setup.stopSandbox
  h.setup.stopSandbox = async () => {
    throw new Error('it does not stop')
  }
  assert.equal((await h.run(change('vm'))).envelope.status, 'error')
  h.setup.stopSandbox = stop
  const kept = await h.run(['setup', '--json'])
  assert.equal(kept.data.complete, true, kept.stdout)
  assert.deepEqual([...h.sandboxes], ['native'])
  assert.equal(h.saved(), 'native')
})

const DATA = 'the data of the user'

/**
 * Setup chose `engine`, whose install has not finished, and Kovo's stack files are there from the sandbox before. The change runs
 * the stop of production; `docker` answers what this computer is asked. @param {(line: string) => object | null} docker
 * @param {{ arch?: string, runtimeDone?: boolean }} [more] `runtimeDone`: the install has finished, in the user's own Docker
 */
function unfinished(t, engine, docker, more = {}) {
  const h = harness(t)
  h.setup.stopSandbox = undefined
  const user = dirname(h.home)
  const state = initialSetupState(Date.now())
  const at = new Date().toISOString()
  const steps = { ...state.steps, preflight: { status: 'done', at, details: {} } }
  saveSetupState(h.home, { ...state, steps, runtime: { setting: engine, engine } })
  const data = join(linuxPaths(user, {}).dataRoot, 'volume')
  for (const [file, text] of [
    [data, DATA],
    [stackPaths(h.home).compose, 'services: {}\n'],
  ]) {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, text)
  }
  const ran = []
  const { arch = 'x86_64', runtimeDone = false } = more
  if (runtimeDone) {
    const details = { engine: 'docker' }
    const done = { ...steps, runtime: { status: 'done', at, details } }
    saveSetupState(h.home, { ...state, steps: done, runtime: { setting: engine, engine } })
  }
  const runner = async (cmd, args = []) => {
    const line = [cmd, ...args].join(' ')
    ran.push(line)
    if (line === 'uname -m') return { code: 0, stdout: `${arch}\n`, stderr: '' }
    if (line === 'id -u') return { code: 0, stdout: '1000\n', stderr: '' }
    if (line === 'id -un') return { code: 0, stdout: 'ana\n', stderr: '' }
    return docker(line) ?? { code: 1, stdout: '', stderr: `${cmd}: no answer` }
  }
  const run = args => h.cli(args, { ...fastClock(5), runner })
  return { ...h, run, ran, kept: () => readFileSync(data, 'utf8') === DATA }
}

for (const { from, to } of DIRECTIONS)
  test(`${from} to ${to} with nothing running: nothing has to answer or start for the change, and the data stays`, async t => {
    const h = unfinished(t, from, () => null)
    const changed = await h.run([...SETUP, '--runtime', to])
    assert.equal(changed.envelope.status, 'ok', changed.stdout)
    assert.equal(changed.data.complete, true)
    assert.equal(loadSetupState(h.home, 0).runtime.engine, to)
    assert.deepEqual(
      h.ran.filter(line => /compose.* (up|down)|dockerd|systemctl|^kill/.test(line)),
      [],
    )
    assert.ok(h.kept())
  })

test('a Docker that answers before its install finished: the Kovo in it is stopped, or Kovo says that it is not', async t => {
  let stops = false
  const h = unfinished(t, 'native', line => {
    if (/ down( |$)/.test(line))
      return stops
        ? { code: 0, stdout: '', stderr: '' }
        : { code: 1, stdout: '', stderr: 'it does not stop' }
    return line.startsWith('docker ')
      ? {
          code: 0,
          stdout: line.includes('--format {{.ServerVersion}}') ? '29.0.0\n' : '',
          stderr: '',
        }
      : null
  })
  const downs = () => h.ran.filter(line => / down( |$)/.test(line))
  for (const attempt of [1, 2]) {
    const failed = await h.run([...SETUP, '--runtime', 'vm'])
    assert.equal(failed.envelope.status, 'error', failed.stdout)
    assert.match(failed.data.message, /docker compose down/)
    assert.equal(downs().length, attempt)
    assert.equal(loadSetupState(h.home, 0).runtime.engine, 'native')
  }
  stops = true
  const changed = await h.run([...SETUP, '--runtime', 'vm'])
  assert.equal(changed.data.complete, true, changed.stdout)
  assert.equal(downs().length, 3)
  assert.ok(
    downs().every(line => !line.includes('--volumes')),
    'the data stays',
  )
  assert.ok(h.kept())
})

const said = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const refused = stderr => ({ code: 1, stdout: '', stderr })
const containerOf = folder => ({
  Id: 'c1',
  Name: '/kovo-kovo-1',
  Image: 'sha256:1',
  Ref: 'ghcr.io/kovo-sh/kovo:1',
  Labels: {
    'com.docker.compose.project': 'kovo',
    'com.docker.compose.service': 'kovo',
    'com.docker.compose.project.working_dir': folder,
  },
  Created: '2026-12-01T00:00:00Z',
  Mounts: [],
  Networks: {},
})

/** The user's Docker without a compose, with the containers of the Kovo in `folder`; null: it has none. */
const withoutCompose = folder => line => {
  if (/compose/.test(line)) return refused("docker: 'compose' is not a docker command.")
  if (!line.startsWith('docker ')) return null
  if (line.includes('{{.ServerVersion}}') || line === 'docker --version') return said('29.0.0\n')
  if (folder() === null) return said()
  if (/ ps /.test(line)) return said('c1\n')
  return said(
    line.includes(' container inspect ') ? `${JSON.stringify(containerOf(folder()))}\n` : '',
  )
}

test('a Docker that answers without a compose: a Kovo in it cannot be stopped, so nothing changes and Kovo says why', async t => {
  let folder = null
  const h = unfinished(
    t,
    'native',
    withoutCompose(() => folder),
  )
  folder = h.home
  const kept = await h.run([...SETUP, '--runtime', 'vm'])
  assert.equal(kept.envelope.status, 'error', kept.stdout)
  assert.match(kept.data.message, /still in the Docker .*compose/)
  assert.deepEqual(
    kept.envelope.remediation.map(({ command }) => command),
    ['kovo setup --runtime native --json'],
  )
  assert.equal(loadSetupState(h.home, 0).runtime.engine, 'native')

  // Clean twins: no Kovo there, or only another one's.
  for (const other of [null, '/home/someone/else/.kovo']) {
    folder = other
    const free = unfinished(
      t,
      'native',
      withoutCompose(() => folder),
    )
    const changed = await free.run([...SETUP, '--runtime', 'vm'])
    assert.equal(changed.data.complete, true, changed.stdout)
  }
})

test('when Kovo cannot even look for a Docker, it does not call the old sandbox stopped', async t => {
  const h = unfinished(t, 'native', () => null, { arch: '' })
  const kept = await h.run([...SETUP, '--runtime', 'vm'])
  assert.equal(kept.envelope.status, 'error', kept.stdout)
  assert.match(kept.data.message, /could not look whether/)
  assert.equal(loadSetupState(h.home, 0).runtime.engine, 'native')
})

test("Kovo's own service that needs minutes to stop is waited for, and one that fails is reported", async t => {
  let state = 'deactivating'
  let stops = 0
  const h = unfinished(t, 'native', line => {
    if (/^systemctl --user is-active/.test(line)) return { ...refused(''), stdout: `${state}\n` }
    if (!/^systemctl --user disable --now/.test(line)) return null
    // `systemctl` gives up waiting; the stop itself goes on.
    return ++stops < 3 ? refused('') : state === 'active' ? refused('Access denied') : said()
  })
  const { unit } = linuxPaths(dirname(h.home), {})
  mkdirSync(dirname(unit), { recursive: true })
  writeFileSync(unit, '')
  const changed = await h.run([...SETUP, '--runtime', 'vm'])
  assert.equal(changed.data.complete, true, changed.stdout)
  assert.equal(stops, 3)
  assert.match(changed.stderr, /waiting for Kovo's Docker to stop/)

  state = 'active'
  const back = await h.run([...SETUP, '--runtime', 'native'])
  assert.equal(back.data.complete, true, back.stdout)
  const failed = await h.run([...SETUP, '--runtime', 'vm'])
  assert.equal(failed.envelope.status, 'error', failed.stdout)
  assert.equal(loadSetupState(h.home, 0).runtime.engine, 'native')
})

test("Kovo's own service that has stopped but would start again with the computer does not count as left", async t => {
  const h = unfinished(t, 'native', line => (line.startsWith('systemctl ') ? said() : null))
  const { unit, unitLink } = linuxPaths(dirname(h.home), {})
  mkdirSync(dirname(unitLink), { recursive: true })
  for (const file of [unit, unitLink]) writeFileSync(file, '')
  const kept = await h.run([...SETUP, '--runtime', 'vm'])
  assert.equal(kept.envelope.status, 'error', kept.stdout)
  assert.match(kept.data.message, /start it again with this computer/)
  assert.equal(loadSetupState(h.home, 0).runtime.engine, 'native')
})

/** Setup is complete on `from`. */
async function complete(t, from) {
  const h = harness(t)
  const run = args => h.cli(args, fastClock(5))
  const first = await run([...SETUP, '--runtime', from])
  assert.equal(first.data.complete, true, first.stdout)
  assert.deepEqual(
    h.vm.filter(line => line.startsWith('stop:')),
    [],
  )
  const stops = () => h.vm.filter(line => line.startsWith('stop:'))
  const saved = () => loadSetupState(h.home, 0).runtime.engine
  return { ...h, run, stops, saved }
}

for (const { from, to } of DIRECTIONS) {
  test(`${from} to ${to} with --reset: the old sandbox is stopped, and Kovo says so`, async t => {
    const h = await complete(t, from)
    const changed = await h.run([...SETUP, '--reset', '--runtime', to])
    assert.equal(changed.data.complete, true, changed.stdout)
    assert.deepEqual([h.stops(), h.saved()], [[`stop:${from}`], to])
    assert.match(
      changed.data.message,
      new RegExp(`ran on ${NAMES[from]}: it was stopped there, and its data there is kept`),
    )
  })

  test(`${from} to ${to} with --reset, and the old sandbox does not stop: nothing is reset, and the next try does it`, async t => {
    const h = await complete(t, from)
    const before = readFileSync(h.stateFile, 'utf8')
    const stop = h.setup.stopSandbox
    h.setup.stopSandbox = async () => {
      throw new Error('it does not stop')
    }
    // An engine that answers: it is the stop that failed.
    const runner = async (cmd, args) => {
      if (cmd === 'uname') return said('x86_64\n')
      if (cmd === 'id') return said(args[0] === '-u' ? '1000\n' : 'ana\n')
      return said('29.0.0\n')
    }
    const args = [...SETUP, '--reset', '--runtime', to]
    const failed = await h.cli(args, { ...fastClock(5), runner })
    assert.equal(failed.envelope.status, 'error', failed.stdout)
    assert.match(failed.data.message, /it does not stop/)
    assert.equal(readFileSync(h.stateFile, 'utf8'), before)
    h.setup.stopSandbox = stop
    assert.equal((await h.run(args)).data.complete, true)
    assert.deepEqual([h.stops(), h.saved()], [[`stop:${from}`], to])
  })

  test(`--reset with a record that cannot be read, to ${to}: whatever runs of the other sandbox is stopped`, async t => {
    const h = await complete(t, from)
    writeFileSync(h.stateFile, '{')
    const changed = await h.run([...SETUP, '--reset', '--runtime', to])
    assert.equal(changed.data.complete, true, changed.stdout)
    assert.deepEqual([h.stops(), h.saved()], [[`stop:${from}`], to])
  })

  test(`--reset that stays on ${from} stops nothing`, async t => {
    const h = await complete(t, from)
    const same = await h.run([...SETUP, '--reset', '--runtime', from])
    assert.equal(same.data.complete, true, same.stdout)
    assert.deepEqual([h.stops(), h.saved()], [[], from])
  })
}

test('a plain --reset goes to the Kovo VM, so it stops the Docker of before too', async t => {
  const h = await complete(t, 'native')
  assert.equal((await h.run([...SETUP, '--reset'])).data.complete, true)
  assert.deepEqual([h.stops(), h.saved()], [['stop:native'], 'vm'])
})

test('--reset on a computer without a record stops nothing', async t => {
  const h = harness(t)
  assert.equal((await h.cli([...SETUP, '--reset'], fastClock(5))).data.complete, true)
  assert.deepEqual(
    h.vm.filter(line => line.startsWith('stop:')),
    [],
  )
})

test('--reset after the user removed the Docker that Kovo ran in goes through, and says what it could not stop', async t => {
  const h = unfinished(t, 'native', () => null, { runtimeDone: true })
  const changed = await h.run([...SETUP, '--reset'])
  assert.equal(changed.data.complete, true, changed.stdout)
  assert.match(changed.data.message, /Docker that Kovo used before does not answer/)
  assert.equal(loadSetupState(h.home, 0).runtime.engine, 'vm')
  assert.ok(h.kept())
})

test('--reset with a record that cannot be read stops the Kovo in the Docker that answers', async t => {
  const h = unfinished(t, 'native', line =>
    line.startsWith('docker ') ? said(line.includes('{{.ServerVersion}}') ? '29.0.0\n' : '') : null,
  )
  writeFileSync(h.stateFile, '{')
  const changed = await h.run([...SETUP, '--reset', '--runtime', 'vm'])
  assert.equal(changed.data.complete, true, changed.stdout)
  const downs = h.ran.filter(line => / down( |$)/.test(line))
  assert.equal(downs.length, 1)
  assert.doesNotMatch(downs[0], /--volumes/)
  assert.ok(h.kept())
})

test(
  'a job that the system does not surely know keeps the sandbox, gets no signal, and is named with what ends it',
  { skip: process.platform !== 'linux' && 'the silent system here is a Linux one' },
  async t => {
    const h = await installing(t, 'native')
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
    const failed = await h.run(change('vm'))
    assert.equal(failed.envelope.status, 'error', failed.stdout)
    assert.match(
      failed.data.message,
      /^Kovo could not change its sandbox: the background job "runtime" of Kovo \(process \d+, last at: installing\) may still run;/,
    )
    assert.match(failed.stdout, /Restart the computer, then run the same command again\./)
    assert.ok(h.alive())
    assert.deepEqual([h.vm, h.saved()], [[], 'native'])
  },
)
