// `kovo setup --runtime` that fails on its way: the user runs the same command again, and however often it failed before, the old
// sandbox is stopped before Kovo goes on with the new one, or Kovo says that it is not. The jobs are real processes.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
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
      assert.equal(await discardJob(h.home, 'runtime', port), 'ended')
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
 * the stop of production; `docker` answers what the Docker of this computer is asked. @param {(line: string) => object | null} docker
 */
function unfinished(t, engine, docker) {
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
  const runner = async (cmd, args = []) => {
    const line = [cmd, ...args].join(' ')
    ran.push(line)
    if (line === 'uname -m') return { code: 0, stdout: 'x86_64\n', stderr: '' }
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
