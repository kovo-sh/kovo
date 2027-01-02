/**
 * A worker container that Docker takes long to create: Kovo waits for as long as Docker answers, says so once, and ends
 * the wait when Docker no longer answers or the caller stops. A container that appears after that is removed.
 *
 * Real `LinuxWorkerBackend` and shell pool over a stand-in engine; the test controls the clock, `AbortSignal.timeout`
 * included.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { readFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { PassThrough } from 'node:stream'
import { startOneScanWorker } from '../src/server/app/rpc/scan-worker.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import { workerSandboxStartupFailureOf } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { withEnv } from './helpers/with-env.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const SECOND = 1_000
const flush = async () => {
  for (let i = 0; i < 20; i += 1) await new Promise(resolve => setImmediate(resolve))
}

/** The clock of one test: `pass(ms)` runs every timer on the way, second by second. */
function clock(t: TestContext) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  t.mock.method(AbortSignal, 'timeout', (ms: number) => {
    const late = new AbortController()
    const reason = new DOMException('The operation was aborted due to timeout', 'TimeoutError')
    setTimeout(() => late.abort(reason), ms)
    return late.signal
  })
  return async (seconds: number) => {
    for (let i = 0; i < seconds; i += 1) {
      await flush()
      t.mock.timers.tick(SECOND)
    }
    await flush()
  }
}

/** Never settles until `signal` aborts, as the CLI of a hung engine does. */
const hang = (signal: AbortSignal) =>
  new Promise<never>((_, reject) => {
    if (signal.aborted) return reject(signal.reason as Error)
    signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true })
  })

/**
 * An engine that holds every create until `finish()`. It finishes a create whose CLI was ended too, as a daemon does.
 * `answers` is whether it says anything else.
 */
function engine() {
  const containers = new Set<string>()
  const held: (() => void)[] = []
  const state = { answers: true }
  const docker: DockerRunner = async (args, signal) => {
    signal.throwIfAborted()
    if (args[1] === 'create') {
      const name = args[args.indexOf('--name') + 1]!
      const made = new Promise<string>(resolve =>
        held.push(() => {
          containers.add(name)
          resolve('')
        }),
      )
      return Promise.race([made, hang(signal)])
    }
    if (!state.answers) return hang(signal)
    if (args[1] === 'rm' && !containers.delete(args.at(-1)!)) throw new Error('No such container')
    if (args[1] === 'ls' && args.includes('{{.Names}}')) return [...containers].join('\n')
    if (args[1] === 'start')
      return JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
    return ''
  }
  return { docker, containers, state, finish: () => held.splice(0).forEach(make => make()) }
}

/** An attached worker that answers every command with exit code 0. */
function answeringWorker(): ChildProcess {
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    kill: () => true,
  })
  const result = {
    ...{ exitCode: 0, signal: null, timedOut: false, durationMs: 1 },
    ...{ totalBytes: 0, truncated: false, stdout: '', stderr: '' },
  }
  child.stdin.on('data', (chunk: Buffer) => {
    const { id, op } = JSON.parse(chunk.toString()) as { id: string; op: string }
    if (op === 'shell_exec') child.stdout.write(`${JSON.stringify({ id, ok: true, result })}\n`)
  })
  return child as unknown as ChildProcess
}

class ProbeBackend extends LinuxWorkerBackend {
  get tracked(): number {
    return this.activeContainers.size
  }
}

function lab(t: TestContext) {
  const env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
  t.after(() => env[Symbol.dispose]())
  const pass = clock(t)
  const warn = t.mock.method(console, 'warn', () => undefined)
  const docker = engine()
  const backend = new ProbeBackend({
    dockerRunner: docker.docker,
    sessionSpawner: answeringWorker,
  })
  const said = () => warn.mock.calls.filter(c => /longer than usual/.test(String(c.arguments[0])))
  return { ...docker, pass, said, backend }
}

/** What a promise came to, readable while it is still open. */
function watched<T>(promise: Promise<T>) {
  const seen: { outcome: 'open' | 'done' | 'failed'; value?: T; error?: unknown } = {
    outcome: 'open',
  }
  promise.then(
    value => Object.assign(seen, { outcome: 'done', value }),
    (error: unknown) => Object.assign(seen, { outcome: 'failed', error }),
  )
  return seen
}

const JOB = { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }

test('the scan worker check waits for a Docker that needs 40 s for the container, and then removes it', async t => {
  const l = lab(t)
  const check = watched(startOneScanWorker(l.backend, l.docker, new AbortController().signal))
  await l.pass(40)
  assert.equal(check.outcome, 'open', 'Docker is at work')
  l.finish()
  await l.pass(1)
  assert.deepEqual(check.value, { kind: 'started' })
  assert.deepEqual([l.containers.size, l.backend.tracked], [0, 0])
  assert.equal(l.said().length, 1)
})

test('a one-shot worker may take longer to be created than its command may run', async t => {
  const l = lab(t)
  const run = watched(l.backend.run({ ...JOB, timeoutMs: SECOND }, new AbortController().signal))
  await l.pass(300)
  assert.equal(run.outcome, 'open')
  l.finish()
  await l.pass(1)
  assert.equal(run.value?.stdout, 'ok')
  assert.equal(l.containers.size, 0)
})

test('a Docker that no longer answers ends the wait as an unavailable engine, and is cleaned up once it is back', async t => {
  const l = lab(t)
  const open = watched(l.backend.openSession('a1', new AbortController().signal))
  await l.pass(20)
  l.state.answers = false
  await l.pass(120)
  assert.equal(open.outcome, 'failed')
  assert.equal(workerSandboxStartupFailureOf(open.error)?.code, 'CONTAINER_ENGINE_UNAVAILABLE')
  assert.equal(l.backend.tracked, 1, 'nothing confirmed that the container is gone')

  l.state.answers = true
  l.finish()
  assert.equal(l.containers.size, 1)
  await l.backend.reclaimInactive()
  assert.deepEqual([l.containers.size, l.backend.tracked], [0, 0])
})

test('a caller that stops is let go at once, and the container that appears later is removed', async t => {
  for (const call of ['openSession', 'run'] as const) {
    const l = lab(t)
    const stop = new AbortController()
    const started: Promise<unknown> =
      call === 'run' ? l.backend.run(JOB, stop.signal) : l.backend.openSession('a1', stop.signal)
    const open = watched(started)
    await l.pass(5)
    stop.abort(new Error('the user stopped the scan'))
    await flush()
    assert.equal(open.outcome, 'failed', call)
    assert.match(String(open.error), /the user stopped the scan/)
    await l.pass(60)
    l.finish()
    await l.pass(1)
    assert.deepEqual([l.containers.size, l.backend.tracked], [0, 0], call)
    assert.equal(l.said().length, 0, 'nobody waits any more')
    t.mock.timers.reset()
    t.mock.restoreAll()
  }
})

test('the 45 s of the scan worker check end in its own words, also when Docker never answers', async t => {
  const l = lab(t)
  l.state.answers = false
  const check = watched(startOneScanWorker(l.backend, l.docker, AbortSignal.timeout(45 * SECOND)))
  await l.pass(46)
  assert.deepEqual(check.value, {
    kind: 'failed',
    detail: 'the container engine did not start it in time',
  })
  l.state.answers = true
  l.finish()
  await l.pass(1)
  assert.deepEqual([l.containers.size, l.backend.tracked], [0, 0])
})

test('a scan whose workers all wait says so once, in its own log', async t => {
  const l = lab(t)
  let said = 0
  const pool = createWorkerShellPool({
    backend: l.backend,
    assignmentId: 'a1',
    runId: 'run-slow',
    reposDir: SOURCE_REPO_DIR,
    capacity: 3,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => void (said += 1),
  })
  const signal = new AbortController().signal
  const leases = Promise.all([pool.acquire(signal), pool.acquire(signal), pool.acquire(signal)])
  await l.pass(14)
  assert.equal(said, 0)
  await l.pass(50)
  assert.equal(said, 1)
  assert.equal(l.said().length, 0, 'not in the server log as well')
  l.finish()
  await l.pass(1)
  for (const lease of await leases) await lease.release()
  await pool.close()
  assert.equal(l.containers.size, 0)
})

test('the server and the CLI give a live Docker the same time to answer', () => {
  const limit = (path: string) =>
    /ENGINE_ANSWER_TIMEOUT_MS = ([\d_]+)/.exec(readFileSync(path, 'utf8'))?.[1]
  const cli = limit('packages/cli/src/lab-boot-diagnostics.mjs')
  assert.ok(cli)
  assert.equal(limit('src/server/runtime/sandbox/worker-create-wait.ts'), cli)
})
