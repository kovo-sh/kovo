/**
 * Worker container faults ($0, offline): the REAL seam sandbox over the REAL shell pool and `LinuxWorkerBackend`; only
 * the Docker CLI and the attached session child are fakes.
 *
 *   1. A wedged session RPC ends in a typed `SessionExecFault` and the command is never sent a second time, while a
 *      container that died is still replaced.
 *   2. The one-shot `run` removes its container strictly before the host dirs mounted into it.
 *   3. A container whose removal is unconfirmed keeps its mounts and ledger entry (`run` and sessions alike).
 *   4. A requested but missing source root refuses the worker before any container is created.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter, once } from 'node:events'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { PassThrough } from 'node:stream'
import { describe, test, type TestContext } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { SHELL_EXEC_RPC_GRACE_MS } from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import {
  SessionExecFaultError,
  sessionExecFaultOf,
} from '../src/server/runtime/sandbox/worker-backend-exec.ts'
import { ReposMountMissingError } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { workerSandboxStartupFailureOf } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { withEnv } from './helpers/with-env.ts'

const TIMEOUT_MS = 1_000
const RPC_TIMEOUT_MS = TIMEOUT_MS + SHELL_EXEC_RPC_GRACE_MS

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-teardown-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** What the attached child does with a `shell_exec` frame. */
type Reply = 'wedge' | 'die' | 'answer'

/** A seam sandbox whose nth command gets `replies[n]`; `frames` emits `command` once per command a container received. */
function lab(t: TestContext, replies: readonly Reply[]) {
  const frames = new EventEmitter()
  const received: string[] = []
  const spawnSession = (): ChildProcess => {
    const child = Object.assign(new EventEmitter(), {
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      kill: () => true,
    })
    createInterface({ input: child.stdin }).on('line', line => {
      const msg = JSON.parse(line) as { id: string; op: string; command: string }
      if (msg.op !== 'shell_exec') return
      const reply = replies[received.push(msg.command) - 1] ?? 'answer'
      if (reply === 'die') child.emit('close', 137)
      if (reply === 'answer') {
        const result = {
          exitCode: 0,
          signal: null,
          timedOut: false,
          durationMs: 1,
          totalBytes: 2,
          truncated: false,
          stdout: 'ok',
          stderr: '',
        }
        child.stdout.write(`${JSON.stringify({ id: msg.id, ok: true, result })}\n`)
      }
      frames.emit('command')
    })
    return child as unknown as ChildProcess
  }
  const backend = new LinuxWorkerBackend({
    dockerRunner: async () => '',
    sessionSpawner: spawnSession,
  })
  const reposDir = tempDir(t)
  writeFileSync(join(reposDir, 'a.ts'), 'export const a = 1\n')
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-teardown',
    reposDir,
    capacity: 1,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend,
  })
  const counts: Record<string, number> = {}
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    pool,
    leaseMode: 'lazy_shared_pool',
    bump: (name, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
    seedSharedPlane: () => undefined,
    runScratchDir: tempDir(t),
  })
  t.after(async () => {
    t.mock.timers.reset()
    await sandbox.dispose()
    await pool.close()
    await backend.close()
  })
  return { sandbox, counts, received, frames }
}

/** Every production way a command reaches a container. */
const ROUTES = {
  'per-call port': { command: 'ls', open: async (l: ReturnType<typeof lab>) => l.sandbox.port },
  'pooled workspace': {
    command: 'ls',
    open: async (l: ReturnType<typeof lab>) =>
      (await l.sandbox.openWorkspace('w1', new AbortController().signal)).sandbox,
  },
  'sticky workspace': {
    command: 'ls /kovo-scratch',
    open: async (l: ReturnType<typeof lab>) =>
      (await l.sandbox.openWorkspace('w1', new AbortController().signal)).sandbox,
  },
} as const

describe('a session fault replays a command only when it is safe to', () => {
  for (const [route, { command, open }] of Object.entries(ROUTES)) {
    test(`${route}: a wedged RPC is a typed fault and the command runs once`, async t => {
      using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
      const l = lab(t, ['wedge'])
      const port = await open(l)
      t.mock.timers.enable({ apis: ['setTimeout'] })
      const sent = once(l.frames, 'command')
      const settled = port.execBash({ command, timeoutMs: TIMEOUT_MS }).then(
        () => assert.fail('a wedged command cannot succeed'),
        (error: unknown) => error,
      )
      await sent
      t.mock.timers.tick(RPC_TIMEOUT_MS)
      const error = await settled
      assert.deepEqual(sessionExecFaultOf(error), {
        kind: 'rpc_timeout',
        timeoutMs: RPC_TIMEOUT_MS,
      })
      assert.deepEqual(l.received, [command], 'never sent to a second container')
      assert.equal(l.counts['workspace.shell_replaced'], undefined)
      assert.equal(l.counts['sandbox.shell_replaced'], undefined)
      t.mock.timers.reset()
      assert.equal((await port.execBash({ command: 'pwd' })).exitCode, 0, 'the next command works')
    })

    test(`${route}: a container that died is still replaced`, async t => {
      using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
      const l = lab(t, ['die'])
      const port = await open(l)
      assert.equal((await port.execBash({ command })).exitCode, 0)
      assert.deepEqual(l.received, [command, command])
    })
  }

  test('the fault is found behind a cause link, and no other error carries one', () => {
    const fault = new SessionExecFaultError({ kind: 'rpc_timeout', timeoutMs: 5 })
    assert.equal(sessionExecFaultOf(new Error('wrapped', { cause: fault })), fault.fault)
    assert.equal(sessionExecFaultOf(new Error(fault.message)), null)
  })
})

/** The host dir a `container create` argv mounts at `target`. */
function mountSource(args: readonly string[], target: string): string {
  const mount = args.find(arg => arg.includes(target) && /(?:src|source)=|:/.test(arg))
  const source = mount?.match(/(?:src|source)=([^,]+)/)?.[1] ?? mount?.split(':')[0]
  assert.ok(source && existsSync(source), `${target} is mounted from a live host dir`)
  return source
}

describe('one-shot run teardown', () => {
  for (const outcome of ['answered', 'failed'] as const) {
    test(`${outcome}: the container is gone before the host dirs mounted into it`, async t => {
      using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
      const reposDir = tempDir(t)
      writeFileSync(join(reposDir, 'a.ts'), 'export const a = 1\n')
      class ProbeBackend extends LinuxWorkerBackend {
        get tracked(): number {
          return this.activeContainers.size
        }
      }
      let mounts: string[] = []
      const atRemoval: unknown[] = []
      const observe = () => atRemoval.push([mounts.map(dir => existsSync(dir)), backend.tracked])
      const backend: ProbeBackend = new ProbeBackend({
        dockerRunner: async args => {
          if (args[1] === 'create')
            mounts = [mountSource(args, '/kovo-ipc'), mountSource(args, '/repos')]
          if (args[1] === 'start') {
            if (outcome === 'failed') throw new Error('start failed')
            return JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
          }
          if (args[1] === 'rm') {
            observe()
            await new Promise(resolve => setImmediate(resolve)) // the daemon is still removing it
            observe()
          }
          return ''
        },
      })
      t.after(() => backend.close())
      const run = backend.run(
        { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
        new AbortController().signal,
        { reposDir },
      )
      if (outcome === 'failed') await assert.rejects(run, /start failed/)
      else assert.equal((await run).stdout, 'ok')
      const intact = [[true, true], 1]
      assert.deepEqual(atRemoval, [intact, intact], 'dirs and tracking outlive the container')
      assert.deepEqual(
        mounts.map(dir => existsSync(dir)),
        [false, false],
      )
      assert.equal(backend.tracked, 0)
    })
  }
})

/** The two ways a backend starts a container over `/repos`, each run through to its teardown. */
const CONTAINER_CALLS = {
  'one-shot run': async (backend: LinuxWorkerBackend, reposDir?: string) => {
    const job = { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }
    await backend.run(job, new AbortController().signal, reposDir === undefined ? {} : { reposDir })
  },
  session: async (backend: LinuxWorkerBackend, reposDir?: string) => {
    const options = reposDir === undefined ? {} : { reposDir }
    const session = await backend.openSession('a1', new AbortController().signal, options)
    await session.close()
  },
} as const

/** A backend over a fake engine whose `rm` and `ls` are scripted; `creates` holds every create argv. */
function engineLab(
  t: TestContext,
  engine: { rm: () => string; ls: () => string; create?: (argv: string[]) => void },
) {
  const creates: string[][] = []
  class ProbeBackend extends LinuxWorkerBackend {
    get tracked(): number {
      return this.activeContainers.size
    }
  }
  const backend = new ProbeBackend({
    dockerRunner: async args => {
      if (args[1] === 'create') {
        creates.push(args)
        engine.create?.(args)
      }
      if (args[1] === 'rm') return engine.rm()
      if (args[1] === 'ls') return engine.ls()
      return args[1] === 'start'
        ? JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
        : ''
    },
    sessionSpawner: () =>
      Object.assign(new EventEmitter(), {
        stdin: new PassThrough(),
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        kill: () => true,
      }) as unknown as ChildProcess,
  })
  t.after(() => backend.close())
  return { backend, creates }
}

const refuse = (): never => {
  throw new Error('daemon timeout')
}

for (const [route, call] of Object.entries(CONTAINER_CALLS)) {
  describe(`${route}: removal and source root`, () => {
    for (const [outcome, ls] of [
      ['retained', refuse],
      ['absent', () => ''],
    ] as const) {
      test(`failed removals, container ${outcome}`, async t => {
        using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
        const warn = t.mock.method(console, 'warn', () => undefined)
        const reposDir = tempDir(t)
        writeFileSync(join(reposDir, 'a.ts'), 'export const a = 1\n')
        let mounts: string[] = []
        const { backend } = engineLab(t, {
          rm: refuse,
          ls,
          create: argv => {
            mounts = [mountSource(argv, '/kovo-ipc'), mountSource(argv, '/repos')]
          },
        })
        await call(backend, reposDir)
        const kept = outcome === 'retained'
        assert.deepEqual(
          mounts.map(dir => existsSync(dir)),
          [kept, kept],
          'mounts live as long as the container may',
        )
        assert.equal(backend.tracked, kept ? 1 : 0)
        const warned = warn.mock.calls.some(c => String(c.arguments[0]).includes('exit reaper'))
        assert.equal(warned, kept)
        if (kept)
          t.after(() => mounts.forEach(dir => rmSync(dir, { recursive: true, force: true })))
      })
    }

    test('a missing source root is a startup refusal; an unset one runs without /repos', async t => {
      using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
      const { backend, creates } = engineLab(t, { rm: () => '', ls: () => '' })
      await assert.rejects(call(backend, join(tempDir(t), 'gone')), (error: unknown) => {
        assert.ok(error instanceof ReposMountMissingError)
        assert.equal(workerSandboxStartupFailureOf(error)?.code, 'REPOS_MOUNT_MISSING')
        return true
      })
      assert.equal(creates.length, 0, 'no source-less container was created')
      assert.equal(backend.tracked, 0)
      await call(backend)
      assert.equal(creates.length, 1)
      assert.ok(!creates[0]?.some(arg => arg.includes('/repos')))
    })
  })
}
