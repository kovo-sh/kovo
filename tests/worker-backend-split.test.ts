/**
 * Worker backend split contract (Council 15): `worker-backend.ts` stays the single public facade over the
 * `worker-backend-{types,docker,helpers,exec,session}.ts` mechanism modules.
 *
 *  1. The facade's runtime export surface is exactly the pinned list (no symbol dropped or added).
 *  2. Facade env-default functions read the live host environment at call time; explicit `env` still wins.
 *  3. The auto-pull gate runs before image-reference validation (opt-out stays a zero-Docker no-op).
 *  4. A cold `LinuxWorkerBackend` session round-trips over the NDJSON stdio channel and is reaped on close.
 *  5. One backend-wide first-open sweep and every one-shot `run` go through the backend's own `reclaimInactive`.
 *  6. Both sweeps (owner-scoped + stale) apply the 3-way `OwnerLiveness` verdict: `alive`
 *     is spared, `dead` is reaped, `foreign_ns` waits for the foreign-owner TTL (never read as alive or dead).
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { tmpdir } from 'node:os'
import { PassThrough } from 'node:stream'
import { describe, it } from 'node:test'
import * as facade from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  LinuxWorkerBackend,
  classifyOwnerLiveness,
  dockerHost,
  ensureWorkerImageAvailable,
  workerAutoPullEnabled,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { workerNamespace } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import { withEnv } from './helpers/with-env.ts'

const FACADE_VALUE_EXPORTS = [
  'BoundedLineDecoder',
  'DEFAULT_FOREIGN_OWNER_TTL_MS',
  'DEFAULT_MAX_STAGE_BYTES',
  'LinuxWorkerBackend',
  'MAX_WORKER_LINE_BYTES',
  'RepoStagingQuotaExceededError',
  'WORKER_OWNER_PID_LABEL',
  'WORKER_OWNER_PID_NS_LABEL',
  'WORKER_OWNER_START_TIME_LABEL',
  'WORKER_POOL_INSTANCE_LABEL',
  'WORKER_SESSION_LABEL',
  'WorkerOutputStreamError',
  'classifyOwnerLiveness',
  'currentPidNamespace',
  'dockerCliRunner',
  'dockerEnv',
  'dockerHost',
  'ensureWorkerImageAvailable',
  'isOwnerPidAlive',
  'prepareReposMount',
  'prepareSessionScratchDir',
  'readProcStartTicks',
  'resolveDoodMountArg',
  'resolveDoodScratchConfig',
  'resolveWorkerSharedGid',
  'shellExecRequestSchema',
  'shellExecResultSchema',
  'stageReadableReposTree',
  'workerAutoPullEnabled',
  'workerContainerCreateArgs',
  'workerProcessSessionId',
]

/** Hermetic Docker CLI + attached-session bridge that answers NDJSON requests like the worker `--session` loop. */
function hermeticSessionDocker() {
  const calls: string[][] = []
  const removed: string[] = []
  const runner: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'container' && args[1] === 'rm')
      removed.push(...args.slice(2).filter(a => !a.startsWith('-')))
    return ''
  }
  const started: string[] = []
  const spawner = (name: string): ChildProcess => {
    started.push(name)
    const child = new EventEmitter() as EventEmitter & {
      stdin: PassThrough
      stdout: PassThrough
      stderr: PassThrough
      kill: () => boolean
    }
    child.stdin = new PassThrough()
    child.stdout = new PassThrough()
    child.stderr = new PassThrough()
    let exited = false
    const exit = () => {
      if (!exited) {
        exited = true
        child.emit('close', 0)
      }
    }
    child.kill = () => {
      exit()
      return true
    }
    let buffered = ''
    child.stdin.on('data', (chunk: Buffer) => {
      buffered += chunk.toString('utf8')
      for (let nl = buffered.indexOf('\n'); nl !== -1; nl = buffered.indexOf('\n')) {
        const msg = JSON.parse(buffered.slice(0, nl)) as {
          id: string
          op: string
          command?: string
        }
        buffered = buffered.slice(nl + 1)
        if (msg.op === 'shutdown') {
          exit()
          continue
        }
        const stdout = `ran:${msg.command}`
        const result = {
          exitCode: 0,
          signal: null,
          timedOut: false,
          durationMs: 1,
          totalBytes: stdout.length,
          truncated: false,
          stdout,
          stderr: '',
        }
        child.stdout.write(JSON.stringify({ id: msg.id, ok: true, result }) + '\n')
      }
    })
    return child as unknown as ChildProcess
  }
  return { runner, spawner, calls, started, removed }
}

describe('worker-backend split facade', () => {
  it('re-exports exactly the pinned runtime surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
    assert.equal(typeof LinuxWorkerBackend.prototype.openSession, 'function')
    assert.equal(typeof LinuxWorkerBackend.prototype.reclaimInactive, 'function')
  })

  it('env-default functions read the live host environment; an explicit env still wins', () => {
    {
      using _env = withEnv({
        DOCKER_HOST: 'tcp://localhost:2375',
        KOVO_WORKER_AUTO_PULL: 'yes',
      })
      assert.equal(dockerHost(), 'tcp://localhost:2375')
      assert.equal(workerAutoPullEnabled(), true)
      assert.equal(
        dockerHost({ DOCKER_HOST: 'unix:///run/user/1000/docker.sock' }),
        'unix:///run/user/1000/docker.sock',
      )
    }
    using _env = withEnv({
      KOVO_WORKER_AUTO_PULL: undefined,
    })
    assert.equal(workerAutoPullEnabled(), false)
  })

  it('auto-pull opt-out is a zero-Docker no-op; opt-in validates the image reference first', async () => {
    const docker = hermeticSessionDocker()
    const signal = new AbortController().signal
    await ensureWorkerImageAvailable('-bad image', docker.runner, signal, { env: {} })
    assert.equal(docker.calls.length, 0)
    await assert.rejects(
      ensureWorkerImageAvailable('-bad image', docker.runner, signal, {
        env: { KOVO_WORKER_AUTO_PULL: '1' },
      }),
      /Invalid worker container image reference/,
    )
    assert.equal(docker.calls.length, 0)
  })

  it('a cold session round-trips over the stdio channel and its container is reaped on close', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    const docker = hermeticSessionDocker()
    const backend = new LinuxWorkerBackend({
      dockerRunner: docker.runner,
      sessionSpawner: docker.spawner,
    })
    t.after(() => backend.closeWarmPool())
    const session = await backend.openSession(
      '11111111-1111-4111-8111-111111111111',
      new AbortController().signal,
    )
    const result = await session.shellExec({ command: 'echo hi' }, new AbortController().signal)
    assert.equal(result.stdout, 'ran:echo hi')
    assert.equal(docker.started.length, 1)
    const name = docker.started[0]!
    assert.ok(
      docker.calls.some(args => args[1] === 'create' && args.includes(name)),
      'cold create precedes the attach',
    )
    await session.close()
    assert.ok(docker.removed.includes(name), 'the cold session container is removed on close')
    await assert.rejects(
      session.shellExec({ command: 'true' }, new AbortController().signal),
      /closed/,
    )
  })

  it('a session open and a one-shot run both sweep through the composed backend itself', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    let sweeps = 0
    class CountingBackend extends LinuxWorkerBackend {
      override reclaimInactive(): Promise<void> {
        sweeps += 1
        return super.reclaimInactive()
      }
    }
    const docker = hermeticSessionDocker()
    const backend = new CountingBackend({
      dockerRunner: async (args, signal, input) =>
        args[1] === 'start'
          ? JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
          : docker.runner(args, signal, input),
      sessionSpawner: docker.spawner,
    })
    t.after(() => backend.close())
    const signal = new AbortController().signal
    for (let i = 0; i < 2; i += 1) await (await backend.openSession(`a${i}`, signal)).close()
    assert.equal(sweeps, 1, 'later opens never sweep again')
    const job = { assignmentId: crypto.randomUUID(), files: [], command: 'true', outputs: [] }
    assert.equal((await backend.run(job, signal)).stdout, 'ok')
    assert.equal(sweeps, 2)
    assert.equal(backend.supportsVerifyScript, true)
  })

  it('classifies owner liveness three ways and both reapers honour every verdict', async () => {
    const localNs = 'pid:[4026531836]'
    const foreignNs = 'pid:[4026539999]'
    const probes = { isPidAlive: (pid: number) => pid === 7, readPidStartTime: () => '50' }
    assert.equal(
      classifyOwnerLiveness(
        { pid: 7, pidNs: localNs, startTime: '50' },
        { currentPidNs: localNs, ...probes },
      ),
      'alive',
    )
    assert.equal(
      classifyOwnerLiveness({ pid: 8, pidNs: localNs }, { currentPidNs: localNs, ...probes }),
      'dead',
    )
    assert.equal(
      classifyOwnerLiveness(
        { pid: 7, pidNs: localNs, startTime: '49' },
        { currentPidNs: localNs, ...probes },
      ),
      'dead',
    )
    // A live (or ESRCH) PID in a foreign namespace, or with an unknown local namespace, is never alive or dead.
    assert.equal(
      classifyOwnerLiveness({ pid: 7, pidNs: foreignNs }, { currentPidNs: localNs, ...probes }),
      'foreign_ns',
    )
    assert.equal(
      classifyOwnerLiveness({ pid: 8, pidNs: foreignNs }, { currentPidNs: localNs, ...probes }),
      'foreign_ns',
    )
    assert.equal(
      classifyOwnerLiveness({ pid: 7, pidNs: localNs }, { currentPidNs: null, ...probes }),
      'foreign_ns',
    )

    const now = Date.now()
    const fresh = now - 60_000
    const expired = now - 40 * 60_000
    const rowsOf = (tag: string) => {
      const ids = {
        alive: `${tag}a`,
        dead: `${tag}d`,
        foreignFresh: `${tag}f`,
        foreignExpired: `${tag}e`,
      }
      const pad = (id: string) => id.padEnd(64, '0')
      const name = () => `kovo-${crypto.randomUUID()}`
      const rows = [
        { id: pad(ids.alive), pid: 7, ns: localNs, created: fresh },
        { id: pad(ids.dead), pid: 8, ns: localNs, created: fresh },
        { id: pad(ids.foreignFresh), pid: 7, ns: foreignNs, created: fresh },
        { id: pad(ids.foreignExpired), pid: 8, ns: foreignNs, created: expired },
      ]
      return {
        ids: Object.fromEntries(Object.entries(ids).map(([k, v]) => [k, pad(v)])),
        rows,
        name,
      }
    }
    const owned = rowsOf('a')
    const stale = rowsOf('b')
    const createdAt = '2026-11-25 00:00:00 +0000 UTC'
    // Sweep columns: id, name, created-at label, CreatedAt, owner pid, pool, pid ns, start time, session.
    const listing = ({ rows, name }: ReturnType<typeof rowsOf>) =>
      rows
        .map(r =>
          [r.id, name(), r.created, createdAt, r.pid, 'pool', r.ns, '50', 'other-sess'].join('\t'),
        )
        .join('\n')
    const ownedRows = listing(owned)
    const staleRows = listing(stale)
    const removed: string[] = []
    const backend = new LinuxWorkerBackend({
      workspace: { id: 'ws-owner-liveness', directory: tmpdir() },
      ownerPidNs: localNs,
      foreignOwnerTtlMs: 30 * 60_000,
      ...probes,
      dockerRunner: async args => {
        if (args[1] === 'ls') {
          return args.some(a => a.startsWith(`label=${workerNamespace}=`)) ? ownedRows : staleRows
        }
        if (args[1] === 'rm') removed.push(...args.slice(args.indexOf('--force') + 1))
        return ''
      },
    })
    await backend.reclaimInactive()
    for (const { ids } of [owned, stale]) {
      assert.equal(removed.includes(ids.alive!), false, 'same-namespace live owner is spared')
      assert.equal(removed.includes(ids.dead!), true, 'same-namespace dead owner is reaped')
      assert.equal(
        removed.includes(ids.foreignFresh!),
        false,
        'foreign namespace inside the TTL is spared',
      )
      assert.equal(
        removed.includes(ids.foreignExpired!),
        true,
        'foreign namespace past the TTL is reaped',
      )
    }
  })
})
