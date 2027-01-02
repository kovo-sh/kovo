/**
 * Docker backend portability contract (Rung-1, zero real Docker; stubbed runners + a PATH shim `docker`):
 *
 *  1. Worker `--cpus` is capped to the daemon's `NCPU` (`docker info`), falling back to host CPUs, so a 1-vCPU VPS
 *     or a 1-CPU Docker Desktop VM never rejects every worker create.
 *  2. With `DOCKER_HOST` unset the active Docker CLI context endpoint is used (Desktop/Colima/rootless), re-validated
 *     by the local-socket / allow-list policy: an untrusted `tcp://` or `ssh://` context endpoint fails closed.
 *  3. A failed/aborted container create keeps its name tracked while `rm --force` is retried after a delay, and the
 *     stale sweep reaps this session's own untracked never-started (`created`) containers past the grace threshold.
 *  4. One `applyWorkerGroupMode` re-groups worker IPC dirs to the configured shared GID (override
 *     included) so `--group-add <gid>` actually matches the mount's group.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { LAB_CONTAINER_RM_TIMEOUT_MS } from '../src/server/run-safety-budgets.ts'
import * as facade from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  applyWorkerGroupMode,
  dockerHost,
  resolveWorkerSharedGid,
} from '../src/server/runtime/sandbox/worker-backend-docker.ts'
import {
  capWorkerCpus,
  daemonCpuCount,
  dockerCliConfigEnv,
  parseDockerContextHost,
  removeContainerConfirmed,
  resolveActiveDockerContextHost,
} from '../src/server/runtime/sandbox/worker-backend-portability.ts'
import { parseProbeDoc } from '../src/server/runtime/sandbox/container-runtime-profile.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import { sessionNamespace } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import { withEnv } from './helpers/with-env.ts'

const tmp = (prefix: string) => mkdtempSync(join(tmpdir(), prefix))

describe('1. daemon CPU cap', () => {
  it('reads NCPU from docker info JSON and caps the requested quota', () => {
    assert.equal(daemonCpuCount(parseProbeDoc('{"NCPU":1,"MemTotal":1}\n'), 16), 1)
    assert.equal(daemonCpuCount(parseProbeDoc('{"NCPU":0}'), 6), 6)
    assert.equal(daemonCpuCount(parseProbeDoc('not json'), 6), 6)
    assert.equal(
      daemonCpuCount({ kind: 'unanswered', reason: 'timeout' }, 6),
      6,
      'unreachable daemon: host CPUs',
    )
    assert.equal(capWorkerCpus(2, 1), 1)
    assert.equal(capWorkerCpus(1.5, 4), 1.5)
    assert.equal(capWorkerCpus(0.5, 1), 0.5)
  })
})

describe('2. active Docker context endpoint', () => {
  it('parses Endpoints.docker.Host from array or single-object inspect output', () => {
    const host = 'unix:///home/u/.docker/desktop/docker.sock'
    const obj = { Name: 'desktop-linux', Endpoints: { docker: { Host: host } } }
    assert.equal(parseDockerContextHost(JSON.stringify([obj])), host)
    assert.equal(parseDockerContextHost(JSON.stringify(obj)), host)
    assert.equal(parseDockerContextHost('{"Endpoints":{}}'), null)
    const seen: string[][] = []
    const probe = (args: string[]) => (seen.push(args), { status: 0, stdout: JSON.stringify(obj) })
    assert.equal(resolveActiveDockerContextHost(probe), host)
    assert.deepEqual(seen, [['context', 'inspect', '--format', '{{json .}}']])
    assert.equal(
      resolveActiveDockerContextHost(() => ({ status: 1, stdout: '' })),
      null,
    )
  })

  it('re-validates the context endpoint and keeps explicit DOCKER_HOST precedence', () => {
    const colima = 'unix:///Users/u/.colima/default/docker.sock'
    assert.equal(dockerHost({}, colima), colima)
    assert.equal(dockerHost({}, null), 'unix:///var/run/docker.sock')
    assert.throws(() => dockerHost({}, 'tcp://203.0.113.5:2376'), /local Docker Unix socket/)
    assert.throws(() => dockerHost({}, 'ssh://user@remote'), /local Docker Unix socket/)
    assert.equal(
      dockerHost({ DOCKER_HOST: 'unix:///run/user/1000/docker.sock' }, 'tcp://203.0.113.5:2376'),
      'unix:///run/user/1000/docker.sock',
    )
    assert.deepEqual(dockerCliConfigEnv({ HOME: '/h', DOCKER_CONFIG: '/c', SECRET: 'x' }), {
      HOME: '/h',
      DOCKER_CONFIG: '/c',
    })
  })

  it('facade resolves the active context through a real docker CLI shim and preserves HOME/DOCKER_CONFIG', () => {
    const shim = (host: string) => {
      const dir = tmp('kovo-ctx-shim-')
      const body = JSON.stringify([{ Name: 'ctx', Endpoints: { docker: { Host: host } } }])
      writeFileSync(
        join(dir, 'docker'),
        `#!/bin/sh\n[ "$1" = context ] || exit 1\nprintf '%s\\n' '${body}'\n`,
      )
      chmodSync(join(dir, 'docker'), 0o755)
      return dir
    }
    const local = shim('unix:///run/user/1000/docker.sock')
    const remote = shim('tcp://203.0.113.5:2376')
    try {
      const env = { PATH: local, HOME: tmp('kovo-ctx-home-'), DOCKER_CONFIG: '/cfg' }
      const resolved = facade.dockerEnv(env)
      assert.equal(resolved.DOCKER_HOST, 'unix:///run/user/1000/docker.sock')
      assert.equal(resolved.HOME, env.HOME)
      assert.equal(resolved.DOCKER_CONFIG, '/cfg')
      assert.throws(
        () => facade.dockerHost({ PATH: remote, HOME: tmp('kovo-ctx-home-') }),
        /local Docker Unix socket/,
      )
      assert.equal(
        facade.dockerHost({ PATH: '/nonexistent', HOME: tmp('kovo-ctx-home-') }),
        'unix:///var/run/docker.sock',
      )
    } finally {
      rmSync(local, { recursive: true, force: true })
      rmSync(remote, { recursive: true, force: true })
    }
  })
})

describe('3. create-abort orphan cleanup', () => {
  it('retries rm --force once after a delay when the first removal fails', async () => {
    const calls: string[][] = []
    let fail = 1
    const runner: DockerRunner = async args => {
      calls.push(args)
      if (fail-- > 0) throw new Error('No such container')
      return ''
    }
    assert.deepEqual(await removeContainerConfirmed(runner, 'kovo-x', 5), {
      kind: 'gone',
      how: 'removed',
    })
    assert.deepEqual(calls, [
      ['container', 'rm', '--force', 'kovo-x'],
      ['container', 'rm', '--force', 'kovo-x'],
    ])
    calls.length = 0
    await removeContainerConfirmed(runner, 'kovo-y', 5)
    assert.equal(calls.length, 1, 'a successful first removal is not retried')
  })

  it('two failed removals are `absent` only when the engine lists no such container', async () => {
    const removal = (listing: () => string) =>
      removeContainerConfirmed(
        async args => {
          if (args[1] === 'ls') return listing()
          throw new Error('rm failed')
        },
        'kovo-x',
        1,
      )
    assert.deepEqual(await removal(() => 'kovo-x-other\n'), { kind: 'gone', how: 'absent' })
    assert.deepEqual(await removal(() => 'kovo-x\n'), {
      kind: 'retained',
      name: 'kovo-x',
      error: 'rm failed',
    })
    const unanswered = await removal(() => {
      throw new Error('daemon timeout')
    })
    assert.deepEqual(unanswered, {
      kind: 'retained',
      name: 'kovo-x',
      error: 'rm failed; listing failed: daemon timeout',
    })
  })

  const IN_PROGRESS =
    'Error response from daemon: removal of container 7f37324af8d7 is already in progress'
  const TIMED_OUT = 'The operation was aborted due to timeout'

  /** An engine whose `rm`s fail with `failures` in turn, then succeed; `listing` answers `container ls`. */
  const scripted = (failures: readonly string[], listing: string) => {
    const calls: string[] = []
    const runner: DockerRunner = async args => {
      calls.push(args[1]!)
      if (args[1] === 'ls') return listing
      const failure = failures[calls.length - 1]
      if (failure !== undefined) throw new Error(failure)
      return ''
    }
    return { calls, runner }
  }

  it('waits for a removal Docker already has under way', async () => {
    const underWay = [TIMED_OUT, IN_PROGRESS, IN_PROGRESS]
    const removed = scripted(underWay, 'kovo-x\n')
    assert.deepEqual(await removeContainerConfirmed(removed.runner, 'kovo-x', 1), {
      kind: 'gone',
      how: 'removed',
    })
    assert.deepEqual(removed.calls, ['rm', 'rm', 'rm', 'rm'])

    const absent = scripted([...underWay, 'No such container: kovo-x'], '')
    assert.deepEqual(await removeContainerConfirmed(absent.runner, 'kovo-x', 1), {
      kind: 'gone',
      how: 'absent',
    })
    assert.deepEqual(absent.calls, ['rm', 'rm', 'rm', 'rm', 'ls'])
  })

  it('retries any other failure exactly once', async () => {
    const engine = scripted([TIMED_OUT, TIMED_OUT, TIMED_OUT], 'kovo-x\n')
    assert.deepEqual(await removeContainerConfirmed(engine.runner, 'kovo-x', 1), {
      kind: 'retained',
      name: 'kovo-x',
      error: TIMED_OUT,
    })
    assert.deepEqual(engine.calls, ['rm', 'rm', 'ls'])
  })

  it('retains a container whose removal under way outlives the limit', async t => {
    // The engine moves the clock: every refused `rm` finds the removal a sixth of the limit further on.
    t.mock.timers.enable({ apis: ['Date'], now: 0 })
    const calls: string[] = []
    const removal = await removeContainerConfirmed(
      async args => {
        calls.push(args[1]!)
        if (args[1] === 'ls') return 'kovo-x\n'
        t.mock.timers.tick(LAB_CONTAINER_RM_TIMEOUT_MS / 6)
        throw new Error(IN_PROGRESS)
      },
      'kovo-x',
      1,
    )
    assert.deepEqual(removal, { kind: 'retained', name: 'kovo-x', error: IN_PROGRESS })
    assert.deepEqual(calls, [...Array<string>(6).fill('rm'), 'ls'])
  })

  it('an aborted one-shot create retries the removal of the possibly-materialized container', async () => {
    const removals: string[] = []
    let createdName = ''
    const backend = new facade.LinuxWorkerBackend({
      dockerRunner: async args => {
        if (args[1] === 'ls') return ''
        if (args[1] === 'create') {
          createdName = args[args.indexOf('--name') + 1]!
          throw new Error('create aborted')
        }
        if (args[1] === 'rm') {
          removals.push(args.at(-1)!)
          throw new Error('No such container')
        }
        return ''
      },
    })
    await assert.rejects(
      backend.run(
        { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
        AbortSignal.timeout(4_000),
      ),
    )
    assert.ok(createdName.startsWith('kovo-'))
    assert.deepEqual(
      removals,
      [createdName, createdName],
      'rm --force is retried after the failed create',
    )
  })

  it('the stale sweep reaps own-session untracked created containers past the grace threshold only', async () => {
    const session = facade.workerProcessSessionId()
    const id = (c: string) => c.repeat(64)
    const name = (c: string) =>
      `kovo-${c.repeat(8)}-${c.repeat(4)}-${c.repeat(4)}-${c.repeat(4)}-${c.repeat(12)}`
    const old = String(Date.now() - 10 * 60_000)
    const fresh = String(Date.now())
    // Sweep columns: id, name, created label, CreatedAt, owner pid, pool, pid ns, start time, session, state.
    const row = (c: string, created: string, state: string) =>
      [id(c), name(c), created, '', '', '', '', '', session, state].join('\t')
    const rows = [
      row('a', old, 'created'),
      row('b', fresh, 'created'),
      row('c', old, 'exited'),
    ].join('\n')
    const removed: string[] = []
    const backend = new facade.LinuxWorkerBackend({
      staleCreatedMs: 120_000,
      dockerRunner: async args => {
        if (args[1] === 'ls') {
          assert.ok(args.some(a => a.includes(`{{.Label "${sessionNamespace}"}}\t{{.State}}`)))
          return rows
        }
        if (args[1] === 'rm') removed.push(...args.slice(2).filter(a => !a.startsWith('--')))
        return ''
      },
    })
    await backend.reclaimInactive()
    assert.deepEqual(removed, [id('a')], 'only the old never-started own-session orphan is reaped')
  })
})

describe('4. shared-GID group mode', () => {
  const uid = typeof process.getuid === 'function' ? process.getuid() : -1
  const groups = (): number[] =>
    typeof process.getgroups === 'function' ? process.getgroups() : []
  const skip = uid === 0 || uid === 10001 || typeof process.getgroups !== 'function'
  const primary = typeof process.getgid === 'function' ? process.getgid() : 0
  const altGid = skip ? 0 : (groups().find(g => g > 0 && g !== primary) ?? primary)

  it('re-groups to the shared GID before applying the mode; null GID only chmods', { skip }, () => {
    const dir = tmp('kovo-gid-')
    try {
      applyWorkerGroupMode(dir, 0o750, altGid)
      assert.equal(statSync(dir).gid, altGid)
      assert.equal(statSync(dir).mode & 0o777, 0o750)
      applyWorkerGroupMode(dir, 0o700, null)
      assert.equal(statSync(dir).mode & 0o777, 0o700)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('the one-shot IPC dir follows a KOVO_WORKER_SHARED_GID override', { skip }, async () => {
    using _env = withEnv({
      KOVO_WORKER_SHARED_GID: String(altGid),
      KOVO_WORKER_AUTO_PULL: undefined,
    })
    assert.equal(resolveWorkerSharedGid(process.env), altGid)
    let ipc: { gid: number; mode: number } | undefined
    const backend = new facade.LinuxWorkerBackend({
      dockerRunner: async args => {
        if (args[1] === 'create') {
          const mount = args.find(a => a.includes('target=/kovo-ipc')) ?? ''
          const { gid, mode } = statSync(/^type=bind,source=([^,]+),/.exec(mount)?.[1] ?? '')
          ipc = { gid, mode: mode & 0o777 }
        }
        return args[1] === 'start'
          ? JSON.stringify({ exitCode: 0, stdout: '', stderr: '', outputs: {} })
          : ''
      },
    })
    const job = { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }
    await backend.run(job, AbortSignal.timeout(5_000))
    assert.deepEqual(ipc, { gid: altGid, mode: 0o770 })
  })

  it('fails closed when the host cannot re-group to the configured GID', { skip }, () => {
    const foreign = [65534, 4242, 31337].find(g => !groups().includes(g))
    if (foreign === undefined) return
    const dir = tmp('kovo-gid-deny-')
    try {
      assert.throws(
        () => applyWorkerGroupMode(dir, 0o750, foreign),
        /EPERM|operation not permitted/i,
      )
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
