/**
 * Read-only `/surface` DooD mount, exact mount-signature warm session reuse (`rpcMountDir` + `reposDir` +
 * `surfaceDir`), and the additive `shell_exec` session op over a mocked attached session pipe. Hermetic: no Docker.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import test from 'node:test'
import {
  LinuxWorkerBackend,
  workerContainerCreateArgs,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  SURFACE_CONTAINER_DIR,
  resolveSurfaceMountArgs,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { withEnv } from './helpers/with-env.ts'

function tempDir(t: test.TestContext, prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function mkdirp(dir: string): string {
  mkdirSync(dir, { recursive: true, mode: 0o755 })
  return dir
}

test('surface mount: native, host_bind and volume_subpath are strictly read-only at /surface', t => {
  const root = tempDir(t, 'kovo-surface-')
  const surface = mkdirp(join(root, 'sess-1', 'surface'))

  assert.deepEqual(resolveSurfaceMountArgs(undefined, {}), [])
  assert.deepEqual(resolveSurfaceMountArgs(surface, {}), [
    '--mount',
    `type=bind,source=${surface},target=${SURFACE_CONTAINER_DIR},readonly`,
  ])

  const hostBindEnv = {
    KOVO_CONTAINER_SCRATCH_DIR: root,
    KOVO_HOST_SCRATCH_DIR: '/srv/kovo-scratch',
  }
  assert.deepEqual(resolveSurfaceMountArgs(surface, hostBindEnv), [
    '--mount',
    'type=bind,source=/srv/kovo-scratch/sess-1/surface,target=/surface,readonly',
  ])

  const volumeEnv = { KOVO_CONTAINER_SCRATCH_DIR: root, KOVO_WORKER_SCRATCH_VOLUME: 'kovo-scratch' }
  assert.deepEqual(resolveSurfaceMountArgs(surface, volumeEnv), [
    '--mount',
    'type=volume,source=kovo-scratch,target=/surface,volume-subpath=sess-1/surface,readonly',
  ])

  const args = workerContainerCreateArgs({
    image: 'kovo-worker:test',
    name: 'kovo-' + randomUUID(),
    assignmentId: randomUUID(),
    runLabel: 'surface-test',
    options: { surfaceDir: surface },
    env: volumeEnv,
  })
  const mounts = args.flatMap((arg, i) => (arg === '--mount' ? [args[i + 1]!] : []))
  assert.deepEqual(
    mounts.filter(m => m.includes('target=/surface')),
    ['type=volume,source=kovo-scratch,target=/surface,volume-subpath=sess-1/surface,readonly'],
  )
})

test('surface mount: traversal, escapes and malformed paths fail closed', t => {
  const root = tempDir(t, 'kovo-surface-root-')
  const outside = tempDir(t, 'kovo-surface-outside-')
  mkdirp(join(root, 'sess-1'))
  const volumeEnv = { KOVO_CONTAINER_SCRATCH_DIR: root, KOVO_WORKER_SCRATCH_VOLUME: 'kovo-scratch' }
  const hostBindEnv = {
    KOVO_CONTAINER_SCRATCH_DIR: root,
    KOVO_HOST_SCRATCH_DIR: '/srv/kovo-scratch',
  }
  symlinkSync(outside, join(root, 'sess-1', 'escape'))

  for (const env of [volumeEnv, hostBindEnv]) {
    assert.throws(() => resolveSurfaceMountArgs(join(root, 'sess-1', '..', '..', 'etc'), env))
    assert.throws(() => resolveSurfaceMountArgs(outside, env), /within KOVO_CONTAINER_SCRATCH_DIR/)
    assert.throws(() => resolveSurfaceMountArgs(join(root, 'sess-1', 'escape'), env))
    assert.throws(() => resolveSurfaceMountArgs(root, env), /within KOVO_CONTAINER_SCRATCH_DIR/)
  }
  assert.throws(() => resolveSurfaceMountArgs('relative/surface', {}), /Invalid surface mount path/)
  assert.throws(() => resolveSurfaceMountArgs(`${root}/a,b`, {}), /Invalid surface mount path/)
  assert.throws(() => resolveSurfaceMountArgs(join(root, 'missing'), {}), /existing directory/)
  const file = join(root, 'file.txt')
  writeFileSync(file, 'x')
  assert.throws(() => resolveSurfaceMountArgs(file, {}), /existing directory/)
})

interface Harness {
  backend: LinuxWorkerBackend
  created: string[]
  removed: string[]
  spawned: string[]
  createArgs: Map<string, string[]>
  shellRequests: Array<Record<string, unknown>>
}

function harness(t: test.TestContext): Harness {
  const states = new Map<string, string>()
  const stopHooks = new Map<string, () => void>()
  const h: Omit<Harness, 'backend'> = {
    created: [],
    removed: [],
    spawned: [],
    createArgs: new Map(),
    shellRequests: [],
  }
  const runner: DockerRunner = async args => {
    const verb = args[0] === 'container' ? args[1] : args[0]
    const name = args[args.length - 1]!
    if (verb === 'create') {
      const created = args[args.indexOf('--name') + 1]!
      states.set(created, 'created')
      h.created.push(created)
      h.createArgs.set(created, args)
    } else if (verb === 'inspect') {
      return `${states.get(name) ?? 'missing'}\n`
    } else if (verb === 'stop') {
      states.set(name, 'exited')
      stopHooks.get(name)?.()
    } else if (verb === 'rm') {
      for (const arg of args.slice(2).filter(a => !a.startsWith('-'))) {
        states.delete(arg)
        h.removed.push(arg)
      }
    }
    return ''
  }
  const spawner = (name: string): ChildProcess => {
    h.spawned.push(name)
    const child = new EventEmitter() as EventEmitter & {
      stdin: PassThrough
      stdout: PassThrough
      stderr: PassThrough
      kill: () => boolean
    }
    child.stdin = new PassThrough()
    child.stdout = new PassThrough()
    child.stderr = new PassThrough()
    let closed = false
    const finish = () => {
      if (closed) return
      closed = true
      child.emit('close', 0)
    }
    child.kill = () => {
      finish()
      return true
    }
    stopHooks.set(name, finish)
    let buffered = ''
    child.stdin.on('data', (chunk: Buffer) => {
      buffered += chunk.toString('utf8')
      for (let idx = buffered.indexOf('\n'); idx !== -1; idx = buffered.indexOf('\n')) {
        const msg = JSON.parse(buffered.slice(0, idx)) as Record<string, unknown>
        buffered = buffered.slice(idx + 1)
        if (msg.op === 'shell_exec') {
          h.shellRequests.push(msg)
          const result = { ok: true, exitCode: 0, stdout: 'ok\n', stderr: '', totalBytes: 3 }
          child.stdout.write(JSON.stringify({ id: msg.id, ok: true, result }) + '\n')
        } else if (msg.op === 'shutdown' && msg.resetScratch) {
          child.stdout.write(JSON.stringify({ id: msg.id, ok: true }) + '\n')
        }
      }
    })
    return child as unknown as ChildProcess
  }
  const root = tempDir(t, 'kovo-surface-backend-')
  const backend = new LinuxWorkerBackend({
    workspace: { id: 'ws-surface', directory: root },
    dockerRunner: runner,
    sessionSpawner: spawner,
  })
  t.after(() => backend.closeWarmPool())
  return { backend, ...h }
}

function mountDirs(t: test.TestContext) {
  const root = tempDir(t, 'kovo-surface-mounts-')
  const reposDir = mkdirp(join(root, 'repos'))
  writeFileSync(join(reposDir, 'app.ts'), 'export const x = 1\n', { mode: 0o644 })
  return {
    reposDir,
    surfaceA: mkdirp(join(root, 'surface-a')),
    surfaceB: mkdirp(join(root, 'surface-b')),
    rpcMountDir: mkdirp(join(root, 'rpc')),
  }
}

test('warm session reuse: identical (reposDir, surfaceDir, rpcMountDir) reuses; other signatures stay isolated', async t => {
  using _env = withEnv({ KOVO_WARM_WORKERS: undefined, KOVO_WARM_SLOTS: '4' })
  const h = harness(t)
  const dirs = mountDirs(t)
  const optsA = {
    runId: 'run-a',
    reposDir: dirs.reposDir,
    surfaceDir: dirs.surfaceA,
    rpcMountDir: dirs.rpcMountDir,
  }
  const signal = AbortSignal.timeout(5_000)

  const first = await h.backend.openSession('asgn-1', signal, optsA)
  await first.close()
  assert.equal(h.created.length, 1)
  assert.deepEqual(h.removed, [], 'clean close parks the stopped container instead of removing it')
  assert.equal(h.backend.containerStats().idle, 1)
  const createArgs = h.createArgs.get(h.created[0]!)!
  for (const target of ['/repos', '/surface', '/kovo-rpc']) {
    const mount = createArgs.find(a => a.includes(`target=${target}`))
    assert.ok(mount?.endsWith(',readonly'), `${target} must be mounted read-only`)
  }

  const second = await h.backend.openSession('asgn-2', signal, { ...optsA })
  assert.equal(h.created.length, 1, 'identical mount signature reuses the parked container')
  assert.deepEqual(h.spawned, [h.created[0], h.created[0]])
  assert.equal(h.backend.containerStats().reused, 1)
  await second.close()

  const otherSurface = await h.backend.openSession('asgn-3', signal, {
    ...optsA,
    surfaceDir: dirs.surfaceB,
  })
  const otherRun = await h.backend.openSession('asgn-4', signal, { ...optsA, runId: 'run-b' })
  assert.equal(h.created.length, 3, 'different surface or run never takes the parked container')
  assert.equal(new Set(h.spawned).size, 3)
  await otherSurface.close()
  await otherRun.close()
  assert.equal(h.backend.containerStats().idle, 3)

  await h.backend.evictRunWarmPool('run-a')
  assert.equal(
    h.backend.containerStats().idle,
    1,
    'run eviction disposes only that run’s parked containers',
  )
  assert.deepEqual(new Set(h.removed), new Set([h.created[0], h.created[1]]))
  await h.backend.closeWarmPool()
  assert.equal(h.backend.containerStats().idle, 0)
  assert.deepEqual(new Set(h.removed), new Set(h.created))
})

test('warm session reuse: no run scope or KOVO_WARM_WORKERS=0 never parks', async t => {
  const dirs = mountDirs(t)
  const signal = AbortSignal.timeout(5_000)
  {
    using _env = withEnv({ KOVO_WARM_WORKERS: undefined, KOVO_WARM_SLOTS: '4' })
    const h = harness(t)
    const session = await h.backend.openSession('asgn-noscope', signal, {
      surfaceDir: dirs.surfaceA,
      rpcMountDir: dirs.rpcMountDir,
    })
    await session.close()
    assert.deepEqual(h.removed, h.created, 'unscoped sessions are removed, never parked')
  }
  {
    using _env = withEnv({ KOVO_WARM_WORKERS: '0' })
    const h = harness(t)
    const opts = { runId: 'run-x', surfaceDir: dirs.surfaceA, rpcMountDir: dirs.rpcMountDir }
    await (await h.backend.openSession('asgn-off-1', signal, opts)).close()
    await (await h.backend.openSession('asgn-off-2', signal, opts)).close()
    assert.equal(h.created.length, 2)
    assert.deepEqual(h.removed, h.created)
  }
})

test('shellExec serializes a shell_exec op and validates the typed result', async t => {
  using _env = withEnv({ KOVO_WARM_WORKERS: '0' })
  const h = harness(t)
  const dirs = mountDirs(t)
  const session = await h.backend.openSession('asgn-shell', AbortSignal.timeout(5_000), {
    surfaceDir: dirs.surfaceA,
  })
  t.after(() => session.close())
  assert.equal(typeof session.shellExec, 'function')
  const result = await session.shellExec!(
    {
      command: 'ls /surface',
      cwd: '/surface',
      timeoutMs: 5_000,
      env: { LANG: 'C' },
      maxInlineBytes: 1024,
    },
    AbortSignal.timeout(5_000),
  )
  assert.deepEqual(result, { ok: true, exitCode: 0, stdout: 'ok\n', stderr: '', totalBytes: 3 })
  assert.equal(h.shellRequests.length, 1)
  const { id, ...wire } = h.shellRequests[0]!
  assert.equal(typeof id, 'string')
  assert.deepEqual(wire, {
    op: 'shell_exec',
    command: 'ls /surface',
    cwd: '/surface',
    timeoutMs: 5_000,
    env: { LANG: 'C' },
    maxInlineBytes: 1024,
  })
  await assert.rejects(
    session.shellExec!({ command: 'pwd', cwd: '/surface/../etc' }, AbortSignal.timeout(1_000)),
  )
  await assert.rejects(session.shellExec!({ command: '' }, AbortSignal.timeout(1_000)))
  assert.equal(h.shellRequests.length, 1, 'invalid requests never reach the worker')
})
