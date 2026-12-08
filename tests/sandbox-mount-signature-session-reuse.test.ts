/**
 * Exact mount-signature warm session reuse (`rpcMountDir` + `reposDir`) over a mocked attached session pipe: identical
 * signatures reuse the parked stopped container, other runs/mounts stay isolated, and run eviction disposes them.
 * Hermetic: no Docker.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import test from 'node:test'
import {
  LinuxWorkerBackend,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'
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

interface Harness {
  backend: LinuxWorkerBackend
  created: string[]
  removed: string[]
  spawned: string[]
  createArgs: Map<string, string[]>
}

function harness(t: test.TestContext, opts: { hangOnStop?: boolean } = {}): Harness {
  const states = new Map<string, string>()
  const stopHooks = new Map<string, () => void>()
  const h: Omit<Harness, 'backend'> = {
    created: [],
    removed: [],
    spawned: [],
    createArgs: new Map(),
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
      if (!opts.hangOnStop) stopHooks.get(name)?.()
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
      // hangOnStop: the attached child outlives stop + kill (the 2s stop race misses).
      if (!opts.hangOnStop) finish()
      return true
    }
    stopHooks.set(name, finish)
    let buffered = ''
    child.stdin.on('data', (chunk: Buffer) => {
      buffered += chunk.toString('utf8')
      for (let idx = buffered.indexOf('\n'); idx !== -1; idx = buffered.indexOf('\n')) {
        const msg = JSON.parse(buffered.slice(0, idx)) as Record<string, unknown>
        buffered = buffered.slice(idx + 1)
        if (msg.op === 'shutdown' && msg.resetScratch) {
          child.stdout.write(JSON.stringify({ id: msg.id, ok: true }) + '\n')
        }
      }
    })
    return child as unknown as ChildProcess
  }
  const root = tempDir(t, 'kovo-mountsig-backend-')
  const backend = new LinuxWorkerBackend({
    workspace: { id: 'ws-mountsig', directory: root },
    dockerRunner: runner,
    sessionSpawner: spawner,
  })
  t.after(() => backend.closeWarmPool())
  return { backend, ...h }
}

function mountDirs(t: test.TestContext) {
  const root = tempDir(t, 'kovo-mountsig-mounts-')
  const reposDir = mkdirp(join(root, 'repos'))
  writeFileSync(join(reposDir, 'app.ts'), 'export const x = 1\n', { mode: 0o644 })
  return {
    reposDir,
    rpcMountDir: mkdirp(join(root, 'rpc-a')),
    otherRpcMountDir: mkdirp(join(root, 'rpc-b')),
  }
}

test('warm session reuse: identical (reposDir, rpcMountDir) reuses; other signatures stay isolated', async t => {
  using _env = withEnv({ KOVO_WARM_WORKERS: undefined, KOVO_WARM_SLOTS: '4' })
  const h = harness(t)
  const dirs = mountDirs(t)
  const optsA = {
    runId: 'run-a',
    reposDir: dirs.reposDir,
    rpcMountDir: dirs.rpcMountDir,
  }
  const signal = AbortSignal.timeout(5_000)

  const first = await h.backend.openSession('asgn-1', signal, optsA)
  await first.close()
  assert.equal(h.created.length, 1)
  assert.deepEqual(h.removed, [], 'clean close parks the stopped container instead of removing it')
  assert.equal(h.backend.containerStats().idle, 1)
  const createArgs = h.createArgs.get(h.created[0]!)!
  for (const target of ['/repos', '/kovo-rpc']) {
    const mount = createArgs.find(a => a.includes(`target=${target}`))
    assert.ok(mount?.endsWith(',readonly'), `${target} must be mounted read-only`)
  }

  const second = await h.backend.openSession('asgn-2', signal, { ...optsA })
  assert.equal(h.created.length, 1, 'identical mount signature reuses the parked container')
  assert.deepEqual(h.spawned, [h.created[0], h.created[0]])
  assert.equal(h.backend.containerStats().reused, 1)
  await second.close()

  const otherMount = await h.backend.openSession('asgn-3', signal, {
    ...optsA,
    rpcMountDir: dirs.otherRpcMountDir,
  })
  const otherRun = await h.backend.openSession('asgn-4', signal, { ...optsA, runId: 'run-b' })
  assert.equal(h.created.length, 3, 'different RPC mount or run never takes the parked container')
  assert.equal(new Set(h.spawned).size, 3)
  await otherMount.close()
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
      reposDir: dirs.reposDir,
      rpcMountDir: dirs.rpcMountDir,
    })
    await session.close()
    assert.deepEqual(h.removed, h.created, 'unscoped sessions are removed, never parked')
  }
  {
    using _env = withEnv({ KOVO_WARM_WORKERS: '0' })
    const h = harness(t)
    const opts = { runId: 'run-x', reposDir: dirs.reposDir, rpcMountDir: dirs.rpcMountDir }
    await (await h.backend.openSession('asgn-off-1', signal, opts)).close()
    await (await h.backend.openSession('asgn-off-2', signal, opts)).close()
    assert.equal(h.created.length, 2)
    assert.deepEqual(h.removed, h.created)
  }
})

test('cold mount-signature session whose stop race misses is destroyed, never handed to the shared warm pool', async t => {
  using _env = withEnv({ KOVO_WARM_WORKERS: undefined, KOVO_WARM_SLOTS: '4' })
  const h = harness(t, { hangOnStop: true })
  const dirs = mountDirs(t)
  // An installed run warm pool gives the cold session an `activePool` it must never release into.
  h.backend.setWarmPoolPolicy('run-race:gen1')
  const slots = (
    h.backend as unknown as {
      warmPools: Map<string, { pool: { release(n: string): Promise<boolean> } }>
    }
  ).warmPools
  const pool = slots.get('run-race:gen1')!.pool
  const released: string[] = []
  const realRelease = pool.release.bind(pool)
  pool.release = async name => {
    released.push(name)
    return realRelease(name)
  }
  const opts = { runId: 'run-race', reposDir: dirs.reposDir, rpcMountDir: dirs.rpcMountDir }
  const leases = () =>
    [
      ...(
        h.backend as unknown as { runRepoSnapshots: Map<string, { activeLeases: number }> }
      ).runRepoSnapshots.values(),
    ].map(lease => lease.activeLeases)

  const session = await h.backend.openSession('asgn-race', AbortSignal.timeout(10_000), opts)
  const cold = h.spawned[0]!
  assert.ok(
    h.createArgs.get(cold)?.some(a => a.includes('target=/kovo-rpc')),
    'cold per-session container',
  )
  assert.deepEqual(leases(), [1], 'the cold session holds the run repo-snapshot lease')
  await session.close()

  assert.deepEqual(released, [], 'a cold container is never handed to activePool.release()')
  assert.ok(
    h.removed.includes(cold),
    'the unparked cold container is removed, not kept by the shared pool',
  )
  assert.deepEqual(leases(), [0], 'releaseAll() returned the repo-snapshot lease')

  const next = await h.backend.openSession('asgn-race-2', AbortSignal.timeout(10_000), opts)
  assert.notEqual(h.spawned[1], cold, 'a later session never reuses the cold container')
  void next.close()
})
