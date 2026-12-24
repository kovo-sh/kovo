/**
 * Rung 1: the run's pure worker shell pool (`createWorkerShellPool`) over a fake `WorkerShellBackendPort` that records
 * every `openSession` option set — warm shared leases within capacity, waiter hand-off, broken-release disposal,
 * dedicated (sticky) leases with private `/kovo-scratch` + `/kovo-shared` mounts and NO `/kovo-rpc` mount, fail-closed
 * opens (pre-aborted acquire, a session that cannot `shell_exec`), and run-scoped `close()`. Also pins the worker
 * container contract (`--network none --read-only`). Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createWorkerShellPool,
  type WorkerShellBackendPort,
  type WorkerShellPoolOptions,
} from '../src/server/engine/worker-shell-pool.ts'
import {
  workerContainerCreateArgs,
  type ShellExecResult,
  type WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'

const OK: ShellExecResult = {
  exitCode: 0,
  signal: null,
  timedOut: false,
  durationMs: 0,
  stdout: '',
  stderr: '',
  totalBytes: 0,
  truncated: false,
}

interface Opened {
  readonly id: string
  readonly options: WorkerSessionOptions
  closed: number
}

/** A fake backend: every opened session is recorded; `noShell` / `closeFails` shape the next sessions. */
function fakeBackend(shape: { noShell?: boolean; closeFails?: boolean } = {}) {
  const opened: Opened[] = []
  const backend: WorkerShellBackendPort = {
    async openSession(id, _signal, options) {
      const rec: Opened = { id, options, closed: 0 }
      opened.push(rec)
      const close = async () => {
        rec.closed += 1
        if (shape.closeFails) throw new Error(`close failed: ${id}`)
      }
      return shape.noShell ? { close } : { shellExec: async () => OK, close }
    },
  }
  return { backend, opened }
}

function pool(
  backend: WorkerShellBackendPort,
  extra: Partial<WorkerShellPoolOptions> = {},
): ReturnType<typeof createWorkerShellPool> {
  return createWorkerShellPool({
    backend,
    assignmentId: 'asg',
    runId: 'run-pool',
    reposDir: '/host/repos',
    capacity: 1,
    onCloseFailed: error => assert.fail(`unexpected close failure: ${String(error)}`),
    ...extra,
  })
}

const signal = () => AbortSignal.timeout(3_000)
const mounts = {
  kind: 'sticky',
  scratchDir: '/host/scratch/w1',
  sharedDir: '/host/run/shared',
} as const
const plane = { kind: 'shared_plane', sharedDir: mounts.sharedDir } as const

describe('worker shell pool', () => {
  it('container contract: --network none --read-only, all caps dropped', () => {
    const args = workerContainerCreateArgs({
      name: 'kovo-test',
      image: 'kovo-worker:test',
      assignmentId: 'a',
      runLabel: 'r',
    } as Parameters<typeof workerContainerCreateArgs>[0])
    assert.equal(args[args.indexOf('--network') + 1], 'none')
    assert.ok(args.includes('--read-only'))
    assert.ok(args.includes('ALL'))
  })

  it('reuses one warm shared session within capacity, mounting only /repos', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend, { capacity: 2 })
    const a = await p.acquire(signal())
    assert.deepEqual(await a.session.shellExec({ command: 'true' }, signal()), OK)
    await a.release()
    const b = await p.acquire(signal())
    assert.equal(b.session, a.session, 'a released shared session is reused warm')
    const c = await p.acquire(signal())
    assert.notEqual(c.session, b.session, 'a second concurrent lease opens a new session')
    assert.equal(opened.length, 2)
    assert.deepEqual(
      opened.map(o => o.id),
      ['asg-shell-0', 'asg-shell-1'],
    )
    for (const o of opened)
      assert.deepEqual(o.options, { runId: 'run-pool', reposDir: '/host/repos' })
    assert.deepEqual(p.stats(), { live: 2, idle: 0, waiting: 0, created: 2, dedicated: 0 })
    await b.release()
    await c.release()
    await p.close()
    assert.deepEqual(
      opened.map(o => o.closed),
      [1, 1],
    )
  })

  it('a black-box pool (reposDir null) opens sessions without a /repos mount', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend, { reposDir: null })
    const lease = await p.acquire(signal())
    assert.deepEqual(opened[0]!.options, { runId: 'run-pool' })
    await lease.release()
    await p.close()
  })

  it('a waiter past capacity receives the released session (hand-off, no new open)', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend)
    const held = await p.acquire(signal())
    const waiting = p.acquire(signal())
    await new Promise(r => setImmediate(r))
    assert.equal(p.stats().waiting, 1)
    await held.release()
    const next = await waiting
    assert.equal(next.session, held.session)
    assert.equal(opened.length, 1)
    assert.equal(p.stats().waiting, 0)
    await next.release()
    await p.close()
  })

  it('a broken release disposes the session; the waiter then opens a fresh one', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend)
    const held = await p.acquire(signal())
    const waiting = p.acquire(signal())
    await new Promise(r => setImmediate(r))
    await held.release(true)
    await held.release(true) // idempotent
    assert.equal(opened[0]!.closed, 1)
    const next = await waiting
    assert.notEqual(next.session, held.session)
    assert.equal(opened.length, 2)
    assert.equal(p.stats().live, 1)
    await next.release()
    assert.equal(p.stats().idle, 1, 'a healthy release returns the session to the idle pool')
    await p.close()
  })

  it('a dedicated lease opens its own session with scratch + shared mounts (no rpc mount) and disposes on release', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend)
    const shared = await p.acquire(signal())
    // Dedicated leases sit outside shared capacity: this opens even though the single shared slot is held.
    const lane = await p.acquire(signal(), mounts)
    assert.equal(opened.length, 2)
    assert.deepEqual(opened[1]!.options, {
      runId: 'run-pool',
      reposDir: '/host/repos',
      scratchDir: mounts.scratchDir,
      sharedDir: mounts.sharedDir,
    })
    assert.equal('rpcMountDir' in opened[1]!.options, false)
    assert.equal(p.stats().dedicated, 1)
    await lane.release()
    await lane.release() // idempotent
    assert.equal(opened[1]!.closed, 1)
    assert.equal(p.stats().dedicated, 0)
    assert.equal(p.stats().idle, 0, 'a dedicated session never returns to the idle pool')
    await shared.release()
    await p.close()
  })

  it('plane leases multiplex over capacity: a warm /kovo-shared session, no scratch mount, never dedicated', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend)
    const a = await p.acquire(signal(), plane)
    const waiting = p.acquire(signal(), plane)
    await new Promise(r => setImmediate(r))
    assert.deepEqual(p.stats(), { live: 1, idle: 0, waiting: 1, created: 1, dedicated: 0 })
    await a.release()
    const b = await waiting
    assert.equal(b.session, a.session)
    await b.release()
    const plain = await p.acquire(signal())
    assert.equal(plain.session, a.session, 'a plane session also serves a plain lease')
    await plain.release()
    assert.deepEqual(
      opened.map(o => o.options),
      [{ runId: 'run-pool', reposDir: '/host/repos', sharedDir: plane.sharedDir }],
    )
    await p.close()
  })

  it('a session without the plane is replaced within capacity, idle or handed back to a plane waiter', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend)
    await (await p.acquire(signal())).release()
    const first = await p.acquire(signal(), plane)
    assert.equal(opened[0]!.closed, 1, 'the idle /repos-only session gave its slot up')
    await first.release(true)
    const plain = await p.acquire(signal())
    const waiting = p.acquire(signal(), plane)
    await new Promise(r => setImmediate(r))
    await plain.release()
    const second = await waiting
    assert.equal(opened[2]!.closed, 1)
    assert.equal(opened[3]!.options.sharedDir, plane.sharedDir)
    assert.equal(p.stats().live, 1)
    await second.release()
    await p.close()
  })

  it('a pooled session outlives the lane that opened it; a failed open wakes the next waiter', async () => {
    const { backend } = fakeBackend()
    const openSignals: AbortSignal[] = []
    let failNext = false
    const p = pool({
      async openSession(id, s, options) {
        openSignals.push(s)
        await new Promise(r => setImmediate(r))
        if (failNext) {
          failNext = false
          throw new Error('container start failed')
        }
        return backend.openSession(id, s, options)
      },
    })
    const lane = new AbortController()
    const a = await p.acquire(lane.signal, plane)
    lane.abort(new Error('lane done'))
    assert.equal(openSignals[0]!.aborted, false)
    await a.release(true)
    failNext = true
    const failing = p.acquire(signal(), plane)
    const parked = p.acquire(signal(), plane)
    await assert.rejects(failing, /container start failed/)
    await (await parked).release()
    assert.equal(p.stats().live, 1)
    await p.close()
  })

  it('a pre-aborted acquire is refused without opening a session', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend)
    const ac = new AbortController()
    ac.abort(new Error('run aborted'))
    await assert.rejects(p.acquire(ac.signal), /acquire aborted/)
    await assert.rejects(p.acquire(ac.signal, mounts), /acquire aborted/)
    assert.equal(opened.length, 0)
    await p.close()
  })

  it('a session without shellExec fails the open and is closed (shared and dedicated)', async () => {
    const { backend, opened } = fakeBackend({ noShell: true })
    const p = pool(backend)
    await assert.rejects(p.acquire(signal()), /cannot shell_exec/)
    await assert.rejects(p.acquire(signal(), mounts), /cannot shell_exec/)
    assert.deepEqual(
      opened.map(o => o.closed),
      [1, 1],
    )
    assert.deepEqual(p.stats(), { live: 0, idle: 0, waiting: 0, created: 2, dedicated: 0 })
    await p.close()
  })

  it('close() disposes idle and dedicated sessions and refuses later acquires', async () => {
    const { backend, opened } = fakeBackend()
    const p = pool(backend, { capacity: 2 })
    const idle = await p.acquire(signal())
    const held = await p.acquire(signal())
    await idle.release()
    const lane = await p.acquire(signal(), mounts)
    assert.deepEqual(p.stats(), { live: 2, idle: 1, waiting: 0, created: 3, dedicated: 1 })
    await p.close()
    assert.equal(opened[0]!.closed, 1, 'the idle shared session is disposed')
    assert.equal(opened[1]!.closed, 0, 'a held shared lease is left to its holder')
    assert.equal(opened[2]!.closed, 1, 'the still-held dedicated lease is disposed')
    assert.equal(p.stats().dedicated, 0)
    await lane.release()
    assert.equal(opened[2]!.closed, 1, 'a dedicated lease is disposed exactly once')
    await held.release()
    assert.equal(opened[1]!.closed, 1, 'a shared lease released after close is disposed')
    assert.equal(p.stats().live, 0)
    await assert.rejects(p.acquire(signal()), /pool is closed/)
    await assert.rejects(p.acquire(signal(), mounts), /pool is closed/)
  })

  it('close() wakes a parked waiter, which is refused instead of hanging', async () => {
    const { backend } = fakeBackend()
    const p = pool(backend)
    const held = await p.acquire(signal())
    const waiting = p.acquire(signal())
    await new Promise(r => setImmediate(r))
    assert.equal(p.stats().waiting, 1)
    await p.close()
    await assert.rejects(waiting, /pool is closed/)
    assert.equal(p.stats().waiting, 0)
    await held.release()
  })

  it('a failed session close reaches onCloseFailed (never silent)', async () => {
    const { backend } = fakeBackend({ closeFails: true })
    const failures: unknown[] = []
    const p = pool(backend, { onCloseFailed: error => void failures.push(error) })
    const shared = await p.acquire(signal())
    await shared.release(true)
    const lane = await p.acquire(signal(), mounts)
    await p.close()
    await lane.release()
    assert.deepEqual(
      failures.map(e => (e instanceof Error ? e.message : String(e))),
      ['close failed: asg-shell-0', 'close failed: asg-shell-1'],
    )
  })
})
