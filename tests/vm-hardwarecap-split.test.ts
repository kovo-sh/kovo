/**
 * A4 #2 unit tests:
 *  1. CPU/RAM-bound Docker verify cap (+ explicit worker-concurrency env override).
 *  2. `DockerVerifySemaphore` + `LinuxWorkerBackend` verification concurrency bounding.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import type { ChildProcess } from 'node:child_process'
import { test } from 'node:test'

import { parseEnvPhaseBConcurrencyOverride } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  DOCKER_VERIFY_MAX_CEILING,
  DockerVerifySemaphore,
  LinuxWorkerBackend,
  computeDockerVerifyHardwareCap,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

const GiB = 1024 ** 3

function fakeSessionProcess(): ChildProcess {
  const proc = new EventEmitter() as ChildProcess
  const stdin = new PassThrough()
  const stdout = new PassThrough()
  const stderr = new PassThrough()
  ;(proc as unknown as { stdin: PassThrough; stdout: PassThrough; stderr: PassThrough; kill: () => boolean }).stdin = stdin
  ;(proc as unknown as { stdout: PassThrough }).stdout = stdout
  ;(proc as unknown as { stderr: PassThrough }).stderr = stderr
  ;(proc as unknown as { kill: () => boolean }).kill = () => {
    proc.emit('close', 0)
    return true
  }
  return proc
}

// ============================================================================
// 1. Docker Verify Cap
// ============================================================================

test('2-vCPU / 3.8 GiB VM bounds dockerVerifyHardwareCap to 2 and scales across hosts', () => {
  // Exact kovo-test-1 VM geometry (total 3.8 GiB, typical free MemAvailable 2.8 GiB).
  const dockerTotal = computeDockerVerifyHardwareCap({ cpuCount: 2, availMemBytes: 3.8 * GiB, env: {} })
  const dockerFree = computeDockerVerifyHardwareCap({ cpuCount: 2, availMemBytes: 2.8 * GiB, env: {} })
  assert.equal(dockerTotal, 2, '2-vCPU / 3.8 GiB must bound concurrent Docker verify containers to 2')
  assert.equal(dockerFree, 2, '2-vCPU / 2.8 GiB avail must bound concurrent Docker verify containers to 2')

  // Scaling across smaller & larger hosts
  assert.equal(computeDockerVerifyHardwareCap({ cpuCount: 1, availMemBytes: 4 * GiB, env: {} }), 1)
  assert.equal(computeDockerVerifyHardwareCap({ cpuCount: 4, availMemBytes: 1.5 * GiB, env: {} }), 1)
  assert.equal(computeDockerVerifyHardwareCap({ cpuCount: 4, availMemBytes: 8 * GiB, env: {} }), 4)
  assert.equal(computeDockerVerifyHardwareCap({ cpuCount: 16, availMemBytes: 32 * GiB, env: {} }), DOCKER_VERIFY_MAX_CEILING)
  assert.equal(computeDockerVerifyHardwareCap({ cpuCount: 2, availMemBytes: 3.8 * GiB, env: { KOVO_DOCKER_VERIFY_CONCURRENCY: '3' } }), 3)
})

test('parseEnvPhaseBConcurrencyOverride honors an explicit KOVO_WORKER_CONCURRENCY override', () => {
  assert.equal(parseEnvPhaseBConcurrencyOverride({ KOVO_WORKER_CONCURRENCY: '8' }), 8)
})

// ============================================================================
// 2. Bounded Docker Verification Semaphore (Unit + LinuxWorkerBackend)
// ============================================================================

test('DockerVerifySemaphore bounds 6 concurrent tasks to 2 active, preserves FIFO, and handles abort cleanly', async () => {
  const sem = new DockerVerifySemaphore(2)
  let inFlight = 0
  let maxObserved = 0
  const startedOrder: number[] = []
  const releases: Array<() => void> = []

  const tasks = [1, 2, 3, 4, 5, 6].map(async id => {
    const release = await sem.acquire()
    startedOrder.push(id)
    inFlight += 1
    maxObserved = Math.max(maxObserved, inFlight)
    await new Promise<void>(resolve => {
      releases.push(() => {
        inFlight -= 1
        release()
        release() // idempotent double-release must not corrupt permits
        resolve()
      })
    })
  })

  await new Promise(r => setTimeout(r, 15))
  assert.equal(sem.activeCount, 2)
  assert.equal(sem.queuedCount, 4)
  assert.equal(maxObserved, 2)

  // Queued aborting waiter must reject cleanly without leaking a permit
  const ac = new AbortController()
  const abortedAcquire = sem.acquire(ac.signal)
  assert.equal(sem.queuedCount, 5)
  ac.abort(new Error('cancelled-waiter'))
  await assert.rejects(abortedAcquire, /cancelled-waiter/)
  assert.equal(sem.queuedCount, 4)

  // Drain all 6 tasks two at a time
  while (startedOrder.length < 6 || releases.length > 0) {
    const next = releases.shift()
    if (next) next()
    await new Promise(r => setTimeout(r, 5))
  }
  await Promise.all(tasks)

  assert.equal(maxObserved, 2)
  assert.equal(sem.peakActiveCount, 2)
  assert.equal(sem.activeCount, 0)
  assert.equal(sem.queuedCount, 0)
  assert.deepEqual(startedOrder, [1, 2, 3, 4, 5, 6])
})

test('LinuxWorkerBackend bounds 6 concurrent verification sessions to dockerVerifyHardwareCap=2 while releasing on close', async (t) => {
  const warmEnv = withEnv({ KOVO_WARM_WORKERS: '0' })
  const rpcDirs = Array.from({ length: 6 }, (_, i) => mkdtempSync(join(tmpdir(), `kovo-verify-sem-${i}-`)))
  t.after(() => {
    for (const d of rpcDirs) { try { rmSync(d, { recursive: true, force: true }) } catch { /* ignore */ } }
  })
  try {
    let activeSpawns = 0
    let peakSpawns = 0
    const backend = new LinuxWorkerBackend({
      maxConcurrentVerifyContainers: 2,
      dockerRunner: async (args) => {
        if (args[0] === 'image' && args[1] === 'inspect') return '[]'
        if (args[0] === 'container' && args[1] === 'ls') return ''
        return ''
      },
      sessionSpawner: () => {
        activeSpawns += 1
        peakSpawns = Math.max(peakSpawns, activeSpawns)
        const proc = fakeSessionProcess()
        proc.once('close', () => { activeSpawns = Math.max(0, activeSpawns - 1) })
        return proc
      },
    })
    assert.equal(backend.dockerVerifyHardwareCap, 2)

    const sessions = await Promise.all(
      rpcDirs.map(async (rpcDir, idx) => {
        const ac = new AbortController()
        const sess = await backend.openSession(`verify-slot-${idx}`, ac.signal, {
          rpcMountDir: rpcDir,
        })
        await new Promise(r => setTimeout(r, 25))
        await sess.close()
        return sess
      }),
    )
    assert.equal(sessions.length, 6)
    assert.equal(peakSpawns, 2, `expected peak concurrent verify containers <= 2, got ${peakSpawns}`)
    assert.equal(backend.verifySemaphoreStats.peakActiveCount, 2)
    assert.equal(backend.verifySemaphoreStats.activeCount, 0)
    assert.equal(backend.verifySemaphoreStats.queuedCount, 0)

    // Verify cold-create failure still releases permit cleanly (no leak)
    await assert.rejects(
      backend.openSession('verify-missing-dir', new AbortController().signal, { rpcMountDir: join(rpcDirs[0]!, 'does-not-exist') }),
      /Verification RPC mount path does not exist/,
    )
    assert.equal(backend.verifySemaphoreStats.activeCount, 0)
    await backend.close()
  } finally {
    warmEnv[Symbol.dispose]()
  }
})

// ============================================================================
// 3. Phase-0 Unexpanded JS Template Literal Route Filtering
// ============================================================================

// ============================================================================
// 4. Generic Structural Collection/Member Grouping + End-to-End Phase-0 Filter
// ============================================================================
