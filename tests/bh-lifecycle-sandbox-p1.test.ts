/**
 * Runtime lifecycle / resource-cleanup guards (the aborted-Phase-0 completion guard lives in
 * `phase0-root-probe-loopback.test.ts`): a repo-staging throw leaves no tracked
 * session container behind, a stale request can never release or escalate another request's half-open probe,
 * and a session-op timeout drops its abort listener.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { EventEmitter, getEventListeners } from 'node:events'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
  sendThroughHostBreaker,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import {
  LinuxWorkerBackend,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

function silentSessionDocker() {
  const runner: DockerRunner = async () => ''
  const spawner = (): ChildProcess => {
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
    child.kill = () => {
      if (!exited) {
        exited = true
        child.emit('close', 0)
      }
      return true
    }
    // Never answers an op: every request can only settle by timeout or abort.
    child.stdin.resume()
    return child as unknown as ChildProcess
  }
  return { runner, spawner }
}

describe('runtime lifecycle + sandbox resource cleanup', () => {
  test('a session open drops its container tracking when repo staging throws', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    class ProbeBackend extends LinuxWorkerBackend {
      get trackedContainers(): number {
        return this.activeContainers.size
      }
    }
    const { runner, spawner } = silentSessionDocker()
    const calls: string[][] = []
    const backend = new ProbeBackend({
      dockerRunner: async (args, signal) => {
        calls.push(args)
        return runner(args, signal)
      },
      sessionSpawner: spawner,
    })
    t.after(() => backend.closeWarmPool())
    for (let i = 0; i < 2; i += 1) {
      await assert.rejects(
        backend.openSession('asgn-staging', new AbortController().signal, {
          reposDir: import.meta.filename, // a file, not a checkout: staging throws
        }),
        /must be an existing directory/,
      )
      assert.equal(backend.trackedContainers, 0, 'the container name is untracked after the throw')
    }
    assert.equal(
      calls.some(args => args[1] === 'create'),
      false,
      'no container is created without its repos',
    )
  })

  test('a stale pre-quarantine failure cannot release or escalate the active half-open probe', async () => {
    let now = 1_000_000
    const breaker = new OriginBudgetBreaker(
      resolveHostTimeoutConfig({
        maxConsecutiveTimeouts: 2,
        quarantineCooldownMs: 1_000,
        now: () => now,
      }),
    )
    const origin = requireCanonicalOrigin('https://slow.example')
    const hooks = { aborted: () => false, emitQuarantined: () => undefined }
    const timeoutErr = () => Object.assign(new Error('request timed out'), { name: 'TimeoutError' })
    const deferred = () => {
      let reject!: (err: Error) => void
      const promise = new Promise<never>((_resolve, rej) => (reject = rej))
      return { promise, reject }
    }
    // Stale requests admitted BEFORE the quarantine trips.
    const staleTimeout = deferred()
    const staleDenied = deferred()
    const staleA = sendThroughHostBreaker(breaker, origin, hooks, () => staleTimeout.promise)
    const staleB = sendThroughHostBreaker(breaker, origin, hooks, () => staleDenied.promise)
    breaker.recordTimeout(origin)
    assert.equal(breaker.recordTimeout(origin).newlyQuarantined, true)
    now += 1_000
    const probe = deferred()
    const probeSend = sendThroughHostBreaker(breaker, origin, hooks, () => probe.promise)

    staleDenied.reject(new Error('denied'))
    await assert.rejects(staleB, /denied/)
    assert.equal(
      breaker.admit(origin).quarantined,
      true,
      'stale non-timeout cannot release the probe',
    )
    staleTimeout.reject(timeoutErr())
    await assert.rejects(staleA, /timed out/)
    assert.equal(breaker.admit(origin).quarantined, true, 'stale timeout cannot release the probe')

    probe.reject(timeoutErr())
    await assert.rejects(probeSend, /timed out/)
    now += 1_999
    assert.equal(breaker.check(origin).quarantined, true, 'owner failure doubles the cooldown once')
    now += 1
    assert.equal(
      breaker.admit(origin).halfOpenProbe,
      true,
      'cooldown escalated exactly once (2s, not 4s)',
    )
  })

  test('a session-op timeout removes its abort listener from the op signal', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    const { runner, spawner } = silentSessionDocker()
    const backend = new LinuxWorkerBackend({ dockerRunner: runner, sessionSpawner: spawner })
    t.after(() => backend.closeWarmPool())
    const session = await backend.openSession('asgn-timeout', new AbortController().signal)
    const op = new AbortController()
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const pending = session.shellExec({ command: 'true', timeoutMs: 1_000 }, op.signal)
    const rejected = assert.rejects(pending, /timed out/)
    for (let i = 0; i < 5 && getEventListeners(op.signal, 'abort').length === 0; i += 1)
      await Promise.resolve()
    assert.equal(getEventListeners(op.signal, 'abort').length, 1, 'listener armed while in flight')
    t.mock.timers.tick(1_000 + 15_000)
    await rejected
    assert.equal(
      getEventListeners(op.signal, 'abort').length,
      0,
      'timeout drops the abort listener',
    )
    t.mock.timers.reset()
    await session.close()
  })
})
