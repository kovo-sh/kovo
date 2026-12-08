/**
 * C17 Phase 2A — sandbox REPL pool and container contract (hermetic, <1s).
 *
 * Locks the `--network none --read-only` worker container contract and that a
 * pooled server whose start() fails is closed (no hostDir leak) without opening a session.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'
import { createSandboxReplPool } from '../src/server/engine/sandbox-repl.ts'
import { workerContainerCreateArgs } from '../src/server/runtime/sandbox/worker-backend.ts'

const signal = () => AbortSignal.timeout(15_000)

test('container contract: --network none --read-only', () => {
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

test('REPL-1: a pooled server whose start() fails is closed so its hostDir never leaks', async () => {
  let closed = 0
  const failingServer = {
    hostDir: '/nonexistent-kovo-repl-hostdir',
    start: async () => {
      throw new Error('listen EADDRINUSE')
    },
    close: async () => {
      closed++
    },
  } as unknown as ExploreRpcServer
  let opened = 0
  const pool = createSandboxReplPool({
    backend: {
      async openSession() {
        opened++
        throw new Error('must not open a session for a server that failed to start')
      },
    },
    assignmentId: 'repl-start-failure',
    runId: 'run-repl-start-failure',
    capacity: 1,
    createServer: () => failingServer,
  })
  try {
    await assert.rejects(pool.acquire(signal()), /EADDRINUSE/)
    assert.equal(closed, 1)
    assert.equal(opened, 0)
  } finally {
    await pool.close()
  }
})
