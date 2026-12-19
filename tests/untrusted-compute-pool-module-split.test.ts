/**
 * `untrusted-compute-pool.ts` module split: the facade keeps re-exporting the exact same bindings
 * from its sub-modules, and the moved pool and parser code still behaves the same
 * through the facade.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as facade from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import * as contract from '../src/server/runtime/sandbox/untrusted-compute-pool-contract.ts'
import * as core from '../src/server/runtime/sandbox/untrusted-compute-pool-core.ts'
import * as parsers from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

test('facade re-exports the identical sub-module bindings', () => {
  const modules: ReadonlyArray<Record<string, unknown>> = [contract, core]
  let reexported = 0
  for (const mod of modules) {
    for (const [name, value] of Object.entries(mod)) {
      if (!(name in facade)) continue
      assert.equal(
        (facade as Record<string, unknown>)[name],
        value,
        `facade.${name} must be the sub-module binding`,
      )
      reexported += 1
    }
  }
  assert.equal(reexported, 12)
  // The pure surface parsers moved to discovery (`phase0/surface-parsers.ts`); runtime no longer re-exports them.
  for (const name of Object.keys(parsers))
    assert.equal(name in facade, false, `facade must not re-export ${name}`)
  assert.equal(facade.UntrustedComputePool, core.UntrustedComputePool)
  assert.equal(facade.DEFAULT_UNTRUSTED_MAX_QUEUE_SIZE, 64)
  assert.equal(facade.MAX_UNTRUSTED_PAYLOAD_BYTES_CAP, 32 * 1024 * 1024)
})

test('moved pool admission control rejects before any worker is spawned', async () => {
  const pool = new facade.UntrustedComputePool({ maxPayloadBytes: 1024 })
  await assert.rejects(
    pool.run('parse_json', 'x'.repeat(4096)),
    facade.UntrustedComputePayloadTooLargeError,
  )
  const aborted = new AbortController()
  aborted.abort()
  await assert.rejects(
    pool.run('parse_json', '{}', { signal: aborted.signal }),
    facade.UntrustedComputeAbortedError,
  )
  assert.equal(pool.stats().totalWorkers, 0)
  await pool.close()
  await assert.rejects(pool.run('parse_json', '{}'), facade.UntrustedComputeWorkerError)
  assert.equal(pool.stats().closed, true)
})

test('moved pure parsers keep their bounded behavior', () => {
  assert.deepEqual(parsers.parseJsonOrYaml('openapi: 3.0.0\npaths:\n  /a:\n    get: {}\n'), {
    openapi: '3.0.0',
    paths: { '/a': { get: {} } },
  })
})

/** Worker entry that replies, then throws asynchronously once its slot has gone idle. */
const LATE_THROW_WORKER_ENTRY = new URL(
  `data:text/javascript,${encodeURIComponent(`
import { parentPort } from 'node:worker_threads'
parentPort.on('message', msg => {
  parentPort.postMessage({ id: msg.id, ok: true, result: msg.payload })
  setImmediate(() => { throw new Error('late throw after reply') })
})`)}`,
)

test('an idle isolate fault retires its slot instead of crashing the host', async t => {
  const pool = new core.UntrustedComputePool({ workerEntry: LATE_THROW_WORKER_ENTRY })
  t.after(() => pool.close())
  const { promise: faulted, resolve: onFault } = Promise.withResolvers<string>()
  const warn = t.mock.method(console, 'warn', (line: string) => onFault(line))
  assert.equal(await pool.run('echo', 1), 1)
  const line = await faulted
  assert.match(line, /^\[untrusted-compute-pool\] idle_worker_error /)
  assert.deepEqual(JSON.parse(line.slice(line.indexOf('{'))), {
    isolation: 'thread',
    name: 'Error',
    message: 'late throw after reply',
  })
  assert.equal(pool.stats().totalWorkers, 0)
  assert.equal(pool.stats().idleCount, 0)
  // The next task gets a fresh isolate through normal admission.
  assert.equal(await pool.run('echo', 2), 2)
  assert.ok(warn.mock.callCount() >= 1)
})

test('payload estimator rejects a sparse array without expanding its length', async () => {
  const pool = new core.UntrustedComputePool({ maxPayloadBytes: 4096 })
  const sparse: unknown[] = []
  sparse.length = 2 ** 32 - 1
  const startedAt = performance.now()
  await assert.rejects(
    pool.run('parse_json', [sparse]),
    contract.UntrustedComputePayloadTooLargeError,
  )
  checkPerfBudget({
    file: import.meta.filename,
    name: 'payload-estimator-rejects-a-sparse-array',
    ms: performance.now() - startedAt,
    budgetMs: 1_000,
  })
  assert.equal(pool.stats().totalWorkers, 0)
  await pool.close()
})
