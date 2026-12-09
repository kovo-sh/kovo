process.env.KOVO_ALLOW_LOCAL_LAB ??= '1'
/**
 * R2-08 (`r2-08-restore-disp`) verification suite:
 *  4. Fail-closed async-poll safety budget (`RunAsyncPollBudgetLedger`): requires explicit `runId`
 *     (no `'__default__'`), denies with counters at cap, and NEVER FIFO-evicts/resets active runs.
 *  5. `registerRunDisposer` + `runAllRunDisposers(runId)` (wired from `Execution.cleanupRunState`)
 *     deterministically purges `verify-runner` alias counters, `token-telemetry`, and `verify-support`
 *     async-poll state without touching sibling runs.
 *  6. `scripts/check-run-scoped-state.ts` ratchet passes on the repo and catches new unregistered
 *     top-level per-run Maps/Sets.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { registerRunDisposer, runAllRunDisposers } from '../src/server/run-disposers.ts'
import { RunAsyncPollBudgetLedger } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import {
  getRunTokenTelemetrySummary,
  hasRunTokenTelemetry,
  recordProviderUsageTelemetry,
} from '../src/server/runtime/llm/token-telemetry.ts'
import {
  consumeRunAsyncPollAttemptBudget,
  consumeRunAsyncPollCallBudget,
  getRunAsyncPollBudgetUsage,
  resetRunAsyncPollBudgets,
} from '../src/server/verify/script/verify-support.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { scanRunScopedState } from '../scripts/check-run-scoped-state.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function makeStore(t: { after: (fn: () => void) => void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-08-'))
  const storage = new Store(dir)
  t.after(() => {
    try { storage.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

function stubBackend(): WorkerBackend {
  return {
    openSession: async () => ({
      stage: async (name: string) => `/work/${name}`,
      exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
      analyze: async () => ({ ok: true }),
      sast: async () => ({ repo: 'app', enginesRun: [], engineStatus: {}, findings: [], durationMs: 1 }),
      runScript: async () => ({ runtime: 'python', exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 1 }),
      close: async () => undefined,
    }),
  } as unknown as WorkerBackend
}

// ============================================================================
// 4. Fail-closed async-poll safety budget (no '__default__', no FIFO reset)
// ============================================================================

test('R2-08.4: async-poll safety budget requires explicit runId, denies fail-closed with counters at cap, and NEVER FIFO-evicts active runs', () => {
  const ledger = new RunAsyncPollBudgetLedger({ maxTrackedRuns: 2 })

  // Empty / whitespace runId fails closed (no '__default__' bucket!)
  assert.throws(() => ledger.consumeCall(''), /explicit non-empty runId/i)
  assert.throws(() => ledger.consumeCall('   '), /explicit non-empty runId/i)
  assert.throws(() => ledger.consumeAttempt(''), /explicit non-empty runId/i)
  assert.throws(() => consumeRunAsyncPollCallBudget(''), /explicit non-empty runId/i)
  assert.throws(() => consumeRunAsyncPollAttemptBudget('  '), /explicit non-empty runId/i)

  // Per-run call & attempt caps deny fail-closed, increment denial counters, and never reset
  assert.equal(ledger.consumeCall('run-1', 2), 1)
  assert.equal(ledger.consumeCall('run-1', 2), 2)
  assert.throws(() => ledger.consumeCall('run-1', 2), /run call budget exceeded/)
  assert.throws(() => ledger.consumeCall('run-1', 2), /run call budget exceeded/)

  assert.equal(ledger.consumeAttempt('run-1', 1), 1)
  assert.throws(() => ledger.consumeAttempt('run-1', 1), /run poll-attempt budget exceeded/)
  assert.deepEqual(ledger.getUsage('run-1'), {
    calls: 2,
    attempts: 1,
    deniedCalls: 2,
    deniedAttempts: 1,
  })

  // Fill tracked-runs capacity cap (2 active runs)
  assert.equal(ledger.consumeCall('run-2', 5), 1)
  assert.deepEqual(ledger.getCapacityStats(), { trackedRuns: 2, capacityDenials: 0 })

  // 3rd run MUST fail closed at tracked-runs cap — NEVER FIFO-evict run-1!
  assert.throws(() => ledger.consumeCall('run-3', 5), /tracked-run safety budget capacity reached/)
  assert.throws(() => ledger.consumeAttempt('run-3', 5), /tracked-run safety budget capacity reached/)
  assert.deepEqual(ledger.getCapacityStats(), { trackedRuns: 2, capacityDenials: 2 })
  assert.equal(ledger.has('run-1'), true, 'oldest live run-1 must NEVER be FIFO-evicted')
  assert.equal(ledger.getUsage('run-1').calls, 2, 'run-1 budget counter must NEVER silently reset')
  assert.throws(() => ledger.consumeCall('run-1', 2), /run call budget exceeded/, 'run-1 must still deny at cap')

  // Only explicit run disposal frees capacity for run-3
  ledger.delete('run-1')
  assert.equal(ledger.has('run-1'), false)
  assert.equal(ledger.consumeCall('run-3', 5), 1)
  assert.equal(ledger.getUsage('run-3').calls, 1)
  assert.equal(ledger.getUsage('run-2').calls, 1, 'sibling run-2 unaffected')
})

// ============================================================================
// 5. Run-disposer registry + Execution.cleanupRunState end-to-end disposal
// ============================================================================

test('R2-08.5: runAllRunDisposers and Execution.disposeRun deterministically purge token telemetry and async-poll budgets without affecting sibling runs', async t => {
  const storage = makeStore(t)
  const { runId: runA } = await setupApprovedRun(storage, { budgetRequests: 100 })
  const { runId: runB } = await setupApprovedRun(storage, { budgetRequests: 100 })
  t.after(() => {
    runAllRunDisposers(runA)
    runAllRunDisposers(runB)
  })

  // Verify custom disposer error isolation + unregister handle
  let customDisposed: string[] = []
  const unregThrow = registerRunDisposer('test:r2-08-thrower', () => { throw new Error('boom') })
  const unregOk = registerRunDisposer('test:r2-08-recorder', id => { customDisposed.push(id) })
  t.after(() => {
    unregThrow()
    unregOk()
  })

  // Populate both registered per-run stores for runA and runB
  recordProviderUsageTelemetry({ runId: runA, inputTokens: 100, outputTokens: 20, costUsd: 0.01 })
  recordProviderUsageTelemetry({ runId: runB, inputTokens: 200, outputTokens: 40, costUsd: 0.02 })
  consumeRunAsyncPollCallBudget(runA, 10)
  consumeRunAsyncPollAttemptBudget(runA, 10)
  consumeRunAsyncPollCallBudget(runB, 10)
  consumeRunAsyncPollAttemptBudget(runB, 10)

  assert.equal(hasRunTokenTelemetry(runA), true)
  assert.equal(getRunAsyncPollBudgetUsage(runA).calls, 1)

  // Direct runAllRunDisposers drains all registered disposers even if one throws
  const drain = runAllRunDisposers(runA)
  assert.ok(drain.invoked >= 5)
  assert.equal(drain.errors.length, 1)
  assert.equal(drain.errors[0]?.name, 'test:r2-08-thrower')
  assert.deepEqual(customDisposed, [runA])

  // Both registered per-run stores are purged for runA while runB stays intact
  assert.equal(hasRunTokenTelemetry(runA), false)
  assert.equal(getRunTokenTelemetrySummary(runA).inputTokens, 0)
  assert.deepEqual(getRunAsyncPollBudgetUsage(runA), { calls: 0, attempts: 0, deniedCalls: 0, deniedAttempts: 0 })

  assert.equal(hasRunTokenTelemetry(runB), true, 'sibling runB token telemetry preserved')
  assert.equal(getRunAsyncPollBudgetUsage(runB).calls, 1, 'sibling runB async-poll budget preserved')

  // Unregister test hooks before running Execution.disposeRun on runB
  unregThrow()
  unregOk()
  customDisposed = []

  const engine = new Execution(storage, { backend: stubBackend(), broker: new RequestBroker(), deterministicSweep: false })
  t.after(() => stopExecution(engine as never))

  await engine.disposeRun(runB, { terminalState: 'completed', reason: 'r2-08 disposal test' })
  assert.equal(hasRunTokenTelemetry(runB), false, 'Execution.disposeRun must purge token telemetry via runAllRunDisposers')
  assert.deepEqual(
    getRunAsyncPollBudgetUsage(runB),
    { calls: 0, attempts: 0, deniedCalls: 0, deniedAttempts: 0 },
    'Execution.disposeRun must purge async-poll budget via runAllRunDisposers',
  )
  resetRunAsyncPollBudgets(runA)
})

// ============================================================================
// 6. Per-run module-Map ratchet lint (`scripts/check-run-scoped-state.ts`)
// ============================================================================

test('R2-08.6: check-run-scoped-state ratchet passes on live repo and rejects new unregistered per-run Maps', t => {
  const repoResult = scanRunScopedState(REPO_ROOT)
  assert.equal(repoResult.ok, true, `Expected clean repo ratchet, got violations: ${JSON.stringify(repoResult.newViolations)}`)
  assert.equal(repoResult.newViolations.length, 0)
  assert.ok(repoResult.unregisteredCount <= repoResult.baselineMax)
  const registeredKeys = repoResult.registered.map(r => r.key)
  assert.ok(registeredKeys.includes('src/server/runtime/llm/token-telemetry.ts::runTelemetryStore'))
  assert.ok(registeredKeys.includes('src/server/verify/inline/exec-verify.ts::ExecVerifier.oobCarriersByRun'), 'W4-A3: keyed at the canonical demoted path')

  // Synthetic negative + positive ratchet test on a temp root
  const tmpRoot = mkdtempSync(join(tmpdir(), 'kovo-r2-08-lint-'))
  t.after(() => rmSync(tmpRoot, { recursive: true, force: true }))
  mkdirSync(join(tmpRoot, 'src/server'), { recursive: true })

  // 1) Unregistered per-run Map -> MUST FAIL
  writeFileSync(
    join(tmpRoot, 'src/server/leaky.ts'),
    `const runLeakedSessions = new Map<string, string>()\nexport function track(id: string) { runLeakedSessions.set(id, 'x') }\n`,
  )
  const failed = scanRunScopedState(tmpRoot, { baselinedKeys: [], baselineMax: 0 })
  assert.equal(failed.ok, false)
  assert.equal(failed.newViolations.length, 1)
  assert.equal(failed.newViolations[0]?.key, 'src/server/leaky.ts::runLeakedSessions')

  // 2) Registered via registerRunDisposer -> MUST PASS
  writeFileSync(
    join(tmpRoot, 'src/server/leaky.ts'),
    `import { registerRunDisposer } from './run-disposers.ts'\nconst runLeakedSessions = new Map<string, string>()\nregisterRunDisposer('leaky', runId => { runLeakedSessions.delete(runId) })\n`,
  )
  const passed = scanRunScopedState(tmpRoot, { baselinedKeys: [], baselineMax: 0 })
  assert.equal(passed.ok, true)
  assert.equal(passed.registeredCount, 1)
  assert.equal(passed.unregisteredCount, 0)
})
