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
import { scanRunScopedState } from '../scripts/check-run-scoped-state.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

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
