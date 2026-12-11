/**
 * Bitter-lesson deletion guard (bl-w3-2): zero-caller budget tables, the async-poll ledger, the response-evidence late
 * port, and the dead `LlmJudgeStreamOptions.onTelemetry` seam must not come back as a second path. Behavioral: every
 * budget module and the touched ports are imported and their runtime exports inspected; type-only retirees
 * (`DifferentialProbeClass`, `CodeAuditorUsdCeiling`) are tombstoned in `scripts/semantic-regex-ratchet.json`.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const BUDGETS_DIR = join(REPO_ROOT, 'src', 'server', 'core', 'budgets')

const RETIRED_BUDGET_EXPORTS = [
  'OOB_PERSONA_HINT_BUDGETS',
  'MIN_DISTINCT_GUESSES',
  'ANTI_ABUSE_LATENCY_ESCALATION',
  'RESPONSE_DIFF_MAX_TOKENS',
  'WITNESS_REPLAY_RECOVERY_BUDGETS',
  'RSC_FLIGHT_PROJECTION_BUDGETS',
  'WITNESS_CAPTURED_READBACK_MAX_CANDIDATES',
  'RunAsyncPollBudgetLedger',
  'RunAsyncPollBudgetLedgerBase',
  'DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN',
  'HARD_MAX_ASYNC_POLL_CALLS_PER_RUN',
  'DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN',
  'HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN',
] as const

const exportsOf = async (rel: string): Promise<string[]> =>
  Object.keys(await import(pathToFileURL(join(REPO_ROOT, rel)).href))

test('the async-poll ledger module is deleted', () => {
  assert.equal(existsSync(join(BUDGETS_DIR, 'run-safety-budgets-async-poll.ts')), false)
})

test('no budget module or the facade exports a retired budget symbol', async () => {
  const modules = readdirSync(BUDGETS_DIR)
    .filter(f => f.endsWith('.ts'))
    .map(f => `src/server/core/budgets/${f}`)
  for (const rel of [...modules, 'src/server/run-safety-budgets.ts']) {
    const names = new Set(await exportsOf(rel))
    assert.deepEqual(
      RETIRED_BUDGET_EXPORTS.filter(name => names.has(name)),
      [],
      rel,
    )
  }
})

test('the response-evidence late port is gone; response-checks forwards only responseReview', async () => {
  const ports = await exportsOf('src/server/core/ports/runtime-execution-ports.ts')
  assert.equal(ports.includes('buildResponseEvidence'), false)
  assert.equal(ports.includes('registerResponseEvidenceBuilder'), false)
  assert.deepEqual(await exportsOf('src/server/response-checks.ts'), ['responseReview'])
  assert.equal(
    (await exportsOf('src/server/storage/store-session-check-rules.ts')).includes(
      'responseEvidence',
    ),
    false,
  )
})

test('the dead LlmJudgeStreamOptions.onTelemetry seam left the port-optionality baseline', () => {
  const baseline = JSON.parse(
    readFileSync(join(REPO_ROOT, 'scripts', 'port-optionality-baseline.json'), 'utf8'),
  ) as { entries: string[] }
  assert.equal(
    baseline.entries.includes(
      'src/server/core/ports/llm-judge.ts:LlmJudgeStreamOptions.onTelemetry',
    ),
    false,
  )
  assert.ok(
    baseline.entries.includes('src/server/core/ports/llm-judge.ts:LlmJudgeStreamOptions.runId'),
  )
})
