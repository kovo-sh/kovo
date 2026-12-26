/** Runtime-keyed LLM dictionaries keep keys named after `Object.prototype` members as ordinary own entries. */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  llmConcurrencyGovernorFor,
  llmConcurrencyGovernorTotals,
} from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import {
  ensureCredentialsDir,
  readPinLedgerFromDir,
  updatePinLedger,
} from '../src/server/runtime/llm/model-settings-credentials.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import {
  registerProviderTransportHook,
  runProviderBeforeRequestHooks,
} from '../src/server/runtime/llm/provider-transport-hooks.ts'
import {
  disposeRunTokenTelemetry,
  lookupRunTokenTelemetry,
  recordProviderUsageTelemetry,
  recordTurnContext,
} from '../src/server/runtime/llm/token-telemetry.ts'

const KEYS = ['__proto__', 'constructor', 'plain']

test('pin ledger round-trips prototype-named credential ids under its HMAC', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pin-keys-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  updatePinLedger(dir, pins => {
    for (const k of KEYS) pins.set(k, 'AB'.repeat(32))
  })
  assert.deepEqual(
    readPinLedgerFromDir(ensureCredentialsDir(dir)),
    new Map(KEYS.map(k => [k, 'ab'.repeat(32)])),
  )
})

test('hook headers keep prototype-named fields; the earlier hook still wins', t => {
  const fields = (v: string) => Object.fromEntries(KEYS.map(k => [k, v]))
  t.after(
    registerProviderTransportHook({ id: 'first', beforeRequest: () => ({ headers: fields('1') }) }),
  )
  t.after(
    registerProviderTransportHook({
      id: 'second',
      beforeRequest: () => ({ headers: fields('2') }),
    }),
  )
  const { headers } = runProviderBeforeRequestHooks({
    endpoint: 'https://api.example.test/v1',
    model: 'm',
  })
  assert.deepEqual(
    Object.entries(headers),
    KEYS.map(k => [k, '1']),
  )
})

test('circuit, governor and token telemetry snapshots keep prototype-named ids', t => {
  const router = new ProviderCircuitBreakerRouter()
  for (const k of KEYS) {
    router.recordSuccess(k)
    llmConcurrencyGovernorFor(k)
  }
  assert.deepEqual(Object.keys(router.getSnapshot().providers), KEYS)
  const { profiles } = llmConcurrencyGovernorTotals()
  for (const k of KEYS) assert.ok(Object.hasOwn(profiles, k), k)

  const runId = 'wire-key-roundtrip'
  t.after(() => disposeRunTokenTelemetry(runId))
  for (const k of KEYS) {
    recordProviderUsageTelemetry({
      runId,
      providerName: k,
      inputTokens: 10,
      outputTokens: 1,
      outcome: 'ok',
    })
    recordTurnContext({ runId, workerId: k, inputTokens: 10, cachedInputTokens: 0 })
  }
  const looked = lookupRunTokenTelemetry(runId)
  assert.ok(looked.kind === 'measured')
  assert.deepEqual(Object.keys(looked.summary.providerBreakdown), KEYS)
  assert.deepEqual(Object.keys(looked.summary.workerBuckets), KEYS)
})
