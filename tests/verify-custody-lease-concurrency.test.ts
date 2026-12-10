/**
 * Verify custody concurrency contract: the `verify_finding` origin quiesce class (stateless oracles hold nothing) and the
 * client-side AIMD LLM concurrency governor. Pure in-process timing (no I/O), well under 5s. The quiesce window itself
 * is pinned by `tests/plane1-adjudicator-quiesce.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { verifyCustodyOracleClass } from '../src/server/engine/live-adapters.ts'
import { createLlmConcurrencyGovernor } from '../src/server/runtime/llm/llm-concurrency-governor.ts'

const sleep = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

test('verify quiesce class: stateless oracles hold no origin; AuthZ, protocol-state and flow_canary hold their window', () => {
  for (const oracle of ['sqli_boolean', 'xss_reflected', 'ssti', 'step_up_bypass'])
    assert.equal(verifyCustodyOracleClass(oracle), 'stateless', oracle)
  for (const oracle of [undefined, '', 'mass_assignment', 'tenancy_canary', 'flow_canary'])
    assert.equal(verifyCustodyOracleClass(oracle), 'origin_window', String(oracle))
})

test('AIMD governor: 429 multiplicative decrease to the floor, clean-streak additive recovery, FIFO permits', async () => {
  const b = LLM_CONCURRENCY_GOVERNOR_BOUNDS
  let clock = 0
  const gov = createLlmConcurrencyGovernor({ now: () => clock })
  assert.equal(gov.snapshot().limit, b.initialLimit)
  gov.noteThrottle('http_429')
  assert.equal(gov.snapshot().limit, Math.floor(b.initialLimit * b.decreaseFactor))
  gov.noteThrottle('http_429') // same burst window: counted once
  assert.equal(gov.snapshot().decreases, 1)
  for (let i = 0; i < 10; i++) {
    clock += b.decreaseCooldownMs
    gov.noteThrottle('burst_cooldown')
  }
  assert.equal(gov.snapshot().limit, b.minLimit)
  for (let i = 0; i < b.increaseAfterCleanResponses * 3; i++) gov.noteSuccess()
  assert.equal(gov.snapshot().limit, b.minLimit + 3)
  assert.equal(gov.snapshot().increases, 3)

  const small = createLlmConcurrencyGovernor({ initialLimit: 2, minLimit: 1, maxLimit: 4 })
  const r1 = await small.acquire()
  const r2 = await small.acquire()
  let thirdGranted = false
  const third = small.acquire().then(r => ((thirdGranted = true), r))
  await sleep(5)
  assert.equal(thirdGranted, false, 'limit 2 holds the third caller')
  r1()
  r1() // idempotent
  const r3 = await third
  assert.deepEqual([small.snapshot().inFlight, small.snapshot().permitsGranted], [2, 3])
  const ac = new AbortController()
  const aborted = small.acquire(ac.signal)
  ac.abort()
  await assert.rejects(aborted)
  r2()
  r3()
  assert.deepEqual([small.snapshot().inFlight, small.snapshot().queued], [0, 0])
})

test('AIMD governor reclaims an abandoned permit after the hold ceiling (counted, never silent)', async () => {
  let clock = 0
  const gov = createLlmConcurrencyGovernor({
    initialLimit: 1,
    minLimit: 1,
    maxLimit: 1,
    now: () => clock,
  })
  await gov.acquire() // abandoned: never released
  clock += LLM_CONCURRENCY_GOVERNOR_BOUNDS.permitMaxHoldMs + 1
  const release = await gov.acquire()
  assert.equal(gov.snapshot().reclaimed, 1)
  release()
})
