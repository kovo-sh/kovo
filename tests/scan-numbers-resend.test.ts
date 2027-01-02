/** What a scan saves for a call sent again beside a backup, and for a wait that ends without one. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isErr } from '../src/server/core/fx/result.ts'
import { scanOf } from './helpers/scan-numbers.ts'

test('a call sent again to the same model, beside a backup, is saved as one retry with its wait', async t => {
  t.mock.method(Math, 'random', () => 0) // the shortest wait
  const { asked, served, events, closed } = await scanOf(t, ['throttled'], { hasBackup: true })
  await served()
  assert.equal(asked.length, 2)
  for (const body of asked) assert.equal(JSON.parse(body).model, 'priced-model')
  const [retry] = events('v9.option7.provider_peak_load_retry')
  assert.ok(Number(retry?.detail['waitMs']) > 0)
  const { counters, savedMicroUsd, chargedMicroUsd } = await closed()
  assert.equal(counters['llm.retries'], 1, JSON.stringify(counters))
  assert.equal(counters['llm.calls'], 2, JSON.stringify(counters))
  assert.ok(counters['llm.retry_wait_ms']! > 0, JSON.stringify(counters))
  assert.equal(savedMicroUsd, chargedMicroUsd)
})

test('a scan stopped while it waits to send again saves no retry', async t => {
  const answers = ['served' as const, 'told_to_wait' as const]
  const { asked, served, turn, events, stop, closed } = await scanOf(t, answers)
  await served()
  const waiting = turn()
  while (events('v9.option7.provider_retry_after').length === 0)
    await new Promise(r => setTimeout(r, 5))
  stop.abort(new Error('the operator stopped the scan'))
  assert.ok(isErr(await waiting))
  assert.equal(asked.length, 2, 'nothing was sent after the wait')
  const { counters } = await closed()
  assert.equal(counters['llm.http_429'], 1)
  assert.equal(counters['llm.retries'], 0, JSON.stringify(counters))
})
