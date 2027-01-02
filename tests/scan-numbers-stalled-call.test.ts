/** A call that ends without an answer is saved at the estimate the run was charged for it. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isErr } from '../src/server/core/fx/result.ts'
import { scanOf } from './helpers/scan-numbers.ts'

test('the model stalls before it answers: the saved cost is what the run was charged', async t => {
  const { asked, served, closed } = await scanOf(t, ['silent'])
  await served()
  assert.equal(asked.length, 2, 'the model was asked twice')
  const { counters, savedMicroUsd, chargedMicroUsd } = await closed()
  assert.equal(counters['llm.stall.first_event'], 1)
  assert.equal(savedMicroUsd, chargedMicroUsd, JSON.stringify(counters))
})

test('works: the model stalls after it opened its answer, and the saved cost is what the run was charged', async t => {
  const { asked, served, closed } = await scanOf(t, ['opened'])
  await served()
  assert.equal(asked.length, 2, 'the model was asked twice')
  const { counters, savedMicroUsd, chargedMicroUsd } = await closed()
  assert.equal(counters['llm.stall.first_event'], 1)
  assert.equal(savedMicroUsd, chargedMicroUsd, JSON.stringify(counters))
})

for (const [name, reason, deadlineStalls] of [
  ['by the operator', new Error('the operator stopped the scan'), 0],
  ['by a deadline', new DOMException('deadline', 'TimeoutError'), 1],
] as const)
  test(`a call cut off ${name} before its first answer is saved at the estimate it was charged`, async t => {
    const { asked, turn, stop, closed } = await scanOf(t, ['silent'], {
      firstEventTimeoutMs: 10_000,
    })
    const waiting = turn()
    while (asked.length === 0) await new Promise(r => setTimeout(r, 5))
    stop.abort(reason)
    assert.ok(isErr(await waiting))
    const { counters, savedMicroUsd, chargedMicroUsd } = await closed()
    assert.equal(savedMicroUsd, chargedMicroUsd, JSON.stringify(counters))
    assert.equal(counters['llm.stall.deadline'], deadlineStalls)
    assert.equal(counters['llm.estimated_attempts'], 1)
    assert.equal(counters['llm.input_tokens'], 0, 'an estimate is no measured token')
  })
