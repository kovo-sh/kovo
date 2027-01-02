/**
 * The numbers a scan saves about its model calls when it closes are those of the calls it made (`helpers/scan-numbers.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { scanOf } from './helpers/scan-numbers.ts'

test('a model call that was sent again is saved as one retry', async t => {
  const { asked, served, closed } = await scanOf(t, ['throttled'])
  await served()
  assert.equal(asked.length, 2, 'the model was asked twice')
  const { counters } = await closed()
  assert.equal(counters['llm.retries'], 1, JSON.stringify(counters))
})

test('works: the 429 that led to the retry is saved', async t => {
  const { served, closed } = await scanOf(t, ['throttled'])
  await served()
  const { counters } = await closed()
  assert.equal(counters['llm.http_429'], 1, JSON.stringify(counters))
  assert.equal(counters['llm.calls'], 2, JSON.stringify(counters))
})

test('the operator asks in the chat during a scan: the saved cost is what the run was charged', async t => {
  const { served, chat, closed } = await scanOf(t, [])
  await served()
  await chat('How does the scan go?')
  const { counters, savedMicroUsd, chargedMicroUsd } = await closed()
  assert.equal(savedMicroUsd, chargedMicroUsd, JSON.stringify(counters))
  assert.equal(counters['llm.calls'], 2)
})

test('works: a scan nobody chats with saves what the run was charged', async t => {
  const { served, closed } = await scanOf(t, [])
  await served()
  await served()
  const { counters, savedMicroUsd, chargedMicroUsd } = await closed()
  assert.equal(savedMicroUsd, chargedMicroUsd, JSON.stringify(counters))
  assert.equal(counters['llm.calls'], 2)
})
