// @kernel @fixes recall-05c0e27b6f
/**
 * recall-05c0e27b6f (QA bug-hunt da924206b): BH87 `transferAccountsRead` refuses an unread wire request body only
 * when that request may name a transfer. c71995dbfc moved the unread refusal ahead of the transfer guard, so any
 * in-window may-mutate request with a malformed or repeated-key body (a refused 400 naming no accounts) vetoed the
 * whole balance-conservation proof. Noisy-TP pins (unrelated unread bodies read no legs) sit beside the rejecting
 * twins (a repeated-key transfer body, a malformed body the server did not refuse, a decoded transfer form).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { transferAccountsRead } from '../src/server/kernel/support/v8-family-evidence.ts'

const BOTH = { w1: 100, w2: 0 }
const leg = (requestBody: string, status: number | null, requestJson?: unknown) => ({
  step: { requestBody, requestJson, status },
})

test('@kernel recall-05c0e27b6f: an unrelated refused malformed body never vetoes the leg check', () => {
  const malformed = '{"amount":5,'
  assert.equal(transferAccountsRead(leg(malformed, 400), undefined, BOTH, BOTH), true)
  assert.equal(transferAccountsRead(leg(malformed, 422), {}, BOTH, BOTH), true)
})

test('@kernel recall-05c0e27b6f: a repeated-key body naming no transfer reads no legs (any status)', () => {
  const dup = '{"amount":5,"amount":6}'
  assert.equal(transferAccountsRead(leg(dup, 400), { amount: 6 }, BOTH, BOTH), true)
  assert.equal(transferAccountsRead(leg(dup, 201), { amount: 6 }, BOTH, BOTH), true)
})

test('@kernel recall-05c0e27b6f: clean twin — a repeated-key transfer body still rejects, even refused', () => {
  const dup = '{"from":"w9","to":"w1","from":"w2","amount":5}'
  const folded = { amount: 5 }
  for (const status of [400, 201])
    assert.equal(transferAccountsRead(leg(dup, status, folded), folded, BOTH, BOTH), false)
  const snake = '{"source_account":"w2","destination_account":"w1","source_account":"w2"}'
  assert.equal(transferAccountsRead(leg(snake, 400), undefined, BOTH, BOTH), false)
})

test('@kernel recall-05c0e27b6f: a malformed body the server did not refuse still fails closed', () => {
  const malformed = '{"amount":5,'
  for (const status of [200, 201, 302, 500, null])
    assert.equal(transferAccountsRead(leg(malformed, status), undefined, BOTH, BOTH), false)
})

test('@kernel recall-05c0e27b6f: a refused malformed body with a decoded transfer form still rejects', () => {
  const malformed = '{"from":"w2","to":"w1",'
  const t = { from: 'w2', to: 'w1' }
  assert.equal(transferAccountsRead(leg(malformed, 400), t, BOTH, BOTH), false)
})
