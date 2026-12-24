/**
 * QA-5F6F7F95E n5: `checkConservationWindow` (family-3) pairs the baseline and final readbacks on the shared request
 * header identity (`requestHeaderIdentity`, the d5bcdf5fc020 `exactReadKey` header key), not method + path + actor
 * alone. One persona reading two wallets on one path through an unlisted selector header is two balances, never a
 * state delta.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { HRec } from '../src/server/kernel/oracles/family-1.ts'
import {
  checkConservationWindow,
  evaluateStateDeltaAndConservation,
} from '../src/server/kernel/oracles/family-3.ts'

const BAL = '/api/v1/balance'
const rec = (
  id: string,
  method: string,
  ts: number,
  balance: number,
  requestHeaders: Record<string, string> | null,
): HRec => ({
  id,
  origin: 'http://127.0.0.1',
  method,
  route: BAL,
  pathAndQuery: BAL,
  actorId: 'member_a',
  status: 200,
  timestampMs: ts,
  startedAt: ts,
  endedAt: ts + 50,
  hostSignature: `host-sig-n5-${id}`,
  json: method === 'GET' ? { balance } : { ok: true },
  body: method === 'GET' ? JSON.stringify({ balance }) : '{"ok":true}',
  requestHeaders,
})
const window = (baseH: Record<string, string> | null, finH: Record<string, string> | null) => ({
  verifySignature: () => true,
  baselineReadback: rec('base', 'GET', 1000, 100, baseH),
  actions: [rec('act0', 'POST', 2000, 0, { authorization: 'Bearer tok-a' })],
  finalReadback: rec('fin', 'GET', 3000, 150, finH),
})

describe('conservation window binds readback request headers (QA-5F6F7F95E n5)', () => {
  test('FP pin: unlisted selector header reads another wallet on one path', () => {
    const w = window(
      { authorization: 'Bearer tok-a', 'x-ledger-slot': 'w_1' },
      { authorization: 'Bearer tok-a', 'x-ledger-slot': 'w_2' },
    )
    assert.equal(checkConservationWindow(w), 'baseline_and_final_request_header_mismatch')
    const d = evaluateStateDeltaAndConservation({
      ...w,
      quantitySelector: '$.balance',
      authorizedDelta: 0,
    })
    assert.equal(d.satisfied, false)
  })

  test('one-sided selector header and differing credentials reject', () => {
    const a = { authorization: 'Bearer tok-a' }
    assert.equal(
      checkConservationWindow(window(a, { ...a, 'x-ledger-slot': 'w_2' })),
      'baseline_and_final_request_header_mismatch',
    )
    assert.equal(
      checkConservationWindow(window(a, { authorization: 'Bearer tok-b' })),
      'baseline_and_final_request_header_mismatch',
    )
  })

  test('repeated header name (case-variant) fails closed', () => {
    const h = { 'X-Ledger-Slot': 'w_1', 'x-ledger-slot': 'w_1' }
    assert.equal(
      checkConservationWindow(window(h, h)),
      'baseline_and_final_request_header_mismatch',
    )
  })

  test('noisy TP pin: same headers (name case, value spacing, anti-forgery nonce) still confirm', () => {
    const w = window(
      { Authorization: 'Bearer tok-a', 'X-Ledger-Slot': 'w_1', 'x-csrf-token': 'n1' },
      { authorization: ' Bearer tok-a', 'x-ledger-slot': 'w_1 ', 'x-csrf-token': 'n2' },
    )
    assert.equal(checkConservationWindow(w), null)
    const d = evaluateStateDeltaAndConservation({
      ...w,
      quantitySelector: '$.balance',
      authorizedDelta: 0,
    })
    assert.equal(d.satisfied, true)
    assert.equal(d.reason, 'conservation_violated')
  })

  test('both unrecorded still pass (no header evidence to diverge)', () => {
    assert.equal(checkConservationWindow(window(null, null)), null)
  })
})
