/**
 * recall-beff58274f: `checkConservationWindow` (family-3) binds the baseline and final readbacks on the shared request
 * header identity minus volatile transport (`isVolatileTransportHeader`: trace / correlation ids, `date`, `user-agent`,
 * framing), the same skip econ-binding `sameScopeHeaders` applies. A per-request trace id never vetoes a genuine
 * conservation violation; a differing selector header still keeps two wallets apart.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { HRec } from '../src/server/kernel/oracles/family-1.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import { evaluateLegacyEquationConservation } from '../src/server/kernel/oracles/family-6.ts'

const BAL = '/api/v1/balance'
const rec = (
  id: string,
  method: string,
  ts: number,
  balance: number,
  requestHeaders: Record<string, string>,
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
  hostSignature: `host-sig-vol-${id}`,
  json: method === 'GET' ? { balance } : { ok: true },
  body: method === 'GET' ? JSON.stringify({ balance }) : '{"ok":true}',
  requestHeaders,
})
const window = (baseH: Record<string, string>, finH: Record<string, string>) => ({
  verifySignature: () => true,
  baselineReadback: rec('base', 'GET', 1000, 100, baseH),
  actions: [rec('act0', 'POST', 2000, 0, { authorization: 'Bearer tok-a' })],
  finalReadback: rec('fin', 'GET', 3000, 150, finH),
})
const decide = (w: ReturnType<typeof window>) =>
  evaluateLegacyEquationConservation({
    ...w,
    equation: 'balance_minting',
    balancesBefore: { w_1: 100 },
    balancesAfter: { w_1: 150 },
    authorizedDeposits: 0,
  })

describe('conservation window skips volatile transport headers (recall-beff58274f)', () => {
  test('noisy TP pin: per-request trace ids, date and user-agent differ, violation still confirms', () => {
    const w = window(
      {
        authorization: 'Bearer tok-a',
        'x-ledger-slot': 'w_1',
        'x-request-id': 'req-1',
        traceparent: '00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01',
        date: 'Thu, 24 Dec 2026 10:00:00 GMT',
        'user-agent': 'client/1',
      },
      {
        authorization: 'Bearer tok-a',
        'x-ledger-slot': 'w_1',
        'X-Request-Id': 'req-2',
        traceparent: '00-cccccccccccccccccccccccccccccccc-dddddddddddddddd-01',
        'x-correlation-id': 'corr-2',
        date: 'Thu, 24 Dec 2026 10:00:02 GMT',
        'user-agent': 'client/2',
      },
    )
    assert.equal(checkConservationWindow(w), null)
    const d = decide(w)
    assert.equal(d.satisfied, true)
    assert.equal(d.reason, 'balance_conservation_violated_value_minted')
  })

  test('FP pin: a selector header still differs beside volatile noise, rejects', () => {
    const w = window(
      { authorization: 'Bearer tok-a', 'x-ledger-slot': 'w_1', 'x-request-id': 'req-1' },
      { authorization: 'Bearer tok-a', 'x-ledger-slot': 'w_2', 'x-request-id': 'req-2' },
    )
    assert.equal(checkConservationWindow(w), 'baseline_and_final_request_header_mismatch')
    assert.equal(decide(w).satisfied, false)
  })

  test('FP pin: a repeated volatile header name has no single reading, fails closed', () => {
    const h = { authorization: 'Bearer tok-a', 'X-Request-Id': 'req-1', 'x-request-id': 'req-1' }
    assert.equal(
      checkConservationWindow(window(h, h)),
      'baseline_and_final_request_header_mismatch',
    )
  })
})
