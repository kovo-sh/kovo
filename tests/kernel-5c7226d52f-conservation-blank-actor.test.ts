/**
 * C60-5c7226d52f: `checkConservationWindow` (family-3) binds the baseline and final readbacks to one non-blank actor.
 *
 * Before the fix the actor check was `diffBoth(normKey(b.actorId), normKey(f.actorId))`, which is `false` whenever
 * either side is blank, so a baseline read under one principal (or with no recorded principal) and a final read under
 * another view of the same route passed the window: the "delta" could be a view difference, never a state change.
 * A blank actor is unattested, never a wildcard: blank on either side (or both) fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { HRec } from '../src/server/kernel/oracles/family-1.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import { evaluateLegacyEquationConservation } from '../src/server/kernel/oracles/family-6.ts'

const WALLET = '/api/v1/wallets/w_7Hk3'
const rec = (
  id: string,
  method: string,
  ts: number,
  actorId: string | null,
  balance: number,
): HRec => ({
  id,
  origin: 'http://127.0.0.1',
  method,
  route: WALLET,
  pathAndQuery: WALLET,
  actorId,
  status: 200,
  timestampMs: ts,
  startedAt: ts,
  endedAt: ts + 50,
  hostSignature: `host-sig-blank-actor-${id}`,
  json: method === 'GET' ? { balance } : { ok: true },
  body: method === 'GET' ? JSON.stringify({ balance }) : '{"ok":true}',
})
const window = (baseActor: string | null, finActor: string | null, finBalance = 150) => ({
  verifySignature: () => true,
  baselineReadback: rec('base', 'GET', 1000, baseActor, 100),
  actions: [rec('act0', 'POST', 2000, 'member_a', 0)],
  finalReadback: rec('fin', 'GET', 3000, finActor, finBalance),
})
const conservation = (baseActor: string | null, finActor: string | null) =>
  evaluateLegacyEquationConservation({
    ...window(baseActor, finActor),
    equation: 'balance_minting',
    balancesBefore: { w_1: 100 },
    balancesAfter: { w_1: 150 },
    authorizedDeposits: 0,
  })

const BLANK_PAIRS: ReadonlyArray<readonly [string, string | null, string | null]> = [
  ['baseline blank, final set', null, 'member_a'],
  ['baseline set, final blank', 'member_a', null],
  ['both blank', null, null],
  ['baseline whitespace, final set', '   ', 'member_a'],
  ['baseline set, final empty string', 'member_a', ''],
  ['both empty string', '', ''],
]

describe('conservation window: blank actor fails closed (c60-5c7226d52f)', () => {
  test('clean twin: one non-blank actor on both readbacks passes (case/space-insensitive)', () => {
    assert.equal(checkConservationWindow(window('member_a', 'member_a')), null)
    assert.equal(checkConservationWindow(window('Member_A', ' member_a ')), null)
    const d = conservation('member_a', 'member_a')
    assert.equal(d.satisfied, true)
    assert.equal(d.reason, 'balance_conservation_violated_value_minted')
  })

  test('distinct non-blank actors still reject', () => {
    assert.equal(
      checkConservationWindow(window('member_a', 'member_b')),
      'baseline_and_final_actor_mismatch',
    )
  })

  for (const [label, b, f] of BLANK_PAIRS) {
    test(`${label}: window rejects`, () => {
      assert.equal(checkConservationWindow(window(b, f)), 'baseline_and_final_actor_mismatch')
    })
    test(`${label}: balance conservation never confirms`, () => {
      const d = conservation(b, f)
      assert.equal(d.satisfied, false)
      assert.equal(d.reason, 'baseline_and_final_actor_mismatch')
    })
  }
})
