// @kernel @fixes BH73
/**
 * BH73 (`findVerifiedRepeatedTransition`): cited-window completeness skips cited ids, so a cited setup or control write
 * inside `[beforeFirst..afterSecond]` must confound the repeated double effect exactly like the single-step path's
 * confounder check (both now share `citedWriteConfounds`). The rejecting pins confirmed on main; the clean twins (the
 * same window without the intervening write) still confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const WALLET = '/api/wallets/w-1'
const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method,
  route: path,
  pathAndQuery: path,
  status,
  actor: member,
  ...extra,
})
const read = (id: string, balance: number) =>
  step(id, 'control', 'GET', WALLET, 200, { json: { id: 'w-1', balance } })
const redeem = (id: string) =>
  step(id, 'probe', 'POST', `${WALLET}/redeem`, 200, {
    requestJson: { code: 'GIFT10' },
    json: { ok: true },
  })
const deposit = (arm: ImpactStep['arm']) =>
  step('deposit', arm, 'POST', `${WALLET}/deposit`, 200, {
    requestJson: { amount: 10 },
    json: { ok: true },
  })
const refusal = step('refused', 'control', 'POST', `${WALLET}/redeem`, 409, {
  requestJson: { code: 'GIFT10' },
  json: { error: 'already_redeemed' },
})
const singleUse = [{ field: 'balance', kind: 'single_use' as const }]

describe('repeated transition: a cited write inside [beforeFirst..afterSecond] confounds the double effect', () => {
  for (const arm of ['setup', 'control'] as const) {
    test(`a cited ${arm} deposit after the second redeem (single_use bound) does not confirm`, () => {
      const steps = [
        read('r0', 100),
        redeem('t1'),
        read('r1', 110),
        redeem('t2'),
        deposit(arm),
        read('r2', 120),
      ]
      const r = assessBusinessLogicImpact({
        impactClass: 'business_logic',
        invariantBounds: singleUse,
        steps,
      })
      assert.equal(r.satisfied, false, r.reason)
      assert.equal(r.evidence.repeatedTransition, false, r.reason)
      const full = assessBusinessLogicImpact({
        impactClass: 'business_logic',
        invariantBounds: singleUse,
        steps,
        allTranscriptSteps: steps,
      })
      assert.equal(full.satisfied, false, full.reason)
    })
  }

  test('a cited setup deposit between the redeems (refusal control) does not confirm', () => {
    const steps = [
      refusal,
      read('r0', 100),
      redeem('t1'),
      deposit('setup'),
      read('r1', 110),
      redeem('t2'),
      read('r2', 120),
    ]
    const r = assessBusinessLogicImpact({ impactClass: 'business_logic', steps })
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a cited same-route control redeem of another code overlapping the second redeem is not its twin', () => {
    // R3-05 review: host timing places the bonus redeem inside the second probe's interval; only the same request twins.
    const timed = (s: ImpactStep, t: number): ImpactStep => ({
      ...s,
      startedAt: t,
      endedAt: t + 50,
    })
    const bonus = (code: string) =>
      timed(
        step('bonus', 'control', 'POST', `${WALLET}/redeem`, 200, {
          requestJson: { code },
          json: { ok: true },
        }),
        305,
      )
    const window = (code: string) => [
      timed(read('r0', 100), 0),
      timed(redeem('t1'), 100),
      timed(read('r1', 110), 200),
      timed(redeem('t2'), 300),
      bonus(code),
      timed(read('r2', 120), 400),
    ]
    const run = (steps: ImpactStep[]) =>
      assessBusinessLogicImpact({
        impactClass: 'business_logic',
        invariantBounds: singleUse,
        steps,
        allTranscriptSteps: steps,
      })
    const other = run(window('BONUS10'))
    assert.equal(other.satisfied, false, other.reason)
    assert.equal(other.evidence.repeatedTransition, false, other.reason)
    // Clean twin: a concurrent identical redeem is the second probe's race twin and still confirms.
    const same = run(window('GIFT10'))
    assert.equal(same.satisfied, true, same.reason)
  })

  test('clean twin: the same double redeem without an intervening write still confirms', () => {
    const steps = [read('r0', 100), redeem('t1'), read('r1', 110), redeem('t2'), read('r2', 120)]
    const bound = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantBounds: singleUse,
      steps,
    })
    assert.equal(bound.satisfied, true, bound.reason)
    assert.equal(bound.evidence.repeatedTransition, true)
    const refused = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [refusal, ...steps],
    })
    assert.equal(refused.satisfied, true, refused.reason)
  })

  test('clean twin: a cited deposit outside the window (before the baseline read) still confirms', () => {
    const steps = [
      deposit('setup'),
      read('r0', 100),
      redeem('t1'),
      read('r1', 110),
      redeem('t2'),
      read('r2', 120),
    ]
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantBounds: singleUse,
      steps,
    })
    assert.equal(r.satisfied, true, r.reason)
  })
})
