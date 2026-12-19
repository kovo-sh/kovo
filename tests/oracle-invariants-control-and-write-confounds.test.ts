// @kernel @fixes QA-1FCB55C19
/**
 * QA-1FCB55C19 (R3-05 kernel FP pair, `oracle-invariants-3.ts`):
 *
 * - n3 `verifyRepeatedTransitionControl`: a refusal control only shows a single-use limit when the first transition's own
 *   principal re-sends the same operation strictly after it (host order) and is refused. A peer's ownership `403`, a `429`
 *   rate limiter, or a refusal concurrent with (straddling) the first transition never corroborates the double effect.
 * - n7 `citedWriteConfounds`: a cited mutating step answering `3xx` (PRG redirect) or `5xx` may have committed, so it
 *   confounds `[beforeFirst..afterSecond]` like a `2xx` write; only a settled `4xx` refusal is no write.
 *
 * Rejecting pins confirmed before the fix; the clean twins (same-principal ordered refusal, a `4xx` cited write) confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 'acme',
  auth: 'bearer',
  sameSite: null,
})
const A = actor('member_a')
const PEER = actor('member_c')
const W = '/api/wallets/w-1'

/** One step with a host clock span `[t, t + 50]`. */
const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  t: number,
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method,
  route: path,
  pathAndQuery: path,
  status,
  actor: A,
  startedAt: t,
  endedAt: t + 50,
  ...extra,
})
const read = (id: string, balance: number, t: number) =>
  step(id, 'control', 'GET', W, 200, t, { json: { id: 'w-1', balance } })
const redeem = (id: string, t: number, extra: Partial<ImpactStep> = {}) =>
  step(id, 'probe', 'POST', `${W}/redeem`, 200, t, {
    requestJson: { code: 'GIFT10' },
    json: { ok: true },
    ...extra,
  })
/** The writer's double redeem bracketed by readbacks (balance 100 -> 110 -> 120). */
const window = (): ImpactStep[] => [
  read('r0', 100, 0),
  redeem('t1', 100),
  read('r1', 110, 200),
  redeem('t2', 300),
  read('r2', 120, 400),
]
const run = (steps: ImpactStep[], singleUse = false) =>
  assessBusinessLogicImpact({
    impactClass: 'business_logic',
    ...(singleUse ? { invariantBounds: [{ field: 'balance', kind: 'single_use' as const }] } : {}),
    steps,
    allTranscriptSteps: steps,
  })
const confirms = (r: ReturnType<typeof run>) => {
  assert.equal(r.evidence.repeatedTransition, true, r.reason)
  assert.equal(r.satisfied, true, r.reason)
}
const rejects = (r: ReturnType<typeof run>) => {
  assert.equal(r.evidence.repeatedTransition, false, r.reason)
  assert.equal(r.satisfied, false, r.reason)
}

describe('n3: verifyRepeatedTransitionControl binds the refusal to the writer and host order', () => {
  const refusal = (status: number, t: number, extra: Partial<ImpactStep> = {}) =>
    redeem('ctl', t, { arm: 'control', status, json: { error: 'refused' }, ...extra })

  test('clean twin: the writer re-sends the redeem after the transitions and gets 409', () => {
    const r = run([...window(), refusal(409, 500)])
    confirms(r)
    assert.equal(r.evidence.refusalControl, true, r.reason)
  })

  test('clean twin: the writer is refused between the two accepted redeems', () => {
    const [r0, t1, r1, t2, r2] = window()
    confirms(run([r0!, t1!, refusal(409, 160), r1!, t2!, r2!]))
  })

  test('a 429 throttle is no single-use refusal', () => {
    const r = run([...window(), refusal(429, 500)])
    rejects(r)
    assert.equal(r.evidence.refusalControl, false, r.reason)
  })

  test("a peer principal's ownership 403 on the same request is no single-use refusal", () => {
    rejects(run([...window(), refusal(403, 500, { actor: PEER })]))
    rejects(run([...window(), refusal(409, 500, { actor: PEER })]))
  })

  test('a refusal straddling the first transition (overlapping host span) never confirms', () => {
    rejects(run([...window(), refusal(409, 120)]))
  })

  test('a refusal before the first transition never confirms', () => {
    const steps = [refusal(409, -100), ...window()]
    rejects(run(steps))
  })
})

describe('n7: citedWriteConfounds fails closed on non-2xx cited mutating writes', () => {
  const deposit = (status: number) =>
    step('deposit', 'control', 'POST', `${W}/deposit`, status, 250, {
      requestJson: { amount: 10 },
      json: status === 303 ? undefined : { ok: status < 400 },
      ...(status === 303 ? { responseHeaders: { location: W } } : {}),
    })
  const withDeposit = (status: number) => {
    const [r0, t1, r1, t2, r2] = window()
    return run([r0!, t1!, r1!, deposit(status), t2!, r2!], true)
  }

  for (const status of [303, 500, 502]) {
    test(`a cited ${status} deposit inside the window confounds the double effect`, () => {
      rejects(withDeposit(status))
    })
  }

  test('a cited deposit without a recorded status confounds the double effect', () => {
    const [r0, t1, r1, t2, r2] = window()
    rejects(run([r0!, t1!, r1!, { ...deposit(200), status: null }, t2!, r2!], true))
  })

  test('clean twin: a cited 409-refused deposit is no write and the double effect confirms', () => {
    confirms(withDeposit(409))
  })

  test('clean twin: the window without the deposit confirms', () => {
    confirms(run(window(), true))
  })
})
