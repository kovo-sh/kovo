// @kernel @fixes QA-9F2B16C94-ORACLE-INVARIANTS-N4-N5
/**
 * QA-9F2B16C94-ORACLE-INVARIANTS-N4-N5 (< 1s):
 *  - n4: `verifyRepeatedTransitionControl` took the business-logic boundary as a bare boolean. The boundary control binds
 *    the claim's first mutating probe (its object, operation and body), but the gate let it corroborate a verified double
 *    effect on ANY object. A peer denial on order 2001 confirmed a repeated multi-use coupon credit on order 1042.
 *  - n5: `findPersistence` (mass assignment's readback record) read before/after fields from the pre-parsed response
 *    record. A readback whose wire text repeats a JSON key has two readings (the record folds it last-wins), so the
 *    folded record proved a protected field "persisted" that a first-wins reader sees unchanged. The create-time
 *    other-tenant read takes the same veto.
 * Every rejecting case confirmed on the pre-fix kernel; every clean twin keeps confirming.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  assessMassAssignmentImpact,
  verifyRepeatedTransitionControl,
  type ActorIdentity,
  type ImpactStep,
  type RepeatedTransitionCandidate,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const A = actor('member_a', 'tenant-a')
const C = actor('member_c', 'tenant-a')
const step = (o: Partial<ImpactStep> & { id: string }): ImpactStep => ({
  arm: 'control',
  method: 'GET',
  route: '/v1/orders/1042',
  pathAndQuery: '/v1/orders/1042',
  status: 200,
  actor: A,
  ...o,
})

describe('n4: a business-logic boundary corroborates only the repeated transition it binds', () => {
  const coupon = { amount: 5, couponId: 'cpn_multi' }
  const credit = (id: string, order: string, o: Partial<ImpactStep> = {}): ImpactStep =>
    step({
      id,
      arm: 'probe',
      method: 'PATCH',
      route: `/v1/orders/${order}/credit`,
      pathAndQuery: `/v1/orders/${order}/credit`,
      json: { ok: true },
      requestJson: coupon,
      ...o,
    })
  const read = (id: string, balance: number): ImpactStep =>
    step({ id, json: { id: '1042', tenantId: 'tenant-a', balance, status: 'open' } })
  /** A peer denial (403) on `denied`, the claimed probe on `probed`, then a double credit on 1042 with 3 readbacks. */
  const steps = (denied: string, probed: string): ImpactStep[] => [
    credit('deny', denied, { arm: 'control', actor: C, status: 403, json: { error: 'forbidden' } }),
    credit('prb_other', probed),
    read('before', 10),
    credit('prb1', '1042'),
    read('mid', 15),
    credit('prb2', '1042'),
    read('after', 20),
  ]
  const bl = (s: ImpactStep[]) =>
    assessBusinessLogicImpact({ impactClass: 'business_logic', steps: s })

  test('a denial bound to order 2001 never corroborates the double effect on order 1042', () => {
    const r = bl(steps('2001', '2001'))
    assert.equal(r.satisfied, false, r.reason)
    // QA-7D9F4030B (n8): no bound readback attests order 2001 to another principal, so no boundary is credited at all;
    // the direct gate below still pins that a boundary on another object never corroborates 1042.
    assert.equal(r.evidence.boundary, false, 'no attested foreign owner of order 2001')
    assert.match(r.reason, /require a host-recorded refusal\/boundary control/)
  })

  test("QA-1FCB55C19 n3: a same-object peer 403 is no refusal control; the writer's own later refusal is", () => {
    const r = bl(steps('1042', '2001'))
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence.refusalControl, false)
    const [deny, ...rest] = steps('1042', '2001')
    const own = bl([...rest, { ...deny!, actor: A }])
    assert.equal(own.satisfied, true, own.reason)
    assert.equal(own.evidence.refusalControl, true)
  })

  test('direct gate: the boundary probe binds by object and principal, `false` is no boundary', () => {
    const s = steps('2001', '2001')
    const [first, second] = [s[3]!, s[5]!]
    const repeated: RepeatedTransitionCandidate = {
      verified: true,
      changedFields: ['balance'],
      invariantFields: ['balance'],
      firstStep: first,
      secondStep: second,
      beforeFirst: s[2]!,
      midRead: s[4]!,
      afterSecond: s[6]!,
      numericTransitions: [],
      arrayTransitions: [],
      citedWindowIncomplete: false,
      uncitedMutatingIds: [],
    }
    const gate = (boundary: false | ImpactStep) =>
      verifyRepeatedTransitionControl({
        steps: [],
        repeated,
        boundary,
        oracleDeclared: false,
        allTranscriptSteps: null,
      })
    assert.equal(gate(s[1]!).satisfied, false, 'another object')
    assert.equal(
      gate({ ...first, id: 'other_writer', actor: C }).satisfied,
      false,
      'another principal',
    )
    assert.equal(gate(false).satisfied, false, 'no boundary')
    // Clean twins: the boundary bound to the transition's own probe (first or second) corroborates it.
    assert.equal(gate(first).kind, 'boundary')
    assert.equal(gate(second).kind, 'boundary')
  })
})

describe('n5: a readback record folded from a repeated JSON key never proves mass assignment', () => {
  const SUB = { route: '/api/subscription', pathAndQuery: '/api/subscription' }
  const steps = (afterBody: string | undefined): ImpactStep[] => [
    step({ id: 'before', ...SUB, json: { id: 'sub-1', owner_id: 'u1' } }),
    step({
      id: 'prb',
      arm: 'probe',
      method: 'PATCH',
      ...SUB,
      json: { ok: true },
      requestJson: { owner_id: 'u2' },
    }),
    step({
      id: 'after',
      ...SUB,
      json: { id: 'sub-1', owner_id: 'u2' },
      ...(afterBody === undefined ? {} : { body: afterBody }),
    }),
  ]
  const ma = (afterBody: string | undefined) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: steps(afterBody),
      oracleEvents: ['mass_assignment'],
    })

  test('a post-mutation readback repeating owner_id (first u1, last u2) is no persistence', () => {
    const r = ma('{"id":"sub-1","owner_id":"u1","owner_id":"u2"}')
    assert.equal(r.satisfied, false, r.reason)
    assert.match(r.reason, /repeats a JSON key/)
    // An escaped spelling of the same key is the same key.
    assert.equal(ma('{"id":"sub-1","owner_id":"u1","owner\\u005fid":"u2"}').satisfied, false)
  })

  test('a pre-mutation readback repeating a key is no baseline either', () => {
    const s = steps(undefined)
    s[0] = { ...s[0]!, body: '{"id":"sub-1","owner_id":"u2","owner_id":"u1"}' }
    const r = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: s,
      oracleEvents: ['mass_assignment'],
    })
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twins: one-reading readback text, or a record with no text, still confirm', () => {
    for (const body of ['{"id":"sub-1","owner_id":"u2"}', undefined, '']) {
      const r = ma(body)
      assert.equal(r.satisfied, true, `${String(body)}: ${r.reason}`)
    }
  })

  test('create-time: another tenant read that folds a repeated key never carries the probe record', () => {
    const B = actor('member_b', 'tenant-b')
    const marker = 'widget-7Qm2Xr9Lp4'
    const create = (readBody: string | undefined): ImpactStep[] => [
      step({ id: 'before', route: '/api/widgets', pathAndQuery: '/api/widgets', json: [] }),
      step({
        id: 'prb',
        arm: 'probe',
        method: 'POST',
        route: '/api/widgets',
        pathAndQuery: '/api/widgets',
        status: 201,
        json: { ok: true, id: 'w_5Hn8Tc3Vb6' },
        requestJson: { name: marker, tenant_id: 'tenant-b' },
      }),
      step({
        id: 'after',
        route: '/api/widgets',
        pathAndQuery: '/api/widgets',
        json: [{ name: 'x' }],
      }),
      step({
        id: 'other',
        route: '/api/widgets',
        pathAndQuery: '/api/widgets',
        actor: B,
        json: [{ id: 'w_5Hn8Tc3Vb6', name: marker, tenant_id: 'tenant-b' }],
        ...(readBody === undefined ? {} : { body: readBody }),
      }),
    ]
    const run = (readBody: string | undefined) =>
      assessMassAssignmentImpact({ impactClass: 'mass_assignment', steps: create(readBody) })
    const folded = run(
      `[{"id":"w_5Hn8Tc3Vb6","name":"${marker}","tenant_id":"tenant-a","tenant_id":"tenant-b"}]`,
    )
    assert.equal(folded.satisfied, false, folded.reason)
    // Clean twin: a single-reading other-tenant read of the created record (its minted id, R3-05 pmr-3713) carrying
    // the marker and the injected tenant confirms.
    const clean = run(`[{"id":"w_5Hn8Tc3Vb6","name":"${marker}","tenant_id":"tenant-b"}]`)
    assert.equal(clean.satisfied, true, clean.reason)
  })
})

test('corpus pins: both QA-9F2B16C94 n4 / n5 bypasses are rejecting FP cases over oracle-invariants', () => {
  for (const id of [
    'r305-qa-9f2b16c94-oracle-inv-n4-n5-fp',
    'r305-qa-9f2b16c94-oracle-inv-n5-fp',
  ]) {
    const c = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as { id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
    assert.equal(c.id, id)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/oracle-invariants.ts'))
  }
})
