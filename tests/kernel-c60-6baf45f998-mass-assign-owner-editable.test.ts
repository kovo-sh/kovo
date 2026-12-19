// @kernel @fixes C60-6BAF45F998-MASS-ASSIGN-OWNER-EDITABLE
/**
 * QA 658c20706 n7 + pmr-96c71a6131ef: a protected leaf the caller writes and the same reader reads back proves only that
 * the operation accepts the field, never that the caller may not set it. No field-name wordlist decides it (the
 * `isOwnerEditableField` list is deleted): every persisted protected leaf, `email` and `is_admin` alike, needs a
 * host-attested invariant/privilege event (or the create-time foreign-scope differential) before it is CWE-915.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as invariants from '../src/server/oracle-invariants.ts'
import {
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const ME: ActorIdentity = {
  handle: 'member_b',
  role: 'member',
  tenant: 'org-b',
  auth: 'bearer',
  sameSite: null,
}
const PATH = '/api/users/u_7Kp2Lm9Qx4Rt'
const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  json: unknown,
  req?: unknown,
  path = PATH,
  status = 200,
): ImpactStep => ({
  id,
  arm,
  method,
  status,
  actor: ME,
  route: path,
  pathAndQuery: path,
  json,
  body: JSON.stringify(json),
  ...(req === undefined ? {} : { requestJson: req }),
})
type Input = Parameters<typeof assessMassAssignmentImpact>[0]
const selfWrite = (field: string, before: unknown, after: unknown): ImpactStep[] => [
  step('before', 'control', 'GET', { id: 'u_7Kp2Lm9Qx4Rt', [field]: before }),
  step('prb', 'probe', 'PATCH', { ok: true }, { [field]: after }),
  step('after', 'control', 'GET', { id: 'u_7Kp2Lm9Qx4Rt', [field]: after }),
]
const assess = (field: string, before: unknown, after: unknown, oracleEvents?: string[]) =>
  assessMassAssignmentImpact({
    impactClass: 'mass_assignment',
    steps: selfWrite(field, before, after),
    ...(oracleEvents ? { oracleEvents } : {}),
  } as Input)

const LEAVES = [
  ['email', 'a@example.test', 'b@example.test'],
  ['user_email', 'a@example.test', 'b@example.test'],
  ['password', 'old-secret-1', 'new-secret-2'],
  ['visibility', 'private', 'public'],
  ['is_private', false, true],
  ['shared', false, true],
  ['scope', 'read', 'write'],
  ['api_scope', 'read', 'admin'],
  ['is_admin', false, true],
  ['role', 'member', 'owner'],
  ['owner_id', 'u_1', 'u_2'],
] as const

describe('pmr-96c71a6131ef: a persisted self-write never confirms mass assignment without a differential', () => {
  test('the isOwnerEditableField wordlist is deleted', () => {
    assert.equal('isOwnerEditableField' in invariants, false)
  })

  for (const [field, b, a] of LEAVES)
    test(`${field}: self-write readback with no differential rejects (no field name decides)`, () => {
      const r = assess(field, b, a)
      assert.equal(r.satisfied, false, r.reason)
      assert.deepEqual(r.evidence.protectedFields, [field])
    })

  test('R3-05 review: a contact leaf plus a caller-chosen money leaf still rejects', () => {
    const r = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: [
        step('before', 'control', 'GET', {
          id: 'u_7Kp2Lm9Qx4Rt',
          email: 'a@example.test',
          tip_amount: '100',
        }),
        step(
          'prb',
          'probe',
          'PATCH',
          { ok: true },
          { email: 'b@example.test', tip_amount: '2500' },
        ),
        step('after', 'control', 'GET', {
          id: 'u_7Kp2Lm9Qx4Rt',
          email: 'b@example.test',
          tip_amount: '2500',
        }),
      ],
    } as Input)
    assert.deepEqual(r.evidence.protectedFields, ['email', 'tip_amount'])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a bare 403 -> 200 capability bracket around the write is no restriction proof (retired capability_unlock)', () => {
    // A JIT / PIM self-activation is a legitimate grant: the writer gaining a capability never proves the field it
    // wrote was beyond its authority, so the bracket alone (no host event) still rejects.
    const AUDIT = '/api/admin/audit-log'
    const run = (oracleEvents: string[]) =>
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        oracleEvents,
        steps: [
          step('denied', 'control', 'GET', { error: 'forbidden' }, undefined, AUDIT, 403),
          ...selfWrite('scope', 'read', 'admin'),
          step('granted', 'control', 'GET', { entries: [] }, undefined, AUDIT, 200),
        ],
      } as Input)
    const r = run([])
    assert.equal(r.satisfied, false, r.reason)
    assert.match(r.reason, /no host-attested/)
    // Same chain reaches the differential gate: a host-attested event on it confirms.
    assert.equal(run(['privilege_escalation']).satisfied, true)
  })

  for (const event of ['privilege_escalation', 'mass_assignment', 'invariant_violation'])
    for (const [field, b, a] of [
      ['scope', 'read', 'write'],
      ['api_scope', 'read', 'admin'],
      ['is_admin', false, true],
    ] as const)
      test(`vulnerable twin: ${field} with a host-attested ${event} event confirms (Critical recall restored)`, () => {
        const r = assess(field, b, a, [event])
        assert.equal(r.satisfied, true, r.reason)
        assert.deepEqual(r.evidence.protectedFields, [field])
      })

  test('a worker-only or unrelated event never stands in for the differential', () => {
    for (const events of [['csrf_state_change'], ['state_delta'], ['cross_tenant_read']])
      assert.equal(assess('scope', 'read', 'write', events).satisfied, false)
  })
})
