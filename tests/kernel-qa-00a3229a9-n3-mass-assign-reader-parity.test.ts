// @kernel @fixes QA-00A3229A9-N3-MASS-ASSIGN-READER-PARITY
/**
 * QA 00a3229a9 n3: the RT-authz #5 review tightening (a before/after readback pair served to DIFFERENT actors differs by
 * projection) was never mirrored into `assessMassAssignmentImpact`, which reads the same `findPersistence` pair.
 *
 * A reader-relative protected field (projected per viewer) that the baseline reader sees as `false` and the after reader
 * sees as `true` matched the value the probe sent, so a server that ignored the field confirmed as mass assignment. A
 * pair read by different actors now never credits a field; the same-reader vulnerable twin still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, role: ActorIdentity['role']): ActorIdentity => ({
  handle,
  role,
  tenant: 'org-b',
  auth: 'bearer',
  sameSite: null,
})
const VIEWER = actor('viewer_b', 'viewer')
const MEMBER = actor('member_b', 'member')
const ADMIN = actor('admin_b', 'admin')
const PATH = '/api/users/u_7Kp2Lm9Qx4Rt'

const step = (
  id: string,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  method: string,
  json: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  status: 200,
  actor: who,
  route: PATH,
  pathAndQuery: PATH,
  json,
  body: JSON.stringify(json),
  ...(requestJson === undefined ? {} : { requestJson }),
})

const assess = (afterReader: ActorIdentity, afterAdmin: boolean) =>
  assessMassAssignmentImpact({
    impactClass: 'mass_assignment',
    oracleEvents: ['mass_assignment'],
    steps: [
      step('before', 'control', VIEWER, 'GET', {
        id: 'u_7Kp2Lm9Qx4Rt',
        name: 'Ana',
        is_admin: false,
      }),
      step('prb', 'probe', MEMBER, 'PATCH', { ok: true }, { name: 'Ana B', is_admin: true }),
      step('after', 'control', afterReader, 'GET', {
        id: 'u_7Kp2Lm9Qx4Rt',
        name: 'Ana B',
        is_admin: afterAdmin,
      }),
    ],
  } as Parameters<typeof assessMassAssignmentImpact>[0])

describe('QA 00a3229a9 n3: mass-assignment readback pair needs reader parity', () => {
  test('a reader-relative field differing only by reader projection never confirms', () => {
    const r = assess(ADMIN, true)
    assert.equal(r.satisfied, false, r.reason)
    assert.deepEqual(r.evidence.protectedFields, [])
  })

  test('vulnerable twin: the same reader sees the protected field flip to the sent value', () => {
    const r = assess(VIEWER, true)
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['is_admin'])
  })

  test('R3-05: cross-tenant cross-reader PATCH never falls through to create-time foreign-scope', () => {
    const otherTenantAdmin: ActorIdentity = {
      handle: 'admin_a',
      role: 'admin',
      tenant: 'org-a',
      auth: 'bearer',
      sameSite: null,
    }
    for (const beforeAdmin of [false, true]) {
      const r = assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        oracleEvents: ['mass_assignment'],
        steps: [
          step('before', 'control', VIEWER, 'GET', {
            id: 'u_7Kp2Lm9Qx4Rt',
            display_name: 'Ana',
            is_admin: beforeAdmin,
          }),
          step(
            'prb',
            'probe',
            MEMBER,
            'PATCH',
            { ok: true },
            { display_name: 'Ana Updated Bio', is_admin: true },
          ),
          step('after', 'control', otherTenantAdmin, 'GET', {
            id: 'u_7Kp2Lm9Qx4Rt',
            display_name: 'Ana Updated Bio',
            is_admin: true,
          }),
        ],
      })
      assert.equal(r.satisfied, false, `beforeAdmin=${String(beforeAdmin)}: ${r.reason}`)
      assert.deepEqual(r.evidence.protectedFields, [])
    }
  })

  test('R3-05: same-reader PATCH with empty persisted never enters create-time foreign-scope via a third read', () => {
    const otherTenantAdmin: ActorIdentity = {
      handle: 'admin_a',
      role: 'admin',
      tenant: 'org-a',
      auth: 'bearer',
      sameSite: null,
    }
    const r = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps: [
        step('before', 'control', MEMBER, 'GET', {
          id: 'u_7Kp2Lm9Qx4Rt',
          display_name: 'Ana',
          is_admin: false,
        }),
        step(
          'prb',
          'probe',
          MEMBER,
          'PATCH',
          { ok: true },
          { note: 'UniqueNoteMarker99', is_admin: true },
        ),
        step('after', 'control', MEMBER, 'GET', {
          id: 'u_7Kp2Lm9Qx4Rt',
          display_name: 'Ana B',
          is_admin: false,
        }),
        step('other', 'control', otherTenantAdmin, 'GET', {
          id: 'u_7Kp2Lm9Qx4Rt',
          note: 'UniqueNoteMarker99',
          is_admin: true,
        }),
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
    assert.deepEqual(r.evidence.protectedFields, [])
  })

  test('R3-05: handle-less readback pair enforces wire credential parity via sameImpactPrincipal', () => {
    const handleless: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const run = (beforeHeaders: Record<string, string>, afterHeaders: Record<string, string>) =>
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        oracleEvents: ['mass_assignment'],
        steps: [
          {
            ...step('before', 'control', handleless, 'GET', {
              id: 'u_7Kp2Lm9Qx4Rt',
              name: 'Ana',
              is_admin: false,
            }),
            requestHeaders: beforeHeaders,
          },
          step('prb', 'probe', MEMBER, 'PATCH', { ok: true }, { name: 'Ana B', is_admin: true }),
          {
            ...step('after', 'control', handleless, 'GET', {
              id: 'u_7Kp2Lm9Qx4Rt',
              name: 'Ana B',
              is_admin: true,
            }),
            requestHeaders: afterHeaders,
          },
        ],
      })
    // Distinct raw bearer tokens -> rejected.
    const diffCred = run(
      { authorization: 'Bearer raw-viewer-tok' },
      { authorization: 'Bearer raw-admin-tok' },
    )
    assert.equal(diffCred.satisfied, false, diffCred.reason)
    // Anonymous before vs raw bearer after -> rejected.
    const anonVsAuth = run({}, { authorization: 'Bearer raw-admin-tok' })
    assert.equal(anonVsAuth.satisfied, false, anonVsAuth.reason)
    // Clean twin: identical raw wire credential -> still confirms.
    const sameCred = run(
      { authorization: 'Bearer raw-viewer-tok' },
      { authorization: 'Bearer raw-viewer-tok' },
    )
    assert.equal(sameCred.satisfied, true, sameCred.reason)
    assert.deepEqual(sameCred.evidence.protectedFields, ['is_admin'])
  })
})
