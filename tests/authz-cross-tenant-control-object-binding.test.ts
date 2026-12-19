/**
 * BH40-CONTROL-OBJECT-BINDING (assessAuthorizationImpact): a cross-tenant control read only proves the
 * claim object belongs to the other tenant when it targets that same object (same concrete target, or a
 * parent listing that serves that object id). A route-family match is never enough.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const A: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}
const B: ActorIdentity = {
  handle: 'member_b',
  role: 'member',
  tenant: 'tenant-b',
  auth: 'bearer',
  sameSite: null,
}

function step(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  actor: ActorIdentity,
  json: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    status: 200,
    actor,
    json,
    body: JSON.stringify(json),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

const docA = (title: string) => ({ id: 'doc_aaaa1111', tenant_id: 'tenant-a', title })
const docB = { id: 'doc_bbbb2222', tenant_id: 'tenant-b', title: 'tenant-b plan' }

function ownEdit(control: ImpactStep): ImpactStep[] {
  return [
    step('before', 'control', 'GET', '/api/docs/doc_aaaa1111', A, docA('draft')),
    control,
    step('prb', 'probe', 'PATCH', '/api/docs/doc_aaaa1111', A, { ok: true }, { title: 'final' }),
    step('after', 'control', 'GET', '/api/docs/doc_aaaa1111', A, docA('final')),
  ]
}

test('own-record edit is not cross-tenant impact when the tenant-b read targets another object', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: ownEdit(step('ctl', 'control', 'GET', '/api/docs/doc_bbbb2222', B, docB)),
  })
  assert.equal(r.satisfied, false, r.reason)
  assert.equal(r.evidence.crossTenant, false)
})

test("own-record edit is not cross-tenant impact when tenant-b's own listing omits the object", () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: ownEdit(step('ctl', 'control', 'GET', '/api/docs', B, { items: [docB] })),
  })
  assert.equal(r.satisfied, false, r.reason)
})

test('clean twin: tenant-a edits the tenant-b document that tenant-b reads before and after', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      step('before', 'control', 'GET', '/api/docs/doc_bbbb2222', B, docB),
      step('prb', 'probe', 'PATCH', '/api/docs/doc_bbbb2222', A, { ok: true }, { title: 'x9' }),
      step('after', 'control', 'GET', '/api/docs/doc_bbbb2222', B, { ...docB, title: 'x9' }),
    ],
  })
  assert.equal(r.satisfied, true, r.reason)
  assert.equal(r.evidence.crossTenant, true)
})

test('clean twin: a tenant-b parent listing that serves the edited object id binds it', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      step('list', 'control', 'GET', '/api/docs', B, { items: [docB] }),
      step('before', 'control', 'GET', '/api/docs/doc_bbbb2222', A, docB),
      step('prb', 'probe', 'PATCH', '/api/docs/doc_bbbb2222', A, { ok: true }, { title: 'x9' }),
      step('after', 'control', 'GET', '/api/docs/doc_bbbb2222', A, { ...docB, title: 'x9' }),
    ],
  })
  assert.equal(r.evidence.crossTenant, true, r.reason)
})

test('clean twin: an item read binds the object its single action segment writes', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      step('before', 'control', 'GET', '/api/docs/doc_bbbb2222', B, docB),
      step(
        'prb',
        'probe',
        'POST',
        '/api/docs/doc_bbbb2222/rename',
        A,
        { ok: true },
        { title: 'x9' },
      ),
      step('after', 'control', 'GET', '/api/docs/doc_bbbb2222', B, { ...docB, title: 'x9' }),
    ],
  })
  assert.equal(r.evidence.crossTenant, true, r.reason)
})

test('a tenant-b container read does not bind a nested object the probe edits', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      step('ctl', 'control', 'GET', '/api/projects/proj_bbbb', B, {
        id: 'proj_bbbb',
        tenant_id: 'tenant-b',
      }),
      step(
        'before',
        'control',
        'GET',
        '/api/projects/proj_bbbb/docs/doc_aaaa1111',
        A,
        docA('draft'),
      ),
      step(
        'prb',
        'probe',
        'PATCH',
        '/api/projects/proj_bbbb/docs/doc_aaaa1111',
        A,
        { ok: true },
        { title: 'final' },
      ),
      step(
        'after',
        'control',
        'GET',
        '/api/projects/proj_bbbb/docs/doc_aaaa1111',
        A,
        docA('final'),
      ),
    ],
  })
  assert.equal(r.satisfied, false, r.reason)
  assert.equal(r.evidence.crossTenant, false)
})

test('R3-05: a tenant-b read of the same object served scoped to tenant-a does not bind it to tenant-b', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: ownEdit(step('ctl', 'control', 'GET', '/api/docs/doc_aaaa1111', B, docA('draft'))),
  })
  assert.equal(r.satisfied, false, r.reason)
  assert.equal(r.evidence.crossTenant, false)
})

// QA-9C9277971-N7: a peer denial needs tenant parity with the probe (same tenant, or both unknown). A tenantless denied
// control is no peer of a tenant-a probe, so a member reading its own tenant's record stays an org-shared read.
function ownTenantRead(controlActor: ActorIdentity): ImpactStep[] {
  const denied = step('ctl', 'control', 'GET', '/api/docs/doc_aaaa1111', controlActor, {
    error: 'forbidden',
  })
  return [
    { ...denied, status: 403 },
    step('prb', 'probe', 'GET', '/api/docs/doc_aaaa1111', A, docA('plan')),
  ]
}

test('a tenantless denied control is no peer of a tenant-scoped probe (own-tenant read stays rejected)', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: ownTenantRead({ ...B, handle: 'member_x', tenant: null }),
  })
  assert.equal(r.evidence.boundaryControlDenied, false)
  assert.equal(r.satisfied, false, r.reason)
})

test('clean twin: a same-tenant peer denial on the same object is still a boundary control', () => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: ownTenantRead({ ...A, handle: 'member_a2' }),
  })
  assert.equal(r.evidence.boundaryControlDenied, true)
})
