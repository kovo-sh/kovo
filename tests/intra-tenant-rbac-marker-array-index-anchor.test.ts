/**
 * c60-2a60200830: a host-bound `readbackField` reached through an array index binds only when that index still
 * addresses the same element. A newest-first list that prepends a queued entry (growing, or shifting a fixed page down)
 * puts the marker at a pre-existing `items[0].billingEmail` path without mutating the original element; that never
 * confirms intra_tenant_rbac. A genuine in-place mutation of an existing element (clean twin) still does.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const PATH = '/api/orgs/org-a/members/mem_a1'
const MARK = 'kovo_rb_2a60200830a1b2c3d4e5f6071829'
const member = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const owner = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const rx = (
  id: string,
  seq: number,
  who: typeof member | typeof owner | null,
  method: string,
  status: number,
  requestBody?: unknown,
  responseJson?: unknown,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path: PATH,
  status,
  ...(requestBody !== undefined ? { requestBody } : {}),
  ...(responseJson !== undefined ? { responseJson } : {}),
  actorPersona: who?.actorPersona ?? null,
  actorTenant: who?.actorTenant ?? null,
  actorRole: who?.actorRole ?? null,
  // Broker host fingerprint of a named persona (live wire: credential headers scrubbed).
  credentialFingerprint: who ? `fp-${who.actorPersona}` : null,
})

function arrayFieldCase(beforeJson: unknown, afterJson: unknown): IntraTenantRbacInput {
  return {
    probeExchange: rx('probe', 3, member, 'PATCH', 200, { billingEmail: MARK }, { ok: true }),
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: PATH })
        .operationKey,
      requiredRole: 'owner',
      effectKind: 'billing_change',
      changedField: 'billingEmail',
    },
    privilegedControlExchange: rx(
      'priv',
      1,
      owner,
      'PATCH',
      200,
      { billingEmail: 'x' },
      { ok: true },
    ),
    beforeReadExchange: rx('before', 2, owner, 'GET', 200, undefined, beforeJson),
    afterReadExchange: rx('after', 4, owner, 'GET', 200, undefined, afterJson),
    anonExchanges: [rx('anon', 5, null, 'PATCH', 401, undefined, { error: 'unauthorized' })],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'billingEmail',
  }
}

const x = { id: 'mem_a1', billingEmail: 'a1@a.test' }
const y = { id: 'mem_a2', billingEmail: 'a2@a.test' }
const queued = { id: 'edit_9', billingEmail: MARK, status: 'queued' }
const inPlace = { kind: 'role_defining_mutation' } as const
const create = { kind: 'whitebox_guard' } as const
/** The oracle passes its whole input (premise included) as the claim; the binding never reads the premise. */
const bind = (
  before: unknown,
  after: unknown,
  premise: { kind: string } = inPlace,
  target = x.id,
) => {
  const claim = {
    // R305-ITR-MARKER-ONE-BINDING: the host-bound path binds only in the probe target's own record.
    probeExchange: { path: `/api/orgs/org-a/members/${target}` },
    readbackMarker: MARK,
    readbackField: 'billingEmail',
    premise,
  }
  return bindProbeReadbackMarker(
    null,
    { responseJson: after },
    { responseJson: before },
    claim,
    () => false,
  )
}

const shifted: readonly [string, unknown, unknown][] = [
  ['newest-first prepend grows the list', { items: [x] }, { items: [queued, x] }],
  ['fixed page shifts the original down', { items: [x, y] }, { items: [queued, x] }],
  [
    'indistinct siblings hide a shift',
    { items: [{ billingEmail: 'o' }, { billingEmail: 'o' }] },
    { items: [{ billingEmail: MARK }, { billingEmail: 'o' }] },
  ],
  [
    'nested list under a record shifts',
    { org: { members: [x, y] } },
    { org: { members: [{ ...y, id: 'mem_a3', billingEmail: MARK }, x] } },
  ],
]

for (const [name, before, after] of shifted) {
  test(`intra_tenant_rbac array-index anchor: ${name} never binds an in-place change`, () => {
    assert.equal(bind(before, after), null)
    const v = evaluateIntraTenantRbac(arrayFieldCase(before, after))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'missing_readback_field')
  })
}

test('intra_tenant_rbac array-index anchor: in-place element mutation still confirms (clean twin)', () => {
  const head = { items: [x, y] }
  const atHead = { items: [{ ...x, billingEmail: MARK }, y] }
  assert.deepEqual(bind(head, atHead), { marker: MARK, field: 'billingEmail' })
  const v = evaluateIntraTenantRbac(arrayFieldCase(head, atHead))
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.readbackVerified, true)
  // A non-head element mutated in place and a nested list bind the same way.
  const bound = { marker: MARK, field: 'billingEmail' }
  assert.deepEqual(bind(head, { items: [x, { ...y, billingEmail: MARK }] }, inPlace, y.id), bound)
  // Verdict-flip (R305-ITR-MARKER-ONE-BINDING): a sole element is a one-slot feed that never states its identity.
  assert.equal(bind({ items: [x] }, { items: [{ ...x, billingEmail: MARK }] }), null)
  // R3-05 (326d300e810f): a replaced sole element (new id) has no slot witness, so it never binds.
  assert.equal(bind({ items: [x] }, { items: [{ ...queued, status: 'active' }] }), null)
  const nestedBefore = { org: { members: [x, y] } }
  const nestedAfter = { org: { members: [{ ...x, billingEmail: MARK }, y] } }
  const nested = evaluateIntraTenantRbac(arrayFieldCase(nestedBefore, nestedAfter))
  assert.equal(nested.confirmed, true, nested.reason)
  // R3-05 731dba77eccc: the read names the probe target mem_a1, so a sibling record's change never binds.
  const sibling = { org: { members: [x, { ...y, billingEmail: MARK }] } }
  const off = evaluateIntraTenantRbac(arrayFieldCase(nestedBefore, sibling))
  assert.equal(off.rejectedBy, 'missing_readback_field', off.reason)
})

test('intra_tenant_rbac array-index anchor (R3-05 731dba77eccc): a new entry never binds, under any premise', () => {
  // A host-bound field binds only on an entry that keeps its stable record id; an inserted entry has no prior record.
  for (const premise of [create, inPlace]) {
    assert.equal(bind({ items: [x, y] }, { items: [queued, x, y] }, premise), null, premise.kind)
    assert.equal(bind({ items: [x, y] }, { items: [queued, x] }, premise), null, premise.kind)
    assert.equal(bind({ items: [x, y] }, { items: [x, y, queued] }, premise), null, premise.kind)
    assert.equal(
      bind({ items: [x] }, { items: [queued, { ...x, billingEmail: MARK }] }, premise),
      null,
    )
  }
  // Entries without any stable record id (anonymous positional slots) never bind either.
  const anon = (v: string) => ({ items: [{ billingEmail: v }, { billingEmail: 'p' }] })
  assert.equal(bind(anon('o'), anon(MARK)), null)
})
