/**
 * c60-c787fe2744: a host-bound `readbackField` binds the marker only where it overwrote that field's own state. A
 * member's owner-only PATCH held as a queued edit (`pending_edits[0].billingEmail` carries the marker while the record's
 * own `billingEmail` is unchanged) never confirms intra_tenant_rbac; the applied landing (clean twin) still does.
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
const MARK = 'kovo_rb_c787fe2744a1b2c3d4e5f6071829'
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

const base = { id: 'mem_a1', role: 'member', billingEmail: 'b@a.test' }

function hostFieldCase(beforeJson: unknown, afterJson: unknown): IntraTenantRbacInput {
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

const queued = {
  before: { ...base, pending_edits: [] },
  after: { ...base, pending_edits: [{ billingEmail: MARK, status: 'queued' }] },
}

test('intra_tenant_rbac host-bound readbackField: queued edit in a nested shadow never confirms', () => {
  const v = evaluateIntraTenantRbac(hostFieldCase(queued.before, queued.after))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'missing_readback_field')
  // Nested shadow object created by the probe (no pre-existing string at that path) fails closed too.
  const obj = evaluateIntraTenantRbac(
    hostFieldCase({ ...base, pending: null }, { ...base, pending: { billingEmail: MARK } }),
  )
  assert.equal(obj.confirmed, false, obj.reason)
  assert.equal(obj.rejectedBy, 'missing_readback_field')
  const mb = bindProbeReadbackMarker(
    null,
    { responseJson: queued.after },
    { responseJson: queued.before },
    { probeExchange: { path: PATH }, readbackMarker: MARK, readbackField: 'billingEmail' },
    () => false,
  )
  assert.equal(mb, null)
})

test('intra_tenant_rbac host-bound readbackField: clean twin applied landing confirms', () => {
  const applied = evaluateIntraTenantRbac(
    hostFieldCase(
      { ...base, pending_edits: [] },
      { ...base, billingEmail: MARK, pending_edits: [] },
    ),
  )
  assert.equal(applied.confirmed, true, applied.reason)
  assert.equal(applied.evidence.readbackVerified, true)
  // R3-05 731dba77eccc: an audit echo of the same write is a second marker slot under the key (a collision), so even
  // the applied landing fails closed rather than guessing which location is the record's own state.
  const echoed = evaluateIntraTenantRbac(
    hostFieldCase(
      { ...base, history: [] },
      { ...base, billingEmail: MARK, history: [{ billingEmail: MARK }] },
    ),
  )
  assert.equal(echoed.rejectedBy, 'missing_readback_field', echoed.reason)
  const mb = bindProbeReadbackMarker(
    null,
    { responseJson: { ...base, billingEmail: MARK } },
    { responseJson: base },
    // R305-ITR-MARKER-ONE-BINDING: the host-bound path binds only in the probe target's own record.
    { probeExchange: { path: PATH }, readbackMarker: MARK, readbackField: 'BILLINGEMAIL' },
    () => false,
  )
  assert.deepEqual(mb, { marker: MARK, field: 'BILLINGEMAIL' })
})

test('intra_tenant_rbac host-bound readbackField: an inherited prototype key never anchors a landing', () => {
  const mb = bindProbeReadbackMarker(
    null,
    { responseJson: { ...base, meta: { constructor: MARK } } },
    { responseJson: { ...base, meta: {} } },
    { probeExchange: { path: PATH }, readbackMarker: MARK, readbackField: 'constructor' },
    () => false,
  )
  assert.equal(mb, null)
})
