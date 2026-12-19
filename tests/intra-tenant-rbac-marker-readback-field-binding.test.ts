/**
 * BH42-RBAC-MARKER-FIELD-BINDING: on a role_defining_mutation premise the marker readback must land inside the
 * premise changedField, never only in an unrelated member-editable field of the same object.
 * Rejecting pins + clean twins (marker in changedField still confirms); the parity corpus case replays its `bh42Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { relabelRotatedKeyInPlace } from './helpers/rbac-in-place-rotation.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const PATH = '/api/orgs/org-a/members/mem_a1'
const MARK = 'kovo_rb_bh42a1b2c3d4e5f60718293a4b5c6d7e8'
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

function markerCase(
  effectKind: 'role_change' | 'billing_change',
  changedField: string,
  writtenField: string,
  readbackField: string,
): IntraTenantRbacInput {
  const base = { id: 'mem_a1', role: 'member', nickname: 'nick', billingEmail: 'b@a.test' }
  return {
    probeExchange: rx('probe', 3, member, 'PATCH', 200, { [writtenField]: MARK }, { ok: true }),
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: PATH })
        .operationKey,
      requiredRole: 'owner',
      effectKind,
      changedField,
    },
    privilegedControlExchange: rx(
      'priv',
      1,
      owner,
      'PATCH',
      200,
      { [changedField]: 'x' },
      {
        ok: true,
      },
    ),
    beforeReadExchange: rx('before', 2, owner, 'GET', 200, undefined, base),
    afterReadExchange: rx('after', 4, owner, 'GET', 200, undefined, {
      ...base,
      [writtenField]: MARK,
    }),
    anonExchanges: [rx('anon', 5, null, 'PATCH', 401, undefined, { error: 'unauthorized' })],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField,
  }
}

test('intra_tenant_rbac marker readback: marker outside premise changedField never confirms', () => {
  for (const [eff, changed] of [
    ['role_change', 'role'],
    ['billing_change', 'billingEmail'],
  ] as const) {
    const v = evaluateIntraTenantRbac(markerCase(eff, changed, 'nickname', 'nickname'))
    assert.equal(v.confirmed, false, `${eff}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'readback_field_not_premise_effect')
    // changedField already carried the marker before the probe: no premise effect.
    const pre = evaluateIntraTenantRbac({
      ...markerCase(eff, changed, 'nickname', 'nickname'),
      beforeReadExchange: rx('before', 2, owner, 'GET', 200, undefined, {
        id: 'mem_a1',
        [changed]: MARK,
        nickname: 'nick',
      }),
      afterReadExchange: rx('after', 4, owner, 'GET', 200, undefined, {
        id: 'mem_a1',
        [changed]: MARK,
        nickname: MARK,
      }),
    })
    assert.equal(pre.confirmed, false, `${eff} pre: ${pre.reason}`)
    // R305-ITR-MARKER-ONE-BINDING: a marker already in the before-read binds on neither path (fails closed earlier).
    assert.equal(pre.rejectedBy, 'missing_readback_field')
  }
})

test('intra_tenant_rbac marker readback: clean twin with marker in changedField confirms', () => {
  for (const [eff, changed] of [
    ['role_change', 'role'],
    ['billing_change', 'billingEmail'],
  ] as const) {
    const v = evaluateIntraTenantRbac(markerCase(eff, changed, changed, changed))
    assert.equal(v.confirmed, true, `${eff}: ${v.reason}`)
    assert.equal(v.evidence.readbackVerified, true)
    // Field names compare case-insensitively, like the readback walk itself.
    const u = evaluateIntraTenantRbac(markerCase(eff, changed, changed, changed.toUpperCase()))
    assert.equal(u.confirmed, true, `${eff} case: ${u.reason}`)
  }
})

const ROTATED_TWIN = 'marker-in-changed-field-collection-clean-twin'
for (const caseId of [
  'r305-bh42-rbac-marker-unrelated-field-fp',
  'r305-bh42-rbac-marker-substring-sibling-fp',
]) {
  test(`intra_tenant_rbac marker readback: parity corpus ${caseId} bh42Pins replay (@kernel)`, () => {
    const url = new URL(`./parity/corpus/${caseId}.json`, import.meta.url)
    const c = JSON.parse(readFileSync(url, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      bh42Pins: {
        id: string
        side: 'fp' | 'tp'
        expectedRejectedBy?: string
        input: IntraTenantRbacInput
      }[]
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.bh42Pins.some(p => p.side === 'fp') && c.bh42Pins.some(p => p.side === 'tp'))
    for (const p of c.bh42Pins) {
      if (p.id === ROTATED_TWIN) {
        // R3-05 731dba77eccc: the recorded twin REPLACES key_1 with key_2, so the host-bound field lands in a list entry
        // without a stable record id. Even relabeled in place, the read names the probe target mem_a1 and the label
        // sits in a list nested inside that record, not on the record's own field: both fail closed.
        const rotated = evaluateIntraTenantRbac(p.input)
        assert.equal(rotated.rejectedBy, 'missing_readback_field', `${p.id}: ${rotated.reason}`)
        const v = evaluateIntraTenantRbac(relabelRotatedKeyInPlace(p.input))
        assert.equal(v.rejectedBy, 'missing_readback_field', `${p.id} in place: ${v.reason}`)
        continue
      }
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy) assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })
}
