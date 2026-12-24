/**
 * BH41: protocol-state readbacks bind to the full read target, path plus canonical query (@kernel). Before, clean-twin
 * and after readbacks that read different objects through the query (`?id=`) must never form a readback group, while
 * the same query with reordered keys still does.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateAuthorityTwinMassAssign,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
const who = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
const arm = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  extra: Record<string, unknown>,
) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  armIdentity: PRE_W1_ARM_IDENTITY,
  method,
  pathAndQuery,
  status: 200,
  ...who,
  requestHeaders: {},
  ...extra,
})

function massInput(beforeQ: string, twinQ: string, afterQ: string): AuthorityTwinMassAssignInput {
  const write = '/api/v1/users/u-7'
  return {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: ['role'],
    attackerValue: 'admin',
    benignFieldPath: ['name'],
    benignValue: 'Mallory B',
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'mallory',
      privilege: 'low_priv',
      tenant: 'tenant-a',
    },
    restrictedFieldPremise: {
      kind: 'schema_read_only',
      hostVerified: hostVerifiedPremiseForTest(),
      target: { method: 'PATCH', pathTemplate: '/api/v1/users/{userId}' },
      fieldPath: ['role'],
      declaration: 'read_only',
      schemaRef: '#/components/schemas/Input',
      file: 'openapi.yaml',
      line: 7,
    },
    beforeReadback: arm('ma-before', 1, 'GET', `/api/v1/users${beforeQ}`, {
      responseJson: { id: 'u-7', name: 'Mallory', role: 'member' },
    }),
    benignControlWrite: arm('ma-benign', 2, 'PATCH', write, {
      requestJson: { name: 'Mallory B' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('ma-twin', 3, 'GET', `/api/v1/users${twinQ}`, {
      responseJson: { id: 'u-7', name: 'Mallory B', role: 'member' },
    }),
    probeWrite: arm('ma-probe', 4, 'PATCH', write, {
      requestJson: { role: 'admin' },
      responseJson: { ok: true },
    }),
    transcript: [],
    afterReadback: arm('ma-after', 5, 'GET', `/api/v1/users${afterQ}`, {
      responseJson: { id: 'u-1', name: 'Mallory B', role: 'admin' },
    }),
  } as AuthorityTwinMassAssignInput
}

describe('protocol-state readback query binding (@kernel)', () => {
  it('rejects an after-readback that reads a different object through the query', () => {
    const v = evaluateAuthorityTwinMassAssign(massInput('?id=u-7', '?id=u-7', '?id=u-1'))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_readback_mismatch')
  })

  it('rejects when the query is present on some readbacks only', () => {
    const v = evaluateAuthorityTwinMassAssign(massInput('', '', '?id=u-1'))
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_readback_mismatch')
  })

  it('clean twin: one canonical query (reordered keys, encoding) across all readbacks confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(
      massInput('?id=u-7&view=full', '?view=full&id=u-7', '?view=full&id=%75-7'),
    )
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('duplicate query keys keep their order', () => {
    const v = evaluateAuthorityTwinMassAssign(
      massInput('?id=u-7&id=u-1', '?id=u-7&id=u-1', '?id=u-1&id=u-7'),
    )
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_readback_mismatch')
  })
})
