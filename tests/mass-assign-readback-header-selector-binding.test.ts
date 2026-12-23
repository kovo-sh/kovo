/**
 * Proof (P1 candidate, @kernel): `authority_twin_mass_assign` binds its before / clean-twin / after readbacks on
 * origin + path + canonical query + principal only. A request header that selects the read object (an org / tenant
 * selector) can differ on the after-readback, so it reads a different object than the before and twin readbacks did.
 * A server that ignored the restricted field must not confirm. The clean twin (same selector on every readback)
 * keeps confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type AuthorityTwinMassAssignInput,
  evaluateAuthorityTwinMassAssign,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'https://app.example.test'
const who = { principalId: 'writer-w', credentialFingerprint: 'fp-writer-w' }
const arm = (exchangeId: string, seq: number, method: string, extra: Record<string, unknown>) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/me',
  status: 200,
  ...who,
  ...extra,
})

function input(afterOrg: string): AuthorityTwinMassAssignInput {
  const org = (id: string) => ({ requestHeaders: { 'x-org-id': id } })
  return {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: ['role'],
    attackerValue: 'admin',
    benignFieldPath: ['bio'],
    benignValue: 'hello',
    beforeReadback: arm('before', 1, 'GET', {
      ...org('org-a'),
      responseJson: { bio: 'old', role: 'member' },
    }),
    benignControlWrite: arm('benign', 2, 'PATCH', {
      ...org('org-a'),
      requestJson: { bio: 'hello' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('twin', 3, 'GET', {
      ...org('org-a'),
      responseJson: { bio: 'hello', role: 'member' },
    }),
    probeWrite: arm('probe', 4, 'PATCH', {
      ...org('org-a'),
      requestJson: { role: 'admin' },
      responseJson: { ok: true },
    }),
    // org-b: the writer is legitimately admin there; the server ignored `role` on the probe.
    afterReadback: arm('after', 5, 'GET', {
      ...org(afterOrg),
      responseJson: { bio: 'hello', role: 'admin' },
    }),
    transcript: [],
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'writer-w',
      privilege: 'low_priv',
    },
    restrictedFieldPremise: readOnlyPremises('PATCH', '/api/me', ['role'])[0],
  } as unknown as AuthorityTwinMassAssignInput
}

describe('mass-assign readback header-selector binding (@kernel)', () => {
  it('an after-readback selecting a different object by header does not confirm', () => {
    const v = evaluateAuthorityTwinMassAssign(input('org-b'))
    assert.equal(v.confirmed, false, `confirmed via a header-selected object: ${v.reason}`)
  })

  it('clean twin: the same selector header on every readback still confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(input('org-a'))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})
