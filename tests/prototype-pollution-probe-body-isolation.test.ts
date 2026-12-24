/**
 * BH41: `authority_twin_mass_assign` prototype-pollution probe-body isolation (@kernel). The pollution canary must
 * occur in the probe body only at the polluting write path; a probe that also writes it to the plain read field is an
 * ordinary field write, so a clean app that just stores that field must never confirm prototype pollution.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateAuthorityTwinMassAssign,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const CANARY = 'kovo-pp-canary-5d81f0a3c6'
const ORIGIN = 'https://app.example.test'
const who = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
const arm = (exchangeId: string, seq: number, method: string, extra: Record<string, unknown>) => ({
  exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/v1/profile',
  status: 200,
  requestHeaders: {},
  ...who,
  ...extra,
})

function ppInput(probeBody: string): AuthorityTwinMassAssignInput {
  return {
    vulnClass: 'prototype_pollution',
    restrictedWritePath: ['__proto__', 'nickname'],
    restrictedReadPath: ['nickname'],
    attackerValue: CANARY,
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    beforeReadback: arm('pp-before', 1, 'GET', { responseJson: { theme: 'light' } }),
    benignControlWrite: arm('pp-benign', 2, 'PATCH', {
      requestJson: { theme: 'dark' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('pp-twin', 3, 'GET', { responseJson: { theme: 'dark' } }),
    probeWrite: arm('pp-probe', 4, 'PATCH', {
      requestJson: JSON.parse(probeBody),
      responseJson: { ok: true },
    }),
    transcript: [],
    afterReadback: arm('pp-after', 5, 'GET', {
      responseJson: { theme: 'dark', nickname: CANARY },
    }),
  } as AuthorityTwinMassAssignInput
}

describe('prototype-pollution probe body isolation (@kernel)', () => {
  it('rejects a probe that also writes the canary to the plain read field', () => {
    const v = evaluateAuthorityTwinMassAssign(
      ppInput(`{"__proto__":{"nickname":"${CANARY}"},"nickname":"${CANARY}"}`),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_probe_canary_not_isolated')
  })

  it('rejects a probe that carries the canary in a nested-encoded string or another leaf', () => {
    const nested = JSON.stringify(JSON.stringify({ nickname: CANARY }))
    for (const body of [
      `{"__proto__":{"nickname":"${CANARY}"},"payload":${nested}}`,
      `{"__proto__":{"nickname":"${CANARY}"},"profile":{"alias":"${CANARY}"}}`,
    ]) {
      const v = evaluateAuthorityTwinMassAssign(ppInput(body))
      assert.equal(v.rejectedBy, 'authority_twin_mass_assign_probe_canary_not_isolated', body)
    }
  })

  it('clean twin: the canary only under the prototype segment still confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(ppInput(`{"__proto__":{"nickname":"${CANARY}"}}`))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('a probe without the canary at the polluting path still rejects as missing', () => {
    const v = evaluateAuthorityTwinMassAssign(ppInput(`{"nickname":"${CANARY}"}`))
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_probe_missing_restricted_field')
  })
})
