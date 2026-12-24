/**
 * recall-f8b85e7df6: a step-up wrong-factor twin of a BODYLESS probe (`stepUpFactorTwinOf` stamps the attested factor
 * field, e.g. `/otp`) binds under `factor_added` exactly as the same twin of a `{}` probe does. The control may add
 * only the attested scalar factor leaf: any other key, a nested remnant, a container factor, an array / scalar body, an
 * undeclared or masked body, and a bodyless control beside a bodied probe never bind.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  sameTargetExceptValue,
  type ControlVariation,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const auth = { authorization: `Bearer ${'1'.repeat(64)}` }
const json = { ...auth, 'content-type': 'application/json' }
const form = { ...auth, 'content-type': 'application/x-www-form-urlencoded' }

const req = (requestHeaders: Record<string, string>, body: string): SealedRequestPlanes => ({
  origin: 'http://127.0.0.1:3000',
  method: 'POST',
  pathAndQuery: '/api/account/delete',
  headers: { requestHeaders, attestedAuthHeaders: [] },
  body,
  armIdentity: PRE_W1_ARM_IDENTITY,
})

const factor = (...fields: string[]): ControlVariation => ({
  kind: 'denied_control',
  principal: 'same',
  body: { kind: 'factor_added', fields },
})

describe('step-up factor twin of a bodyless probe (recall-f8b85e7df6)', () => {
  const bodyless = req(auth, '')

  it('binds a control carrying only the attested factor field (TP twin)', () => {
    assert.equal(
      sameTargetExceptValue(bodyless, req(json, '{"otp":"000000"}'), factor('/otp')),
      true,
    )
    assert.equal(sameTargetExceptValue(bodyless, req(json, '{"otp":123456}'), factor('/otp')), true)
    assert.equal(sameTargetExceptValue(bodyless, req(form, 'otp=000000'), factor('/otp')), true)
    // Parity: the same twin of a `{}` probe already binds.
    assert.equal(
      sameTargetExceptValue(req(json, '{}'), req(json, '{"otp":"000000"}'), factor('/otp')),
      true,
    )
  })

  it('never binds a control adding anything beyond the attested scalar factor (clean twins reject)', () => {
    for (const [headers, body] of [
      [json, '{"otp":"000000","account":"acct-b"}'],
      [json, '{"account":"acct-b"}'],
      [json, '{"code":"000000"}'],
      [json, '{"otp":{"code":"000000"}}'],
      [json, '{"mfa":{"otp":"000000"}}'],
      [json, '["000000"]'],
      [json, '"000000"'],
      [json, '{"otp":"000000"'],
      [auth, 'otp=000000'],
      [form, 'otp=000000&account=acct-b'],
      [form, 'code=000000'],
    ] as const)
      assert.equal(sameTargetExceptValue(bodyless, req(headers, body), factor('/otp')), false, body)
    // A nested attested field still leaves its parent container behind, as against a `{}` probe.
    assert.equal(
      sameTargetExceptValue(bodyless, req(json, '{"mfa":{"otp":"1"}}'), factor('/mfa/otp')),
      false,
    )
  })

  it('keeps every other relation strict on a bodyless side', () => {
    const equal: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'equal' },
    }
    assert.equal(sameTargetExceptValue(bodyless, req(json, '{"otp":"000000"}'), equal), false)
    // A bodyless control beside a bodied probe drops the probe's fields: never a factor twin.
    assert.equal(
      sameTargetExceptValue(req(json, '{"otp":"000000"}'), req(auth, ''), factor('/otp')),
      false,
    )
    assert.equal(
      sameTargetExceptValue(req(json, '{"account":"a"}'), req(auth, ''), factor('/otp')),
      false,
    )
  })
})
