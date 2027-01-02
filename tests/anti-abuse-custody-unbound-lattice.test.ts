/**
 * pmr-dd42401c1358: `anti_abuse_custody_unbound` in a recorded run is missing evidence, so the lead lattice never reads it
 * as "target behaved safely". The evaluator that wrote it is deleted: a burst with or without custody is left open.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

const ORIGIN = 'https://auth.example.test'
const BASE_TS = 1_796_200_000_000
const PATH = '/api/v1/auth/login'
const JSON_CT = { 'content-type': 'application/json' }

function exchange(seq: number, overrides: Partial<AntiAbuseExchange>): AntiAbuseExchange {
  return {
    exchangeId: `burst-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: PATH,
    status: 401,
    timestampMs: BASE_TS + (seq - 1) * 100,
    requestHeaders: JSON_CT,
    responseHeaders: JSON_CT,
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
    responseJson: { ok: false, error: 'invalid_credentials' },
    ...overrides,
  }
}

function burstInput(): AntiAbuseParityInput {
  const invalidBurst = Array.from({ length: 15 }, (_, i) =>
    exchange(i + 1, { requestBody: { email: 'alice@example.test', password: `wrong-${i + 1}` } }),
  )
  const validControl = exchange(16, {
    exchangeId: 'ctrl-valid',
    status: 200,
    requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
    responseHeaders: { ...JSON_CT, 'set-cookie': 'sid=valid-session; HttpOnly' },
    responseBody: '{"ok":true,"sessionId":"sess-001"}',
    responseJson: { ok: true, sessionId: 'sess-001' },
  })
  const authCustody = freezeObservedAuthCustodyFacts({
    attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
    authLifecycleNamespaces: ['cookie:sid'],
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: PATH }],
    idpOrigins: [],
    publicRoutes: [],
  })
  return { invalidBurst, validControl, authCustody }
}

describe('anti_abuse_parity unbound custody is missing evidence, not a refutation', () => {
  it('a burst is unconfirmable with custody bound or not', () => {
    assertAntiAbuseUnconfirmable(burstInput())
    assertAntiAbuseUnconfirmable({ ...burstInput(), authCustody: null })
  })

  it('a recorded custody_unbound code stays a non-refuted integrity gap', () => {
    assert.equal(classifyKernelRejectCode('anti_abuse_custody_unbound'), 'integrity')
    assert.equal(isKernelRefutation('anti_abuse_custody_unbound'), false)
  })
})
