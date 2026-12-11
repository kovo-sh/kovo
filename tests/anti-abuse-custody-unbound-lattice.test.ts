/**
 * pmr-dd42401c1358: an anti-abuse burst evaluated without host auth custody facts is missing evidence. It must reject
 * with a distinct non-refuted code so the lead lattice never poisons the lead as "target behaved safely".
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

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
  it('confirms the burst when custody is bound (fixture sanity)', () => {
    const verdict = evaluateAntiAbuseParity(burstInput())
    assert.equal(verdict.confirmed, true, verdict.reason)
  })

  it('rejects null custody with a distinct non-refuted code', () => {
    const verdict = evaluateAntiAbuseParity({ ...burstInput(), authCustody: null })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'anti_abuse_custody_unbound')
    assert.deepEqual(verdict.missingEvidence, ['host_auth_custody_facts'])
    assert.equal(classifyKernelRejectCode(verdict.rejectedBy!), 'integrity')
    assert.equal(isKernelRefutation(verdict.rejectedBy!), false)
  })

  it('keeps observed mitigation a refutation even when custody is unbound', () => {
    const base = burstInput()
    const throttledControl = { ...base.validControl!, status: 429 }
    const verdict = evaluateAntiAbuseParity({
      ...base,
      validControl: throttledControl,
      authCustody: null,
    })
    assert.equal(verdict.confirmed, false)
    assert.notEqual(verdict.rejectedBy, 'anti_abuse_custody_unbound')
  })
})
