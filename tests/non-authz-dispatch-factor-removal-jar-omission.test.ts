/**
 * pmr-5c4498655443: `factorRemovalJarCustodyRequest` has no wrong-factor twin, so the `stepUpFactor: 'omitted'` tag on
 * the probe and guardedFactorless arms must come from the recorded wire, never from the script's role tag. A clean app
 * that demands a valid factor (e.g. a recovery code) to disable the login factor accepts a probe that presents one; the
 * host must refuse to stamp that probe factorless, so nothing reaches the kernel (no `'Factor-less call removed the
 * login factor'` false positive). Unit level over the host shaper: < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { factorRemovalJarCustodyRequest } from '../src/server/verify/inline/non-authz-dispatch.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const DISABLE = '/api/v1/account/mfa/disable'

const fact = (
  seq: number,
  method: string,
  pathAndQuery: string,
  actor: string | null,
  status: number,
  body: string | null,
  extraHeaders: Readonly<Record<string, string>> = {},
): HostExchangeFact =>
  ({
    exchangeId: `jar-${seq}`,
    seq,
    origin: ORIGIN,
    url: `${ORIGIN}${pathAndQuery}`,
    method,
    pathAndQuery,
    status,
    requestHeaders: { ...(body === null ? {} : JSON_HDR), ...extraHeaders },
    rawRequestBody: body,
    responseHeaders: JSON_HDR,
    rawResponseBody: '{}',
    actor,
    startedAt: seq * 10,
    endedAt: seq * 10 + 5,
    durationMs: 5,
  }) as unknown as HostExchangeFact

function shape(
  probe: HostExchangeFact,
  guard: HostExchangeFact = fact(30, 'POST', DISABLE, 'alice', 403, '{}'),
) {
  const unauth = fact(10, 'POST', DISABLE, null, 401, '{}')
  const before = fact(20, 'GET', '/api/v1/me', 'alice', 200, null)
  const after = fact(50, 'GET', '/api/v1/me', 'alice', 200, null)
  const loginBefore = fact(5, 'POST', '/api/v1/login', null, 401, '{}')
  const blockedBefore = fact(6, 'GET', '/api/v1/me', null, 401, null)
  const loginAfter = fact(60, 'POST', '/api/v1/login', null, 200, '{}')
  const readAfter = fact(70, 'GET', '/api/v1/me', null, 200, null)
  return factorRemovalJarCustodyRequest({
    statePath: ['mfa', 'enabled'],
    identityPath: ['id'],
    unauthControl: unauth,
    beforeStateReadback: before,
    guardedFactorless: guard,
    factorlessProbe: probe,
    afterStateReadback: after,
    loginCheckBefore: { fact: loginBefore, mintedCredentialFingerprint: null },
    blockedReadBefore: { fact: blockedBefore },
    loginCheckAfter: { fact: loginAfter, mintedCredentialFingerprint: 'fp-minted' },
    elevatedReadAfter: {
      fact: readAfter,
      rides: { principalId: 'alice', credentialFingerprint: 'fp-minted' },
    },
    transcript: [unauth, before, guard, probe, after],
    credentialFingerprintOf: p => (p === null ? null : `fp-${p}`),
  })
}

describe('factor_removal jar path never stamps an unattested factorless tag (pmr-5c4498655443)', () => {
  it('a truly factorless probe (empty body, no factor header) is shaped with the omitted tag', () => {
    const req = shape(fact(40, 'POST', DISABLE, 'alice', 200, '{}'))
    assert.ok(req, 'factorless omission attested from the wire')
    const input = (req.input as unknown as { input: Record<string, { stepUpFactor?: string }> })
      .input
    assert.equal(input['factorlessProbe']?.stepUpFactor, 'omitted')
    assert.equal(input['guardedFactorless']?.stepUpFactor, 'omitted')
  })

  for (const [label, probe] of [
    [
      'recovery code body field',
      fact(40, 'POST', DISABLE, 'alice', 200, '{"recoveryCode":"abcd-efgh-ijkl"}'),
    ],
    [
      'numeric one-time code body field',
      fact(40, 'POST', DISABLE, 'alice', 200, '{"code":246810}'),
    ],
    ['query parameter', fact(40, 'POST', `${DISABLE}?code=246810`, 'alice', 200, '{}')],
    ['step-up header', fact(40, 'POST', DISABLE, 'alice', 200, '{}', { 'x-step-up': '246810' })],
  ] as const) {
    it(`a probe presenting a factor via a ${label} never reaches the kernel tagged factorless`, () => {
      assert.equal(shape(probe), null)
    })
  }

  it('a guardedFactorless arm presenting a factor is never tagged factorless either', () => {
    const probe = fact(40, 'POST', DISABLE, 'alice', 200, '{}')
    const guard = fact(30, 'POST', DISABLE, 'alice', 403, '{"recoveryCode":"wrong-code-0000"}')
    assert.equal(shape(probe, guard), null)
  })
})
