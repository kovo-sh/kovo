/**
 * Contract: `jwt_oauth_bypass` requires a credential-free negative control (`unauthControl`) of the probed
 * operation that is auth-denied. An invalid-credential control being denied does not prove the route is closed
 * to credential-free callers: optional-auth middleware may deny a malformed token yet treat a well-formed but
 * unverifiable one as anonymous, and a public route then serves the baseline shape to the forged probe.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateJwtOauthBypass,
  type JwtOauthBypassInput,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state.ts'

type Mutable = { -readonly [K in keyof ProtocolExchange]: ProtocolExchange[K] }
const ORIGIN = 'https://app.example.test'
const PATH = '/api/v1/catalog'
const BODY = { items: [{ id: 'c-1', name: 'widget' }], total: 1 }

const arm = (id: string, seq: number, status: number, extra: Partial<Mutable>): Mutable => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: PATH,
  status,
  ...extra,
})

function rounds(unauth: Mutable | null) {
  return {
    tamperKind: 'unverified_signature' as const,
    validBaseline: arm('jwt-base', 1, 200, {
      principalId: 'alice',
      credentialFingerprint: 'fp-genuine',
      responseJson: BODY,
    }),
    invalidControl: arm('jwt-ctrl', 2, 401, {
      credentialFingerprint: 'fp-malformed',
      responseJson: { error: 'malformed_token' },
    }),
    tamperedProbe: arm('jwt-probe', 3, 200, {
      credentialFingerprint: 'fp-forged',
      responseJson: structuredClone(BODY),
    }),
    unauthControl: unauth,
  } satisfies JwtOauthBypassInput
}
const denied = () => arm('jwt-unauth', 4, 401, { responseJson: { error: 'unauthorized' } })

describe('jwt_oauth_bypass credential-free negative control (@kernel)', () => {
  it('clean twin: credential-free control denied on the probed operation → confirms', () => {
    const v = evaluateJwtOauthBypass(rounds(denied()))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal((v.evidence as { unauthControl?: string }).unauthControl, 'jwt-unauth')
  })

  it('FP: route serves credential-free callers (optional auth) → unauth_route', () => {
    const u = denied()
    u.status = 200
    u.responseJson = structuredClone(BODY)
    const v = evaluateJwtOauthBypass(rounds(u))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'jwt_oauth_bypass_unauth_route')
  })

  it('fails closed when the negative control is absent', () => {
    const v = evaluateJwtOauthBypass(rounds(null))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'jwt_oauth_bypass_missing_arm')
  })

  it('FP: the negative control presented a credential or ran under a principal', () => {
    for (const extra of [{ credentialFingerprint: 'fp-jar' }, { principalId: 'bob' }]) {
      const v = evaluateJwtOauthBypass(rounds({ ...denied(), ...extra }))
      assert.equal(v.rejectedBy, 'jwt_oauth_bypass_unauth_control_has_session')
    }
  })

  it('FP: the negative control was not auth-denied (404 / 500)', () => {
    for (const status of [404, 500]) {
      const v = evaluateJwtOauthBypass(rounds({ ...denied(), status }))
      assert.equal(v.rejectedBy, 'jwt_oauth_bypass_unauth_control_not_denied')
    }
  })

  it('FP: a negative control on another route cannot vouch for the probed route', () => {
    const v = evaluateJwtOauthBypass(rounds({ ...denied(), pathAndQuery: '/api/v1/me' }))
    assert.equal(v.rejectedBy, 'jwt_oauth_bypass_target_mismatch')
  })
})
