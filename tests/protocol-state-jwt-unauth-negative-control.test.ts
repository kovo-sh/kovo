/**
 * Contract: `jwt_oauth_bypass` requires a credential-free negative control (`unauthControl`) of the probed
 * operation that is auth-denied. An invalid-credential control being denied does not prove the route is closed
 * to credential-free callers: optional-auth middleware may deny a malformed token yet treat a well-formed but
 * unverifiable one as anonymous, and a public route then serves the baseline shape to the forged probe.
 * P2-2B-2: judged on the causal kernel (`tests/helpers/jwt-causal-pin.ts`): the credential-free arm is the causal
 * `anon_denied` negative control, cited before the probe and withheld from the baseline's private leaf.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProtocolExchange } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  jwtCausalRequestOf,
  jwtCausalVerdict,
  type LegacyJwtRound,
} from './helpers/jwt-causal-pin.ts'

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

function rounds(unauth: Mutable) {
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
  }
}
const evaluate = (i: ReturnType<typeof rounds>) =>
  jwtCausalVerdict(jwtCausalRequestOf(i as unknown as LegacyJwtRound))
const denied = () => arm('jwt-unauth', 4, 401, { responseJson: { error: 'unauthorized' } })

describe('jwt_oauth_bypass credential-free negative control (@kernel)', () => {
  it('clean twin: credential-free control denied on the probed operation → confirms', () => {
    const v = evaluate(rounds(denied()))
    assert.equal(v.confirmed, true, String(v.rejectedBy))
  })

  it('FP: route serves credential-free callers (optional auth) → the anonymous control is not denied', () => {
    const u = denied()
    u.status = 200
    u.responseJson = structuredClone(BODY)
    const v = evaluate(rounds(u))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'causal_boundary_uncontrolled:control_not_denied:not_denied')
  })

  it('fails closed when the negative control is absent (uncited)', () => {
    const r = structuredClone(
      jwtCausalRequestOf(rounds(denied()) as unknown as LegacyJwtRound),
    ) as {
      control: { ctrl: string }
    }
    r.control.ctrl = 'jwt-unauth-missing'
    const v = jwtCausalVerdict(r)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'causal_spec_malformed:arm_uncited')
  })

  it('FP: the negative control presented a credential or ran under a principal', () => {
    for (const extra of [{ credentialFingerprint: 'fp-jar' }, { principalId: 'bob' }]) {
      const v = evaluate(rounds({ ...denied(), ...extra }))
      assert.equal(v.confirmed, false, JSON.stringify(extra))
      assert.equal(
        v.rejectedBy,
        'causal_boundary_uncontrolled:control_not_anonymous',
        JSON.stringify(extra),
      )
    }
  })

  it('FP: the negative control was not auth-denied (404 / 500)', () => {
    // A hide-existence 404 is a bound denial to the evaluator; the forgery gate still requires an authn wall.
    const reasons = {
      404: 'causal_boundary_uncontrolled:anon_control_not_auth_denied',
      500: 'causal_boundary_uncontrolled:control_not_denied:not_denied',
    }
    for (const [status, reason] of Object.entries(reasons)) {
      const v = evaluate(rounds({ ...denied(), status: Number(status) }))
      assert.equal(v.confirmed, false, status)
      assert.equal(v.rejectedBy, reason, status)
    }
  })

  it('FP: a negative control on another route cannot vouch for the probed route', () => {
    const v = evaluate(rounds({ ...denied(), pathAndQuery: '/api/v1/me' }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'causal_boundary_uncontrolled:control_not_denied:request_drift')
  })
})
