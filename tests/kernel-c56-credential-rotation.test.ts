/**
 * C56 M10a — `step_up_bypass` effect `credential_rotation` (@kernel): a missing current-password / re-auth check on a
 * self credential rotation, proven by end-to-end login custody (original-credential login accepted before, anonymous
 * control denied, old credential explicitly denied after, the canary credential mints a fresh session for the same
 * principal that an accepted read presents). Clean twins: `202` pending confirmation, unchanged password, current
 * credential presented, missing anonymous control, a pre-existing canary, a probe riding the control-minted session.
 * The session-destructive shield keeps every non-rotatable scan persona (shared or isolated session) off rotation paths.
 * Pins: `tests/parity/corpus/r305-c56-credential-rotation-pending-202-fp.json` `c13Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  mintedSessionEndCustody,
  SHARED_SESSION_END_CUSTODY,
} from '../src/server/boundary/transport/session-end-carriers.ts'
import { sessionDestructiveLogoutDenial } from '../src/server/boundary/transport/session-destructive-path.ts'
import {
  evaluateCredentialRotation,
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type CredentialRotationInput,
  type RotationLoginArm,
} from '../src/server/kernel/oracles/protocol-state.ts'

const ORIGIN = 'https://app.example.test'
const CANARY = 'kc-m10a-pw-canary-7f3e2a91'
const OLD = 'origSecret-Alice-01'
const LOGIN = '/api/v1/auth/login'
const ROTATE = '/api/v1/account/password'
type Arm = { -readonly [K in keyof RotationLoginArm]: RotationLoginArm[K] }

const arm = (id: string, seq: number, method: string, path: string, status: number): Arm => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  status,
  principalId: null,
  credentialFingerprint: null,
})
const login = (
  id: string,
  seq: number,
  pw: string,
  status: number,
  minted: string | null,
): Arm => ({
  ...arm(id, seq, 'POST', LOGIN, status),
  requestJson: { email: 'alice@example.test', password: pw },
  responseJson: status < 300 ? { ok: true } : { error: 'invalid_credentials' },
  mintedPrincipalId: minted ? 'alice' : null,
  mintedCredentialFingerprint: minted,
})

function chain(): { -readonly [K in keyof CredentialRotationInput]: CredentialRotationInput[K] } {
  const authed = (a: Arm, fp: string): Arm => ({
    ...a,
    principalId: 'alice',
    credentialFingerprint: fp,
  })
  const rotateBody = { newPassword: CANARY, currentPassword: 'wrong-current-factor' }
  const probe = {
    ...authed(arm('rot', 4, 'POST', ROTATE, 200), 'fp-alice-scan'),
    requestJson: rotateBody,
    responseJson: { ok: true },
    stepUpFactor: 'invalid' as const,
  }
  const unauth = {
    ...arm('anon-rot', 3, 'POST', ROTATE, 401),
    requestJson: rotateBody,
    responseJson: { error: 'unauthenticated' },
  }
  const rb = {
    ...authed(arm('me', 7, 'GET', '/api/v1/me', 200), 'fp-alice-new'),
    responseJson: { id: 'alice' },
  }
  const arms = {
    originalLogin: login('login-orig', 2, OLD, 200, 'fp-alice-ctl'),
    unauthControl: unauth,
    rotationProbe: probe,
    oldCredentialLogin: login('login-old', 5, OLD, 401, null),
    newCredentialLogin: login('login-new', 6, CANARY, 200, 'fp-alice-new'),
    newSessionReadback: rb,
  }
  const warmup = authed(arm('warm', 1, 'GET', '/api/v1/me', 200), 'fp-alice-scan')
  return {
    effect: 'credential_rotation',
    passwordCanary: CANARY,
    ...arms,
    transcript: [warmup, ...Object.values(arms)].sort((a, b) => a.seq - b.seq),
  }
}
type Chain = ReturnType<typeof chain>
const withArm = (c: Chain, k: keyof Chain, patch: Partial<Arm> | null): Chain => {
  const next = patch === null ? null : { ...(c[k] as Arm), ...patch }
  const old = c[k] as Arm
  const transcript = c.transcript.flatMap(x => (x === old ? (next ? [next] : []) : [x]))
  return { ...c, [k]: next, transcript } as Chain
}
const rejects = (c: Chain, code: string) =>
  assert.equal(evaluateCredentialRotation(c).rejectedBy, `step_up_bypass_${code}`)

describe('credential_rotation (@kernel)', () => {
  it('confirms a factor-less rotation proven by end-to-end login custody, through both entry points', () => {
    const v = evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: chain() })
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    assert.equal(v.oracleId, 'step_up_bypass')
    assert.equal(v.evidence.newCredentialLogin, 'login-new')
    assert.equal(evaluateStepUpFactorBypass(chain()).confirmed, true)
    const omitted = withArm(chain(), 'rotationProbe', {
      requestJson: { newPassword: CANARY },
      stepUpFactor: 'omitted',
    })
    assert.equal(evaluateCredentialRotation(omitted).confirmed, true)
  })

  it('rejects a 202 pending email confirmation (no settled credential change)', () => {
    rejects(withArm(chain(), 'rotationProbe', { status: 202 }), 'rotation_pending_confirmation')
  })

  it('rejects an unchanged password: the old credential still authenticates', () => {
    const c = withArm(chain(), 'oldCredentialLogin', {
      status: 200,
      responseJson: { ok: true },
      mintedPrincipalId: 'alice',
      mintedCredentialFingerprint: 'fp-alice-old2',
    })
    rejects(c, 'old_credential_still_active')
    rejects(withArm(chain(), 'oldCredentialLogin', { status: 429 }), 'old_login_not_denied')
  })

  it('rejects when the canary credential never mints a working login', () => {
    const denied = withArm(chain(), 'newCredentialLogin', {
      status: 401,
      responseJson: { error: 'invalid_credentials' },
      mintedPrincipalId: null,
      mintedCredentialFingerprint: null,
    })
    rejects(denied, 'new_credential_inactive')
    const unminted = withArm(chain(), 'newCredentialLogin', { mintedCredentialFingerprint: null })
    rejects(unminted, 'new_session_unattested')
    const stale = withArm(chain(), 'newSessionReadback', { credentialFingerprint: 'fp-alice-scan' })
    rejects(stale, 'new_session_unattested')
    const other = withArm(chain(), 'newCredentialLogin', { mintedPrincipalId: 'mallory' })
    rejects(other, 'new_session_unattested')
  })

  it('fails closed without an anonymous control, or when the control is not auth-denied', () => {
    rejects(withArm(chain(), 'unauthControl', null), 'missing_arm')
    rejects(withArm(chain(), 'unauthControl', { status: 200, responseJson: {} }), 'unauth_route')
    rejects(withArm(chain(), 'unauthControl', { status: 500 }), 'unauth_control_not_denied')
    const authed = withArm(chain(), 'unauthControl', { credentialFingerprint: 'fp-alice-scan' })
    rejects(authed, 'unauth_control_has_session')
  })

  it('rejects a probe that presented the current credential or a valid factor', () => {
    const withCurrent = withArm(chain(), 'rotationProbe', {
      requestJson: { newPassword: CANARY, currentPassword: OLD },
    })
    rejects(withCurrent, 'current_credential_presented')
    rejects(withArm(chain(), 'rotationProbe', { stepUpFactor: 'valid' }), 'factor_tags')
  })

  it('rejects a percent-encoded current credential and a prior in-session re-auth (R3-05 review)', () => {
    const secret = 'origSecret!Alice#01'
    const c = chain()
    const pw = { email: 'alice@example.test', password: secret }
    const withSecret = withArm(
      withArm(c, 'originalLogin', { requestJson: pw }),
      'oldCredentialLogin',
      { requestJson: pw },
    )
    const form = (cur: string) => `newPassword=${CANARY}&currentPassword=${cur}&note=50%`
    const asForm = (cur: string) =>
      withArm(withArm(withSecret, 'rotationProbe', { requestJson: form(cur) }), 'unauthControl', {
        requestJson: form(cur),
      })
    assert.equal(evaluateCredentialRotation(asForm('wrong%21factor')).confirmed, true)
    rejects(asForm(encodeURIComponent(secret)), 'current_credential_presented')
    rejects(asForm(encodeURIComponent(secret).toLowerCase()), 'current_credential_presented')
    rejects(asForm('%ff%fe'), 'current_credential_presented')
    const reauth: Arm = {
      ...arm('reauth', 0, 'POST', '/api/v1/auth/reauth', 200),
      principalId: 'alice',
      credentialFingerprint: 'fp-alice-scan',
      requestJson: { password: secret },
    }
    rejects(
      { ...withSecret, transcript: [reauth, ...withSecret.transcript] },
      'current_credential_presented',
    )
  })

  it('binds the login twins to one credential leaf and the canary to the probe', () => {
    const drift = withArm(chain(), 'newCredentialLogin', {
      requestJson: { email: 'bob@example.test', password: CANARY },
    })
    rejects(drift, 'login_twin_mismatch')
    const replay = withArm(chain(), 'oldCredentialLogin', {
      requestJson: { email: 'alice@example.test', password: 'another-old' },
    })
    rejects(replay, 'login_twin_mismatch')
    rejects(
      withArm(chain(), 'rotationProbe', { requestJson: { newPassword: 'x' } }),
      'probe_missing_canary',
    )
    rejects({ ...chain(), passwordCanary: 'short' }, 'weak_canary')
  })

  it('rejects a pre-existing canary and a probe riding the control-minted session', () => {
    const pre = withArm(chain(), 'originalLogin', { responseJson: { ok: true, hint: CANARY } })
    rejects(pre, 'canary_preexisting')
    const fresh = withArm(chain(), 'originalLogin', {
      mintedCredentialFingerprint: 'fp-alice-scan',
    })
    rejects(fresh, 'probe_rides_control_session')
    rejects(withArm(chain(), 'originalLogin', { status: 401 }), 'original_login_unattested')
  })

  it('vetoes an uncited mutation inside the custody window and out-of-order arms', () => {
    const c = chain()
    const other = { ...arm('other-rot', 50, 'POST', ROTATE, 200), principalId: 'alice' }
    const bump = (x: Arm): Arm => ({ ...x, seq: x.seq + 1 })
    const late = (x: Arm): Arm => (x.seq >= 5 ? bump(x) : x)
    const shifted: Chain = {
      ...c,
      oldCredentialLogin: bump(c.oldCredentialLogin as Arm),
      newCredentialLogin: bump(c.newCredentialLogin as Arm),
      newSessionReadback: bump(c.newSessionReadback as Arm),
      transcript: [...(c.transcript as Arm[]).map(late), { ...other, seq: 5 }],
    }
    rejects(shifted, 'intervening_mutation')
    rejects(withArm(chain(), 'oldCredentialLogin', { seq: 0 }), 'ordering')
  })
})

describe('session-destructive shield: rotation stays off non-rotatable scan personas', () => {
  const req = { personaHandle: 'alice', method: 'POST' }
  it('denies a password change from the shared persona session and from an isolated session of it', () => {
    const isolated = mintedSessionEndCustody({
      personaHandle: 'alice',
      sessionHeaders: { authorization: 'Bearer iso-session-token-0001' },
      hostCustody: [],
    })
    for (const session of [SHARED_SESSION_END_CUSTODY, isolated]) {
      const denied = sessionDestructiveLogoutDenial(req, '/account/change-password', session)
      assert.equal(denied?.matchedRule, 'session_guard:self_credential_rotation')
    }
  })
})

describe('credential_rotation R3-05 corpus pins (@kernel)', () => {
  const cases = [
    'r305-c56-credential-rotation-pending-202-fp.json',
    'r305-c56-credential-rotation-form-encoded-current-fp.json',
  ]
  for (const name of cases)
    it(`${name}: every FP pin rejects with its pinned rejectedBy and every clean twin confirms`, () => {
      const file = join(import.meta.dirname, 'parity', 'corpus', name)
      const c = JSON.parse(readFileSync(file, 'utf8')) as {
        side: string
        expected: { confirmed: boolean }
        c13Pins: { id: string; side: 'tp' | 'fp'; oracle: string; expectedRejectedBy?: string }[]
      }
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.c13Pins.some(p => p.side === 'tp') && c.c13Pins.some(p => p.side === 'fp'))
      for (const p of c.c13Pins) {
        assert.equal(p.oracle, 'step_up_bypass', p.id)
        const v = evaluateProtocolStateOracle(p as never)
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    })
})
