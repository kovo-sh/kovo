// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review2-forbidden-matrix-redirect-fp`:
 * pins 403-equivalent / non-login auth-sink redirects (`/forbidden`, `/auth/forbidden`, `/api/auth/error`,
 * `/api/auth/callback`, `/api/auth/session`, `/reauth`), matrix-parameter dot-segment traversals and
 * self-redirects (`/login/..;v=1/home`, `/login/.;v=1`, `/;v=1?...`), nested percent-encoded and
 * encoded-backslash traversals, and SAML response queries on non-auth paths, alongside confirming clean twins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  EFFECT_REDIRECT_REFUSED,
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-c10v16-p14-review2-forbidden-matrix-redirect-fp'
const settle = (i: TemporalRevocationInput) => settleLegacyTemporalPin(CASE_ID, i)
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = TEMPORAL_CAUSAL_ADAPTER

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: { readonly oracle: string; readonly input: TemporalRevocationInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PinCase
const pinInput = (id: string): TemporalRevocationInput => {
  const p = pinCase.c23Pins.find(x => x.id === id)
  assert.ok(p, `missing c23 pin ${id}`)
  return p.request.input
}
const reseal = (
  ex: WitnessedWireExchange,
  id: string,
  over: Partial<WitnessedWireExchange>,
): WitnessedWireExchange =>
  ({
    ...ex,
    witness: id,
    ...over,
  })

describe('R3-05 review 2: temporal_revocation 403-redirect and matrix/encoding bypass hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 11)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('rejects locale/extension/prefixed forbidden, auth/session, reauthenticate, and triple-encoded traversals', () => {
    const tp = pinInput('clean-twin-cookie-auth-signin-redirect-confirms')
    for (const [tag, location] of [
      ['en-forbidden-html', '/en/forbidden.html'],
      ['users-forbidden', '/users/forbidden'],
      ['api-auth-session', '/api/auth/session'],
      ['reauthenticate', '/reauthenticate'],
      ['triple-encoded-dotdot', '/login/%25252e%25252e/home'],
    ] as const) {
      const v = settle({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r2-a-${tag}`, { responseHeaders: { location } }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r2-ea-${tag}`, {
            responseHeaders: { location },
          }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), tag)
    }
  })

  // 2B-4: `null` confirms; a code is a clean twin the causal login-challenge grammar (`credential-custody.ts`) does
  // not credit yet (a recall gap, never an FP).
  it('causal verdicts of the clean twins: SAML AuthnRequest, jsessionid login sink, and percent-bearing request paths', () => {
    const got: Record<string, string | null> = {}
    const tp = pinInput('clean-twin-cookie-auth-signin-redirect-confirms')
    for (const [tag, location, effPath] of [
      ['saml-authn-request', '/idp/sso?SAMLRequest=AAAA', '/settings'],
      ['login-jsessionid', '/login;jsessionid=abc123', '/settings'],
      ['percent-in-req-path', '/login', '/notes/50%25-off'],
    ] as const) {
      const v = settle({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r2-tp-a-${tag}`, {
          responseHeaders: { location },
        }),
        revocationEffect: {
          before: reseal(tp.revocationEffect!.before, `w-r2-tp-eb-${tag}`, { path: effPath }),
          after: reseal(tp.revocationEffect!.after, `w-r2-tp-ea-${tag}`, {
            path: effPath,
            responseHeaders: { location },
          }),
        },
      })
      got[tag] = v.rejectedBy
    }
    assert.deepEqual(got, {
      'saml-authn-request': 'revocation_effect_redirect_not_login_challenge',
      'login-jsessionid': null,
      'percent-in-req-path': 'revocation_effect_not_account_scoped',
    })
  })
})
