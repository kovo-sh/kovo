// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review3-encoded-delimiter-proto-resp-fp`:
 * pins percent-encoded URL delimiter / whitespace / separator smuggling in `Location` pathnames
 * (`%23` fragment injection, `%3f` query injection, `%09` tab / `%20` / `%C2%A0` NBSP trimming bypass,
 * `%2f` segment traversal, `%3b` literal semicolon, matrix-tail `%2f`, `..;v=1` traversal into `/login`),
 * OAuth2 authorization responses (`error=access_denied`, `code=&state=`, `#access_token=&token_type=`)
 * and SAML responses on auth-named paths, protocol-challenge vs bare page mismatches, and trailing
 * `forbidden`/`reauth`/`error`/`callback`/`session` sub-routes under any auth prefix, alongside clean twins.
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

const CASE_ID = 'r305-c10v16-p14-review3-encoded-delimiter-proto-resp-fp'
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

describe('R3-05 review 3: temporal_revocation encoded-delimiter, protocol-response, and sub-route hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 16)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('rejects matrix-tail encoded slash, fragment login_required, non-ASCII location, and trailing reauth/error/session sub-routes', () => {
    const tp = pinInput('clean-twin-login-query-login-required-confirms')
    for (const [tag, anonLoc, afterLoc] of [
      ['matrix-tail-pct2f', '/login;v=1%2f..%2fhome', '/login;v=1%2f..%2fhome'],
      ['fragment-login-required', '/login', '/login#error=login_required'],
      ['non-ascii-location', '/\u00a0forbidden', '/\u00a0forbidden'],
      ['encoded-space-forbidden', '/forbidden%20', '/forbidden%20'],
      ['encoded-hash-forbidden', '/forbidden%23x', '/forbidden%23x'],
      ['oauth2-error-subroute', '/oauth2/error', '/oauth2/error'],
      ['login-reauth-subroute', '/login/reauth', '/login/reauth'],
      ['users-login-forbidden', '/users/login/forbidden', '/users/login/forbidden'],
      ['saml-proto-vs-bare', '/saml/sso?SAMLRequest=AAAA', '/saml/sso'],
    ] as const) {
      const v = settle({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r3-ex-a-${tag}`, {
          responseHeaders: { location: anonLoc },
        }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r3-ex-e-${tag}`, {
            responseHeaders: { location: afterLoc },
          }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), tag)
    }
  })

  // 2B-4: `null` confirms; a code is a clean twin the causal login-challenge grammar (`credential-custody.ts`) does
  // not credit yet (a recall gap, never an FP).
  it('causal verdicts of the clean twins: session-prefix login routes and login with jsessionid matrix parameter', () => {
    const got: Record<string, string | null> = {}
    const tp = pinInput('clean-twin-login-query-login-required-confirms')
    for (const [tag, loc] of [
      ['session-login-prefix', '/session/login'],
      ['sessions-signin-prefix', '/sessions/signin'],
      ['login-jsessionid', '/login;jsessionid=abc123'],
    ] as const) {
      const v = settle({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r3-tp-a-${tag}`, {
          responseHeaders: { location: loc },
        }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r3-tp-e-${tag}`, {
            responseHeaders: { location: loc },
          }),
        },
      })
      got[tag] = v.rejectedBy
    }
    assert.deepEqual(got, {
      'session-login-prefix': 'revocation_effect_redirect_not_login_challenge',
      'sessions-signin-prefix': null,
      'login-jsessionid': null,
    })
  })
})
