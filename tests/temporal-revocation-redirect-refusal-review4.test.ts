// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review4-proto-shadow-dup-redirect-fp`:
 * pins OAuth2/OIDC/SAML protocol-response shadowing (fragment response/error shadowed by query
 * `error=login_required`, or query/fragment authorization response shadowed by an authorization
 * request), duplicate/malformed protocol parameter fail-open paths (`error`, `code`, `SAMLResponse`,
 * mixed `SAMLRequest`+`SAMLResponse`, malformed `SAMLRequest`), OIDC implicit `id_token` responses,
 * and underscore logout sub-routes (`/login/sign_out`, `/login/log_out`), alongside clean twins.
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

const CASE_ID = 'r305-c10v16-p14-review4-proto-shadow-dup-redirect-fp'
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

describe('R3-05 review 4: temporal_revocation protocol-response shadowing and duplicate-param fail-closed hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 16)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 4)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('rejects additional shadowed, duplicated, and fragment-carrier protocol response combinations', () => {
    const tp = pinInput('clean-twin-query-login-required-confirms')
    for (const [tag, anonLoc, afterLoc] of [
      [
        'query-login-req-plus-frag-login-req',
        '/login',
        '/login?error=login_required#error=login_required',
      ],
      ['dup-query-login-req', '/login', '/login?error=login_required&error=login_required'],
      ['dup-frag-access-denied', '/login', '/login#error=access_denied&error=access_denied'],
      [
        'oauth-req-plus-query-login-req',
        '/oauth/authorize?response_type=code&client_id=app',
        '/oauth/authorize?response_type=code&client_id=app&error=login_required',
      ],
      [
        'oauth-req-plus-frag-access-denied',
        '/oauth/authorize?response_type=code&client_id=app',
        '/oauth/authorize?response_type=code&client_id=app#error=access_denied',
      ],
      [
        'saml-req-plus-frag-token',
        '/saml/sso?SAMLRequest=AAAA',
        '/saml/sso?SAMLRequest=AAAA#access_token=tok-r4&token_type=bearer',
      ],
      ['saml-resp-plus-art', '/saml/sso', '/saml/sso?SAMLResponse=AAAA&SAMLart=BBBB'],
      ['dup-saml-req', '/saml/sso', '/saml/sso?SAMLRequest=AAAA&SAMLRequest=BBBB'],
      ['query-access-token', '/login', '/login?access_token=tok-r4&token_type=bearer'],
      ['query-id-token', '/login', '/login?id_token=hdr.payload.sig&state=s1'],
    ] as const) {
      const v = settle({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r4-ex-a-${tag}`, {
          responseHeaders: { location: anonLoc },
        }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r4-ex-e-${tag}`, {
            responseHeaders: { location: afterLoc },
          }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), tag)
    }
  })
})
