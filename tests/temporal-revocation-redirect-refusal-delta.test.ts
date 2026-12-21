// @kernel
/**
 * R3-05 independent delta review runner for `r305-c10v16-p14-delta-decoded-param-plane-redirect-fp`:
 * pins DecodedParamPlane fail-closed handling across BOTH query and fragment planes of cookie-auth
 * 3xx `redirectTarget`: case-folded protocol response/error keys, SPA hash-route fragment queries
 * (`#/callback?access_token=...`, `#/?error=access_denied`), double-`?` prefixes, malformed `%`
 * escapes and invalid UTF-8 in either plane, and non-canonical case OAuth2 error values, alongside
 * confirming clean twins.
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

const CASE_ID = 'r305-c10v16-p14-delta-decoded-param-plane-redirect-fp'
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

describe('R3-05 delta review: temporal_revocation DecodedParamPlane query/fragment hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 18)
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

  it('rejects mixed-case SAMLRequest duplicates, percent-encoded keys, and invalid UTF-8 query planes', () => {
    const tp = pinInput('clean-twin-canonical-query-login-required-confirms')
    for (const [tag, anonLoc, afterLoc] of [
      [
        'query-mixed-case-dup-saml-req',
        '/saml/sso?SAMLRequest=AAAA',
        '/saml/sso?SAMLRequest=AAAA&samlrequest=BBBB',
      ],
      ['query-uppercase-saml-req', '/saml/sso', '/saml/sso?SAMLREQUEST=AAAA'],
      ['query-invalid-utf8', '/login', '/login?next=%C0%AF'],
      ['query-pct-encoded-uppercase-error', '/login', '/login?%45RROR=access_denied'],
      [
        'frag-pct-encoded-uppercase-token',
        '/login',
        '/login#%41CCESS_TOKEN=tok-d1&token_type=bearer',
      ],
      ['frag-hash-route-saml-response-flag', '/login', '/login#/callback?SAMLResponse'],
      ['frag-hash-route-id-token', '/login', '/login#/cb?id_token=hdr.payload.sig&state=s1'],
      ['query-padded-error-value', '/login', '/login?error=%20access_denied%20'],
    ] as const) {
      const v = settle({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r5d-ex-a-${tag}`, {
          responseHeaders: { location: anonLoc },
        }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r5d-ex-e-${tag}`, {
            responseHeaders: { location: afterLoc },
          }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), tag)
    }
  })
})
