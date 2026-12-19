// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review3-encoded-subroute-proto-redirect-fp`:
 * pins target-path fabrication/aliasing via encoded slashes (`%2f`), matrix-parameterized dot/empty
 * segments (`..;v=1`, `;v=1`), encoded semicolons (`%3b`), and decoded control characters; non-challenge
 * / 403 / step-up / logout / session sub-routes under any auth prefix (`oauth`, `oauth2`, `oidc`, `sso`,
 * `login`, `auth/login`, `users/login`); and OAuth2 / SAML protocol responses (`access_denied`, `code`,
 * implicit fragment `access_token`, `SAMLResponse`, `SAMLart`) plus protocol-vs-page sink mismatches.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CASE_ID = 'r305-c10v16-p14-review3-encoded-subroute-proto-redirect-fp'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/oracles/temporal-revocation.ts'

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PinCase
const pinInput = (id: string): TemporalRevocationInput => {
  const p = pinCase.c23Pins.find(x => x.id === id)
  assert.ok(p, `missing c23 pin ${id}`)
  return brand(p.request).input as TemporalRevocationInput
}
const reseal = (
  ex: WitnessedWireExchange,
  id: string,
  over: Partial<WitnessedWireExchange>,
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    ...ex,
    hostWitness: createHostVerifiedExchangeWitness(id),
    ...over,
  })

describe('R3-05 review 3: temporal_revocation target-path fabrication, auth sub-routes, and protocol response hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 15)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
    })
  }

  it('rejects decoded control chars, fragment-carried OAuth2 responses, cross-protocol challenge mismatch, and locale/prefixed non-challenge sub-routes', () => {
    const tp = pinInput('clean-twin-login-query-login-required-confirms')
    const cases: readonly (readonly [string, string, string])[] = [
      ['encoded-crlf-after-semicolon', '/login', '/login%3b%0d%0a'],
      ['encoded-lf-in-matrix-param', '/login', '/login;jsessionid=%0a'],
      [
        'fragment-implicit-token',
        '/oauth/authorize?response_type=code&client_id=web',
        '/oauth/authorize#access_token=tok&token_type=bearer',
      ],
      ['fragment-access-denied', '/login', '/login#error=access_denied'],
      ['saml-artifact-on-saml-prefix', '/saml/sso?SAMLart=AAAA', '/saml/sso?SAMLart=AAAA'],
      [
        'oauth-vs-saml-challenge-mismatch',
        '/idp/sso?response_type=code&client_id=web',
        '/idp/sso?SAMLRequest=AAAA',
      ],
      ['oidc-callback', '/oidc/callback', '/oidc/callback'],
      ['users-login-error', '/users/login/error', '/users/login/error'],
      ['en-login-forbidden-html', '/en/login/forbidden.html', '/en/login/forbidden.html'],
    ]
    for (const [tag, anonLoc, afterLoc] of cases) {
      const v = evaluateTemporalRevocation({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r3-a-${tag}`, {
          responseHeaders: { location: anonLoc },
        }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r3-ea-${tag}`, {
            responseHeaders: { location: afterLoc },
          }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', tag)
    }
  })

  it('keeps confirming jsessionid login redirects and paired SAML AuthnRequest challenges', () => {
    const tp = pinInput('clean-twin-login-query-login-required-confirms')
    for (const [tag, anonLoc, afterLoc] of [
      ['jsessionid-login', '/login;jsessionid=abc123', '/login;jsessionid=def456'],
      ['paired-saml-authn', '/idp/sso?SAMLRequest=AAAA', '/idp/sso?SAMLRequest=BBBB'],
    ] as const) {
      const v = evaluateTemporalRevocation({
        ...tp,
        anonControl: reseal(tp.anonControl, `w-r3-tp-a-${tag}`, {
          responseHeaders: { location: anonLoc },
        }),
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(tp.revocationEffect!.after, `w-r3-tp-ea-${tag}`, {
            responseHeaders: { location: afterLoc },
          }),
        },
      })
      assert.equal(v.confirmed, true, `${tag}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, null, tag)
    }
  })
})
