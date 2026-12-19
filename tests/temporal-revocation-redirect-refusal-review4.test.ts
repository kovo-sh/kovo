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

const CASE_ID = 'r305-c10v16-p14-review4-proto-shadow-dup-redirect-fp'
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
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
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
      const v = evaluateTemporalRevocation({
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
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', tag)
    }
  })
})
