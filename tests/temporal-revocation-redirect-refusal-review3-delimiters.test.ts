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

const CASE_ID = 'r305-c10v16-p14-review3-encoded-delimiter-proto-resp-fp'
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
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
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
      const v = evaluateTemporalRevocation({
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
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', tag)
    }
  })

  it('keeps confirming session-prefix login routes and login with jsessionid matrix parameter', () => {
    const tp = pinInput('clean-twin-login-query-login-required-confirms')
    for (const [tag, loc] of [
      ['session-login-prefix', '/session/login'],
      ['sessions-signin-prefix', '/sessions/signin'],
      ['login-jsessionid', '/login;jsessionid=abc123'],
    ] as const) {
      const v = evaluateTemporalRevocation({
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
      assert.equal(v.confirmed, true, `${tag}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, null, tag)
    }
  })
})
