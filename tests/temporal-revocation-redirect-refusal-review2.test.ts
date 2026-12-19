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

const CASE_ID = 'r305-c10v16-p14-review2-forbidden-matrix-redirect-fp'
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
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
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
      const v = evaluateTemporalRevocation({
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
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', tag)
    }
  })

  it('keeps confirming SAML AuthnRequest, jsessionid login sink, and percent-bearing request paths', () => {
    const tp = pinInput('clean-twin-cookie-auth-signin-redirect-confirms')
    for (const [tag, location, effPath] of [
      ['saml-authn-request', '/idp/sso?SAMLRequest=AAAA', '/settings'],
      ['login-jsessionid', '/login;jsessionid=abc123', '/settings'],
      ['percent-in-req-path', '/login', '/notes/50%25-off'],
    ] as const) {
      const v = evaluateTemporalRevocation({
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
      assert.equal(v.confirmed, true, `${tag}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, null, tag)
    }
  })
})
