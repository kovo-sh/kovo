// @kernel
/**
 * FIX-C10V16-P1-4-WALLAPP-TOTAL-NON-ENFORCEMENT: `temporal_revocation` `same_surface_reuse`.
 *   - Cookie-auth refusal: a credential revocation's effect may be a 3xx of the same binding to exactly the anonymous
 *     control's own redirect target (resolved origin + path), besides a 401. Any other target, a cross-origin one, or an
 *     anonymous canonical self-redirect is no refusal; a patched twin (replay refused) still rejects.
 *   - Total non-enforcement (an admin edit, then 2xx on EVERY surface) stays fail-closed: an admin before/after readback
 *     delta cannot tell an enablement flag from any other account field without key-name vocabulary (R2), so even an
 *     `enabled: true -> false` delta rejects `revocation_effect_unwitnessed` exactly like a cosmetic edit.
 * This file is the `c23Pins` runner of `r305-c10v16-p14-cosmetic-edit-not-disable-fp`.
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

const CASE_ID = 'r305-c10v16-p14-cosmetic-edit-not-disable-fp'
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

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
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
const verdictOf = (input: TemporalRevocationInput) => {
  const v = evaluateTemporalRevocation(input)
  const u = evaluateUniversalImpact({ oracle: 'temporal_revocation', input })
  assert.equal(u.confirmed, v.confirmed, 'facade parity')
  assert.equal(u.rejectedBy, v.rejectedBy, 'facade parity')
  return v
}
/** Re-seal one arm with field overrides (fresh witness id, same seq unless overridden). */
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

describe('temporal_revocation total non-enforcement + cookie-auth redirect refusal (@kernel)', () => {
  it('the corpus case is a rejecting FP case covering only manifest kernel files', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    const manifest = readFileSync(join(ROOT, 'scripts', 'kernel-manifest.json'), 'utf8')
    for (const f of pinCase.covers.files) assert.ok(manifest.includes(`"${f}"`), f)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 5)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
    assert.doesNotMatch(JSON.stringify(pinCase), /A[KS]IA/)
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

  it('an enablement readback delta (enabled true -> false) with no refusal anywhere still rejects fail-closed', () => {
    const cosmetic = pinInput('non-enablement-boolean-toggle-readback-delta-no-refusal')
    const rb = cosmetic.revocationEffect!
    const user = (enabled: boolean) =>
      JSON.stringify({ id: 31, username: 'member', bio: 'old bio', enabled, newsletter: true })
    const v = verdictOf({
      ...cosmetic,
      revocationEvent: reseal(cosmetic.revocationEvent, 'w-p14-x-rev', {
        requestBody: 'user[enabled]=0',
      }),
      revocationEffect: {
        before: reseal(rb.before, 'w-p14-x-rb1', { responseBody: user(true) }),
        after: reseal(rb.after, 'w-p14-x-rb2', { responseBody: user(false) }),
      },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed')
  })

  it('the admin readback itself never stands in for the refusal of the disabled binding', () => {
    // Same arms as the confirming clean twin, but the effect pair is the admin's own readback (2xx -> 2xx).
    const tp = pinInput('clean-twin-account-disable-redirect-to-anon-login-target-confirms')
    assert.equal(verdictOf(tp).confirmed, true)
    const admin = tp.revocationEvent
    const v = verdictOf({
      ...tp,
      revocationEffect: {
        before: reseal(tp.revocationEffect!.before, 'w-p14-y-eb', {
          principal: admin.principal,
          credentialFingerprint: admin.credentialFingerprint,
          requestHeaders: admin.requestHeaders,
        }),
        after: reseal(tp.revocationEffect!.after, 'w-p14-y-ea', {
          principal: admin.principal,
          credentialFingerprint: admin.credentialFingerprint,
          requestHeaders: admin.requestHeaders,
          status: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: '{"theme":"dark"}',
        }),
      },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed')
  })

  it('a redirect refusal needs the anonymous control itself redirected (401 / 2xx anon controls bind no target)', () => {
    const tp = pinInput('clean-twin-account-disable-redirect-to-anon-login-target-confirms')
    const anon401 = reseal(tp.anonControl, 'w-p14-z-anon', {
      status: 401,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"unauthenticated"}',
    })
    const v = verdictOf({ ...tp, anonControl: anon401 })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed')
  })

  it('a repeated or missing Location never binds the anonymous target', () => {
    const tp = pinInput('clean-twin-account-disable-redirect-to-anon-login-target-confirms')
    const after = tp.revocationEffect!.after
    for (const [tag, over] of [
      ['repeated-location', { responseHeaders: { location: ['/login', '/elsewhere'] } }],
      ['no-location', { responseHeaders: { 'content-type': 'text/html' } }],
    ] as const) {
      const v = verdictOf({
        ...tp,
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(after, `w-p14-l-${tag}`, over as Partial<WitnessedWireExchange>),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', tag)
    }
  })
})
