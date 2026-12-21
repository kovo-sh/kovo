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
import {
  EFFECT_REDIRECT_REFUSED,
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-c10v16-p14-cosmetic-edit-not-disable-fp'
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
const verdictOf = (input: TemporalRevocationInput) => settle(input)
/** Re-seal one arm with field overrides (fresh witness id, same seq unless overridden). */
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
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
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
    // An account disable with no fresh-login refusal is a host refusal before the kernel reads any effect.
    assert.equal(v.rejectedBy, 'fresh_login_denied_missing')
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
    assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy))
  })

  it('a 401 anonymous control binds no redirect target: the login-challenge grammar judges the 3xx effect', () => {
    // 2B-4: the legacy oracle refused any 3xx effect beside a non-redirected anonymous control. The causal kernel
    // credits an account-scoped login challenge there (the reviewed causal TP
    // `p2-2bpre4k4-login-challenge-302-denied-after-tp`), so this variant now confirms. A redirect anonymous control
    // still binds the effect to its exact auth sink (the review-3 `saml-proto-vs-bare` FP).
    const tp = pinInput('clean-twin-account-disable-redirect-to-anon-login-target-confirms')
    const anon401 = reseal(tp.anonControl, 'w-p14-z-anon', {
      status: 401,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"unauthenticated"}',
    })
    assert.equal(verdictOf({ ...tp, anonControl: anon401 }).confirmed, true)
    // A non-challenge redirect target stays refused beside the same 401 anonymous control.
    const after = reseal(tp.revocationEffect!.after, 'w-p14-z-ea', {
      responseHeaders: { location: '/settings/billing' },
    })
    const v = verdictOf({
      ...tp,
      anonControl: anon401,
      revocationEffect: { before: tp.revocationEffect!.before, after },
    })
    assert.equal(v.confirmed, false)
    assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), `${v.rejectedBy}`)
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
      assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), tag)
    }
  })
})
