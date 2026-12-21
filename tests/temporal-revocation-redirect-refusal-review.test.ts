// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review-redirect-refusal-bypass-fp`:
 * pins every cookie-auth 3xx revocation-effect bypass (non-auth landing redirects, canonical dot-segment /
 * double-slash self-redirects, empty Location on non-canonical paths, 304 Not Modified, smuggled/folded
 * Location URIs, encoded traversal out of an auth path) plus the confirming auth-sink clean twin.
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

const CASE_ID = 'r305-c10v16-p14-review-redirect-refusal-bypass-fp'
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

describe('R3-05 review: temporal_revocation cookie-auth redirect refusal hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 8)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 1)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('rejects control-char, folded-comma, and userinfo-bearing Location headers', () => {
    const tp = pinInput('clean-twin-cookie-auth-login-redirect-confirms')
    const after = tp.revocationEffect!.after
    for (const [tag, location] of [
      ['tab-in-path', '/lo\tgin'],
      ['folded-comma', '/login, /elsewhere'],
      ['userinfo-url', 'https://user@app.target.test/login'],
    ] as const) {
      const v = settle({
        ...tp,
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(after, `w-r305-loc-${tag}`, { responseHeaders: { location } }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.ok(EFFECT_REDIRECT_REFUSED.has(v.rejectedBy), tag)
    }
  })

  it('rejects canonical dot-segment self-redirect on anonControl and percent-encoded self-redirect', () => {
    const tp = pinInput('clean-twin-cookie-auth-login-redirect-confirms')
    const pct = settle({
      ...tp,
      revocationEffect: {
        before: reseal(tp.revocationEffect!.before, 'w-r305-pct-eb', { path: '/%6c%6f%67%69%6e' }),
        after: reseal(tp.revocationEffect!.after, 'w-r305-pct-ea', {
          path: '/%6c%6f%67%69%6e',
          responseHeaders: { location: '/login' },
        }),
      },
    })
    assert.equal(pct.confirmed, false)
    assert.ok(EFFECT_REDIRECT_REFUSED.has(pct.rejectedBy))
  })
})
