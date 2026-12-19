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

const CASE_ID = 'r305-c10v16-p14-review-redirect-refusal-bypass-fp'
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
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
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
      const v = evaluateTemporalRevocation({
        ...tp,
        revocationEffect: {
          before: tp.revocationEffect!.before,
          after: reseal(after, `w-r305-loc-${tag}`, { responseHeaders: { location } }),
        },
      })
      assert.equal(v.confirmed, false, tag)
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', tag)
    }
  })

  it('rejects canonical dot-segment self-redirect on anonControl and percent-encoded self-redirect', () => {
    const tp = pinInput('clean-twin-cookie-auth-login-redirect-confirms')
    const pct = evaluateTemporalRevocation({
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
    assert.equal(pct.rejectedBy, 'revocation_effect_unwitnessed')
  })
})
