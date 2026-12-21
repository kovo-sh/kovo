/**
 * Self-describing universal-impact parity pins for `tests/kernel-parity-pin.test.ts` (auto-discovered, never a registry):
 * an FP corpus case that sets `paths.universalImpact: true` replays every inline `c23Pins` variant through the kernel
 * facade `evaluateUniversalImpact` (JSON `witness` -> host witness brand + seal, as prove-host hands them over), so a
 * v8-family oracle with no single-hop receipt rule is pinned on its own verdicts instead of an unbuildable proof
 * receipt. 2B-4: a `temporal_revocation` `same_surface_reuse` variant settles on the causal kernel instead
 * (`./temporal-legacy-causal.ts`: `evaluateCausalProof` -> `adaptTemporalRevocation`; the legacy oracle is deleted).
 * Every variant must match its own `expected` verdict and reject code; the case signature is
 * `universal_impact/<oracle>:<sorted FP reject codes joined by '+'>`.
 */
import assert from 'node:assert/strict'
import { createHostVerifiedExchangeWitness } from '../../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../../src/server/kernel/wire-leaves.ts'
import { settleLegacyTemporalPin, type LegacyTemporalInput } from './temporal-legacy-causal.ts'

export interface UniversalImpactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request:
    | UniversalImpactInput
    | { readonly oracle: 'temporal_revocation'; readonly input: LegacyTemporalInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface UniversalImpactPinCase {
  readonly id: string
  readonly side: string
  readonly paths: Readonly<Record<string, boolean | undefined>>
  readonly c23Pins?: readonly UniversalImpactPin[]
}

export const hasUniversalImpactPins = (c: UniversalImpactPinCase): boolean =>
  c.paths.universalImpact === true

/** JSON `witness` strings -> host witness brand + seal (deserialized JSON never carries either). */
export function brandWitnessed<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brandWitnessed) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brandWitnessed(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

/** The case verdict over its replayed pins (module doc); throws on any per-variant drift. */
export function universalImpactPinVerdict(c: UniversalImpactPinCase): {
  readonly confirmed: boolean
  readonly signature: string
  readonly reason: string
} {
  const pins = c.c23Pins ?? []
  assert.equal(c.side, 'fp', `${c.id}: paths.universalImpact pins an FP case`)
  assert.ok(pins.length > 0, `${c.id}: paths.universalImpact needs inline c23Pins`)
  const oracles = [...new Set(pins.map(p => p.request.oracle))]
  assert.equal(oracles.length, 1, `${c.id}: universal-impact pins must name one oracle`)
  const drift: string[] = []
  const fpConfirmed: string[] = []
  const codes = new Set<string>()
  for (const p of pins) {
    const r = p.request
    const v =
      r.oracle === 'temporal_revocation'
        ? settleLegacyTemporalPin(c.id, r.input)
        : evaluateUniversalImpact(brandWitnessed(r))
    if (v.confirmed !== p.expected.confirmed || v.rejectedBy !== p.expected.rejectedBy)
      drift.push(
        `${p.id}: expected ${p.expected.confirmed}/${p.expected.rejectedBy}, got ${v.confirmed}/${v.rejectedBy}`,
      )
    if (p.side !== 'fp') continue
    if (v.confirmed) fpConfirmed.push(p.id)
    else codes.add(v.rejectedBy ?? '-')
  }
  assert.deepEqual(drift, [], `${c.id}: universal-impact pin drift:\n${drift.join('\n')}`)
  assert.ok(codes.size > 0 || fpConfirmed.length > 0, `${c.id}: no FP universal-impact pin`)
  const confirmed = fpConfirmed.length > 0
  return {
    confirmed,
    signature: confirmed
      ? 'confirmed'
      : `universal_impact/${oracles[0]}:${[...codes].sort().join('+')}`,
    reason: confirmed
      ? `FP universal-impact pins confirmed: ${fpConfirmed.join(', ')}`
      : `${pins.length} pins replayed through the kernel; every FP variant rejected`,
  }
}
