/**
 * Self-describing universal-impact parity pins for `tests/kernel-parity-pin.test.ts` (auto-discovered, never a registry):
 * a TP or FP corpus case that sets `paths.universalImpact: true` replays every inline `c23Pins` variant through the kernel
 * facade `evaluateUniversalImpact` (JSON `witness` -> host witness brand + seal, as prove-host hands them over), so a
 * v8-family oracle with no single-hop receipt rule is pinned on its own verdicts instead of an unbuildable proof
 * receipt. 2B-4: a `temporal_revocation` `same_surface_reuse` variant settles on the causal kernel instead
 * (`./temporal-legacy-causal.ts`: `evaluateCausalProof` -> `adaptTemporalRevocation`; the legacy oracle is deleted).
 * Every variant must match its own `expected` verdict and reject code (`foldPinVariants`, shared by the sibling
 * self-describing routes): an FP case's signature is `universal_impact/<oracle>:<sorted FP reject codes joined by '+'>`,
 * a TP case confirms only when every `tp` variant confirms and no `fp` variant does.
 */
import assert from 'node:assert/strict'
import {
  createHostVerifiedExchangeWitness,
} from '../../src/server/kernel/support/host-exchange-witness.ts'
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
/** The envelope every self-describing parity corpus case shares. */
export interface SelfDescribingPinCase {
  readonly id: string
  readonly side: string
  readonly paths: Readonly<Record<string, boolean | undefined>>
}
interface UniversalImpactPinCase extends SelfDescribingPinCase {
  readonly c23Pins?: readonly UniversalImpactPin[]
}
export interface PinCaseVerdict {
  readonly confirmed: boolean
  readonly signature: string
  readonly reason: string
}
/** One replayed variant: its pinned expectation beside the kernel's verdict. */
export interface ReplayedPinVariant {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  readonly got: { readonly confirmed: boolean; readonly rejectedBy: string | null }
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

/**
 * The case verdict over its replayed variants; throws on any per-variant drift and on a case without a variant of its
 * own side. `stage` prefixes the FP signature's sorted reject codes; `route` names the route in messages.
 */
export function foldPinVariants(
  c: SelfDescribingPinCase,
  route: string,
  stage: string,
  variants: readonly ReplayedPinVariant[],
): PinCaseVerdict {
  const { id, side } = c
  if (side !== 'tp' && side !== 'fp') throw new Error(`${id}: ${route} pins a TP or FP case`)
  const drift = variants
    .filter(
      ({ expected: e, got: g }) => g.confirmed !== e.confirmed || g.rejectedBy !== e.rejectedBy,
    )
    .map(
      ({ id: v, expected: e, got: g }) =>
        `${v}: expected ${e.confirmed}/${e.rejectedBy}, got ${g.confirmed}/${g.rejectedBy}`,
    )
  assert.deepEqual(drift, [], `${id}: ${route} pin drift:\n${drift.join('\n')}`)
  assert.ok(
    variants.some(v => v.side === side),
    `${id}: no ${side.toUpperCase()} ${route} pin`,
  )
  const fps = variants.filter(v => v.side === 'fp')
  const fpConfirmed = fps.filter(v => v.got.confirmed).map(v => v.id)
  const tpRejected = variants.filter(v => v.side === 'tp' && !v.got.confirmed)
  const codes = (vs: readonly ReplayedPinVariant[]): string =>
    `${stage}${[...new Set(vs.map(v => v.got.rejectedBy ?? '-'))].sort().join('+')}`
  if (side === 'tp') {
    // A confirming FP variant must fail a TP case too, never ride along as its confirmation.
    assert.deepEqual(fpConfirmed, [], `${id}: FP ${route} pins confirmed`)
    const confirmed = tpRejected.length === 0
    return {
      confirmed,
      signature: confirmed ? 'confirmed' : codes(tpRejected),
      reason: confirmed
        ? `${variants.length} pins replayed through the kernel; every TP variant confirmed`
        : `TP ${route} pins rejected: ${tpRejected.map(v => v.id).join(', ')}`,
    }
  }
  const confirmed = fpConfirmed.length > 0
  return {
    confirmed,
    signature: confirmed ? 'confirmed' : codes(fps),
    reason: confirmed
      ? `FP ${route} pins confirmed: ${fpConfirmed.join(', ')}`
      : `${variants.length} pins replayed through the kernel; every FP variant rejected`,
  }
}

/** The case verdict over its replayed pins (module doc); throws on any per-variant drift. */
export function universalImpactPinVerdict(c: UniversalImpactPinCase): PinCaseVerdict {
  const pins = c.c23Pins ?? []
  assert.ok(pins.length > 0, `${c.id}: paths.universalImpact needs inline c23Pins`)
  const oracles = [...new Set(pins.map(p => p.request.oracle))]
  assert.equal(oracles.length, 1, `${c.id}: universal-impact pins must name one oracle`)
  const variants = pins.map(({ id, side, expected, request: r }): ReplayedPinVariant => {
    const v =
      r.oracle === 'temporal_revocation'
        ? settleLegacyTemporalPin(c.id, r.input)
        : evaluateUniversalImpact(brandWitnessed(r))
    return { id, side, expected, got: { confirmed: v.confirmed, rejectedBy: v.rejectedBy } }
  })
  return foldPinVariants(c, 'universal-impact', `universal_impact/${oracles[0]}:`, variants)
}
