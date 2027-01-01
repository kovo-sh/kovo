/**
 * The id-addressed sealer's cited effects (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist): a bounded causal effect whose arms are host exchange ids, and its one resolution to sealed arms
 * through the request's `Citation` (`./causal-request-sealer.ts`).
 */
import type { DoseMagnitude, DoseResponseWitness } from '../count-dose.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import {
  baselineTaggedMint,
  type ProjectionDisclosureTarget,
  type ReadDisclosureEffect,
  type ViewerBaseline,
} from '../effects/read-disclosure-effect.ts'
import type { CodecPath } from '../entity-binding.ts'
import type { CausalEffect } from '../evaluator.ts'
import type { CitedDeltaRound } from './authz-causal-bridge.ts'
import { assertNever, type ArmId, type Citation } from './intra-tenant-causal-sealer.ts'

/** A typed state delta with its principal_b create and every round arm cited. */
export interface CitedTypedStateDelta {
  readonly kind: 'typed_state_delta'
  readonly create: ArmId
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
  readonly rounds: readonly CitedDeltaRound[]
  readonly otherWrites: readonly string[]
}
/** One projection target's reads, cited. */
type CitedDisclosureTarget = { readonly [K in keyof ProjectionDisclosureTarget]: ArmId }
type SecretMintDisclosure = Extract<ReadDisclosureEffect, { readonly kind: 'secret_mint' }>
type ProjectionDisclosure = Extract<
  ReadDisclosureEffect,
  { readonly kind: 'projection_differential' }
>
/** A read disclosure with its plant / reads / anon control cited. */
export type CitedReadDisclosure =
  | (Omit<SecretMintDisclosure, 'plant' | 'viewerBaseline' | 'exposure' | 'anonControl'> & {
      readonly plant: ArmId
      readonly viewerBaseline: ViewerBaseline<ArmId>
      readonly exposure: ArmId
      readonly anonControl: ArmId
    })
  | (Omit<ProjectionDisclosure, 'targets'> & {
      readonly targets: readonly [
        CitedDisclosureTarget,
        CitedDisclosureTarget,
        ...CitedDisclosureTarget[],
      ]
    })
/** A dose round with its bracketing reads cited (only a host-randomized dose is representable). */
export type CitedDoseWitness = Omit<DoseResponseWitness, 'baseline' | 'readback' | 'magnitude'> & {
  readonly baseline: ArmId
  readonly readback: ArmId
  readonly magnitude: Extract<DoseMagnitude, { readonly kind: 'host_randomized' }>
}
/** A bounded causal effect, cited. */
export type CitedEffect =
  | CitedTypedStateDelta
  | { readonly kind: 'count_dose'; readonly witness: CitedDoseWitness }
  | { readonly kind: 'read_disclosure'; readonly disclosure: CitedReadDisclosure }

/** Resolves a cited typed state delta's create and every round arm. */
export function typedStateDelta(
  e: CitedTypedStateDelta,
  cite: Citation,
): Extract<CausalEffect, { readonly kind: 'typed_state_delta' }> {
  const rounds = e.rounds.map(r => ({
    mintId: r.mintId,
    baseline: cite.arm(r.baseline),
    write: cite.arm(r.write),
    readback: cite.arm(r.readback),
  }))
  // The generic sealer cites no planted-row anchor: the entity is always a served create.
  const create = cite.arm(e.create)
  const entityOrigin = { kind: 'served_create' } as const
  return { ...e, create, entityOrigin, rounds, otherWrites: cite.ids(e.otherWrites) }
}

/** An observed baseline's read resolved to its sealed arm (an untagged baseline fails in the leaf). */
function viewerBaseline(b: ViewerBaseline<ArmId>, cite: Citation): ViewerBaseline {
  const tagged: ViewerBaseline<ArmId> | undefined = b
  return tagged?.kind === 'observed' ? { kind: 'observed', arm: cite.arm(tagged.arm) } : tagged
}

/** Resolves a cited read disclosure's plant / reads / anon control. */
export function readDisclosure(d: CitedReadDisclosure, cite: Citation): ReadDisclosureEffect {
  const otherWrites = cite.ids(d.otherWrites)
  switch (d.kind) {
    case 'secret_mint': {
      const mint = baselineTaggedMint(d)
      return {
        ...mint,
        plant: cite.arm(mint.plant),
        viewerBaseline: viewerBaseline(mint.viewerBaseline, cite),
        exposure: cite.arm(mint.exposure),
        anonControl: cite.arm(mint.anonControl),
        otherWrites,
      }
    }
    case 'projection_differential': {
      const target = (t: CitedDisclosureTarget): ProjectionDisclosureTarget => ({
        privileged: cite.arm(t.privileged),
        lowBefore: cite.arm(t.lowBefore),
        exposure: cite.arm(t.exposure),
        anonControl: cite.arm(t.anonControl),
      })
      const [a, b, ...rest] = d.targets
      return { ...d, targets: [target(a), target(b), ...rest.map(target)], otherWrites }
    }
    default:
      return assertNever(d)
  }
}

/** Resolves every arm of a cited effect. */
export function effect(e: CitedEffect, cite: Citation): CausalEffect {
  switch (e.kind) {
    case 'typed_state_delta':
      return typedStateDelta(e, cite)
    case 'count_dose': {
      const w = e.witness
      const witness = {
        ...w,
        baseline: cite.arm(w.baseline),
        readback: cite.arm(w.readback),
        doses: cite.ids(w.doses),
        otherWrites: cite.ids(w.otherWrites),
      }
      return { kind: 'count_dose', witness }
    }
    case 'read_disclosure':
      return { kind: 'read_disclosure', disclosure: readDisclosure(e.disclosure, cite) }
    default:
      return assertNever(e)
  }
}
