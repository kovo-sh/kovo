/**
 * Zero-hub causal effect modules (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). Each
 * `effects/*-effect.ts` file exports its effect leaf(s) as `definePureEffectModule({ kind, boundary, evaluate })`
 * descriptors; `scripts/gen-causal-effects-index.mts` discovers them at generation time (sorted, duplicate kinds
 * fail closed) into `./generated-effects-index.ts`, so a new effect lands as one new file, never a hand-edited
 * dispatch arm. The kernel itself never discovers anything at run time.
 *
 * Every verdict is a typed discharge (`entropyBits`) or a reject in the evaluator's `CausalRejectCode` /
 * `CausalUnsat` shape (declared structurally here so no effect file imports `evaluator-helpers.ts`: no file cycle).
 */
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'

/** The sealed projection and the claim's probe arm every effect is judged on (a self-controlled leaf binds neither). */
export interface EffectContext {
  readonly projection: FactEvidenceProjection
  readonly probe: CustodyArm
}

/**
 * How an effect controls its own boundary: `dimension`, a dimension-bounded spec's `NegControl` + entitlement; or
 * `effect_controlled`, the leaf carries its own host-minted control twin.
 */
export type EffectBoundary = 'dimension' | 'effect_controlled'

/** The evaluator stage codes an effect leaf may fail in (a subset of `CausalRejectCode`). */
export type EffectRejectCode =
  | 'causal_spec_malformed'
  | 'causal_boundary_uncontrolled'
  | 'causal_effect_unwitnessed'

/** A discharge's module-specific witness beyond `entropyBits` (the default: none). */
type NoEffectWitness = Readonly<Record<never, never>>

/**
 * An effect leaf's pure verdict over one claim: host entropy plus the module's required witness `W` on discharge
 * (e.g. the K4 boundary tier an `oob_callback` leaf derived), else its typed reject (`U`: its unsat).
 */
export type EffectDischarge<U, W extends object = NoEffectWitness> =
  | ({ readonly ok: true; readonly entropyBits: number } & W)
  | { readonly ok: false; readonly rejectCode: EffectRejectCode; readonly unsat: U }

/** One pure algebraic effect: `kind` tags the claim, `evaluate` is a deterministic function of the sealed facts. */
export interface PureEffectModule<
  K extends string,
  C,
  U,
  B extends EffectBoundary = EffectBoundary,
  W extends object = NoEffectWitness,
> {
  readonly kind: K
  readonly boundary: B
  readonly evaluate: (ctx: EffectContext, claim: C) => EffectDischarge<U, W>
}

/**
 * Declares an effect module (the generator's discovery anchor: `kind` must be a string literal on an exported
 * `const`). Freezes the descriptor; the literal `kind` / `boundary` and the claim / unsat types are inferred.
 */
export function definePureEffectModule<
  const K extends string,
  C,
  U,
  const B extends EffectBoundary,
  W extends object = NoEffectWitness,
>(module: PureEffectModule<K, C, U, B, W>): PureEffectModule<K, C, U, B, W> {
  const boundary: EffectBoundary = module.boundary
  switch (boundary) {
    case 'dimension':
    case 'effect_controlled':
      return Object.freeze({ ...module })
    default:
      return assertNeverBoundary(boundary)
  }
}

function assertNeverBoundary(boundary: never): never {
  throw new TypeError(`unknown effect boundary ${JSON.stringify(boundary)}`)
}

/** The claim / unsat / boundary an effect module judges under. */
type AnyEffectModule = PureEffectModule<string, never, unknown>
export type EffectClaimOf<M> = M extends PureEffectModule<string, infer C, unknown> ? C : never
export type EffectUnsatOf<M> = M extends PureEffectModule<string, never, infer U> ? U : never
type EffectBoundaryOf<M> = M extends AnyEffectModule ? M['boundary'] : never
type EffectWitnessOf<M> =
  M extends PureEffectModule<string, never, unknown, EffectBoundary, infer W> ? W : never

/** A kind-keyed registry, re-typed as a mapped type so a kind indexes its own module (correlated dispatch). */
export type EffectRegistryOf<M> = {
  readonly [K in keyof M & string]: PureEffectModule<
    K,
    EffectClaimOf<M[K]>,
    EffectUnsatOf<M[K]>,
    EffectBoundaryOf<M[K]>,
    EffectWitnessOf<M[K]>
  >
}

/** One tagged claim (`{ kind, input }`) per registered kind whose module controls boundary `B`. */
export type EffectClaimUnionOf<M, B extends EffectBoundary> = {
  readonly [K in keyof M & string]: EffectBoundaryOf<M[K]> extends B
    ? { readonly kind: K; readonly input: EffectClaimOf<M[K]> }
    : never
}[keyof M & string]

/**
 * Judges one tagged claim with the registry's module for its `kind`. The registry key is the module's own `kind`, so
 * an unregistered or mis-keyed kind is unreachable under `tsc`; at run time it throws (as `assertNever` does), never
 * judging the claim under another effect.
 */
export function dischargeEffectClaim<M, K extends keyof M & string>(
  registry: EffectRegistryOf<M>,
  ctx: EffectContext,
  claim: { readonly kind: K; readonly input: EffectClaimOf<M[K]> },
): EffectDischarge<EffectUnsatOf<M[K]>, EffectWitnessOf<M[K]>> {
  const module: EffectRegistryOf<M>[K] | undefined = registry[claim.kind]
  if (module === undefined || module.kind !== claim.kind)
    throw new TypeError(`unregistered causal effect ${JSON.stringify(claim.kind)}`)
  return module.evaluate(ctx, claim.input)
}
