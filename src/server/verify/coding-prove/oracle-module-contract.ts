/**
 * Per-oracle module contract (`layer: verify`, types only; Golden Architecture Law #8 zero-contention registries).
 *
 * A new oracle family is ONE directory `oracles/<id>/` holding two files, never a new arm in the prove-host settlement
 * table nor a hand-edited hub:
 *   - `oracles/<id>/spec.ts`   `export const spec: OracleModuleSpec = { canonicalName: '<id>', aliases: [...] }`
 *   - `oracles/<id>/settle.ts` `export const settle: OracleModuleSettle = async (core, state, input) => ...`
 * `scripts/gen-oracle-module-index.mts --write` discovers every module (AST only, fail closed) and regenerates
 * `oracles/generated-oracle-specs.ts` + `oracles/generated-oracle-settlements.ts`; the merge train regenerates both on
 * a conflict, so parallel oracle lanes never contend on one file. `oracle-module-dispatch.ts` is the one reader.
 *
 * A module settles strictly through the untouched confirmation kernel over the round's recorded exchanges (the script's
 * return value is never consulted), exactly like every built-in settlement arm.
 *
 * A resolved settlement arm (`auto-armer/types.ts` `SettlementArm`) moves out of the prove-host arm table the same way:
 * one flat `oracles/<name>.settle.ts` (`export const settle: RouteSettle`; `<name>` is `[a-z][a-z0-9_-]*`, its arm key
 * is `<name>` with `-` -> `_`), optionally beside `oracles/<name>.variant.ts` and a companion helper directory
 * `oracles/<name>/{*.obligation.ts,*.variant.ts,owner-binding.ts,reject-notes.ts}`. The generator lists it in
 * `GENERATED_ROUTE_SETTLEMENTS`; `route-settlement-dispatch.ts` settles the arm there ahead of any built-in handler.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ResolvedAutoArmerPlan, SettlementArm } from './auto-armer/types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'

/**
 * A module's routing spec. Every name is a lowercase `[a-z][a-z0-9_]*` oracle name (generator-checked: the canonical
 * name equals the module directory, and no name is claimed twice across modules); the dispatch fails closed at load
 * when a name is already a built-in route, a route near-miss, or a kernel v8 family.
 */
export interface OracleModuleSpec {
  readonly canonicalName: string
  /** Further oracle names that settle through this module (`[]` = the canonical name only). */
  readonly aliases: readonly string[]
}

/** A module's round settlement: the kernel verdict over the finished round (never the script's return value). */
export type OracleModuleSettle = (
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
) => Promise<RoundExecutionResult>

/** The generated spec index: one spec per discovered module id. */
export type OracleModuleSpecIndex<Id extends string> = { readonly [K in Id]: OracleModuleSpec }

/** The generated settlement index: exactly one settlement per spec-index id (a missing module file is a tsc error). */
export type OracleModuleSettlementIndex<Id extends string> = {
  readonly [K in Id]: OracleModuleSettle
}

/**
 * The round a flat route settlement `oracles/<name>.settle.ts` settles: the same host-owned state every built-in arm of
 * `prove-host-settlement.ts` closes over, plus the resolved plan that dispatched it.
 */
export interface RouteSettlementContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly input: ProofScriptInput
  readonly usedPlaintexts: Set<string>
  readonly plan: ResolvedAutoArmerPlan
}

/**
 * A flat route settlement (`oracles/<name>.settle.ts`, `export const settle: RouteSettle = async ctx => ...`): settles a
 * resolved arm through the untouched confirmation kernel over the round's recorded exchanges, exactly like a built-in arm.
 */
export type RouteSettle = (ctx: RouteSettlementContext) => Promise<RoundExecutionResult>

/** The generated route-settlement index: keyed by snake_case settlement arm (a non-arm key is a tsc error). */
export type RouteSettlementIndex = Partial<Readonly<Record<SettlementArm, RouteSettle>>>
