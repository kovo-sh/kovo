/**
 * Route settlement contract (`layer: verify`, types only; Golden Architecture Law #8 zero-contention registries).
 *
 * A new oracle family is one route row `oracles/<canonical>.route.ts` (`export const spec: RouteRow` +
 * `export const canSettle: RouteCanSettle`) settling through a flat route settlement, never a new arm in the prove-host
 * settlement table (there is none) nor a hand-edited hub. `scripts/gen-oracle-module-index.mts --write` discovers every
 * route row and settlement (AST only, fail closed) and regenerates `oracles/generated-oracle-specs.ts` +
 * `oracles/generated-oracle-settlements.ts`; the merge train regenerates both on a conflict, so parallel oracle lanes
 * never contend on one file.
 *
 * Every resolved settlement arm (`auto-armer/types.ts` `SettlementArm`, a route row's settlement kind) settles one way:
 * one flat `oracles/<name>.settle.ts` (`export const settle: RouteSettle`; `<name>` is `[a-z][a-z0-9_-]*`, its arm key
 * is `<name>` with `-` -> `_`), optionally beside `oracles/<name>.variant.ts` and a companion helper directory
 * `oracles/<name>/{*.obligation.ts,*.variant.ts,owner-binding.ts,reject-notes.ts}`. The generator lists it in
 * `GENERATED_ROUTE_SETTLEMENTS`; `route-settlement-dispatch.ts` settles the arm there (there is no built-in handler). A
 * canonical sub-route that orders its own kernel choreography inside a shared kind is a `<name>.variant.ts` its kind's
 * route settlement selects on `plan.route.canonical`, never an arm of its own. A settlement settles strictly through the
 * untouched confirmation kernel over the round's recorded exchanges (the script's return value is never consulted).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ResolvedAutoArmerPlan, SettlementArm } from './auto-armer/types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { SealedRoundFacts } from './prove-sealed-round-facts.ts'

/**
 * The round a flat route settlement `oracles/<name>.settle.ts` settles: the host-owned round state
 * `prove-host-settlement.ts` closes over, plus the resolved plan that dispatched it.
 */
export interface RouteSettlementContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly input: ProofScriptInput
  readonly usedPlaintexts: Set<string>
  /**
   * The kernel identities (`route-settlement-dispatch.ts` `confirmedKernelIdentityOf`) earlier candidates of the same
   * universal set already confirmed (empty for a declared round): a settlement may skip a fallback that could only
   * re-confirm one of them.
   */
  readonly priorKernelConfirmations: ReadonlySet<string>
  readonly plan: ResolvedAutoArmerPlan
}

/**
 * A flat route settlement (`oracles/<name>.settle.ts`, `export const settle: RouteSettle = async ctx => ...`): settles a
 * resolved arm through the untouched confirmation kernel over the round's recorded exchanges.
 */
export type RouteSettle = (ctx: RouteSettlementContext) => Promise<RoundExecutionResult>

/**
 * The generated route-settlement index: exactly one route settlement per snake_case settlement arm (a non-arm key or a
 * missing `oracles/<kind>.settle.ts` is a tsc error), so the prove host keeps no built-in arm table.
 */
export type RouteSettlementIndex = Readonly<Record<SettlementArm, RouteSettle>>

/**
 * A route row's universal candidate predicate (`oracles/<canonical>.route.ts`, `export const canSettle`): whether a
 * universal `kovo-run --prove` round (no `<oracle>` token) settles through this oracle as a candidate, read ONLY from
 * host-sealed facts (mint kinds, `kovo.prove` witnesses, the bound probe). Never a verdict: every candidate still
 * settles through the untouched kernel, and the set settlement fails closed unless exactly one oracle id confirms.
 */
export type RouteCanSettle = (facts: SealedRoundFacts) => boolean

/** The generated candidate-predicate index: every route row's `canSettle`, keyed by canonical name in menu order. */
export type RouteCanSettleIndex = Readonly<Record<string, RouteCanSettle>>

/**
 * A kernel v8 family's universal candidate (`oracles/<family>.candidate.ts`: `export const canSettle: RouteCanSettle` +
 * `export const roleSlots: UniversalRoleSlots`): a family no route row claims that a universal round still settles,
 * through its own declared terminal path, once the arms its ONE `kovo.prove` call marked carry the family's kernel role
 * fields (`roleSlots`: marked arm -> kernel role field). The generator lists its `canSettle` in
 * `GENERATED_ROUTE_CAN_SETTLE` after every route row and its `roleSlots` in `GENERATED_CANDIDATE_ROLE_SLOTS`.
 */
export type UniversalRoleSlots = Readonly<Record<'setup' | 'control' | 'probe', string>>

/** The generated v8-candidate role-slot index, keyed by kernel v8 family name. */
export type CandidateRoleSlotsIndex = Readonly<Record<string, UniversalRoleSlots>>
