/**
 * Route settlement contract (`layer: verify`, types only; Golden Architecture Law #8 zero-contention registries).
 *
 * A new oracle family is one route row `oracles/<canonical>.route.ts` (`export const spec: RouteRow` +
 * `export const canSettle: RouteCanSettle`) settling through its arm's preparation and custody builder, never a new arm in the prove-host
 * settlement table (there is none) nor a hand-edited hub. `scripts/gen-oracle-module-index.mts --write` discovers every
 * route row and settlement (AST only, fail closed) and regenerates `oracles/generated-oracle-specs.ts` +
 * `oracles/generated-oracle-settlements.ts`; the merge train regenerates both on a conflict, so parallel oracle lanes
 * never contend on one file.
 *
 * Every resolved settlement arm (`auto-armer/types.ts` `SettlementArm`, a route row's settlement kind) settles one way.
 * Its host preparation `preparations/<name>.ts` (`export const prepare: ArmPrepare`) sends whatever the round still needs,
 * then its custody builder `projector/builders/<name>.ts` (`export const settle: ProjectorSettle`; `<name>` is
 * `[a-z][a-z0-9_-]*`, its arm key is `<name>` with `-` -> `_`), pure and synchronous, settles through the family's
 * `oracles/<family>.projector.ts` (`GENERATED_PROJECTOR_SETTLEMENTS`). Either may sit beside `oracles/<name>.variant.ts` and a
 * companion helper directory `oracles/<name>/{*.obligation.ts,*.variant.ts,owner-binding.ts,reject-notes.ts}`. No arm has an
 * async `oracles/<name>.settle.ts` ({@link RouteSettle}, `GENERATED_ROUTE_SETTLEMENTS`) any more: the
 * `no-async-oracle-adapters` invariant rejects one. A
 * canonical sub-route that orders its own kernel choreography inside a shared kind is a `<name>.variant.ts` its kind's
 * preparation selects on `plan.route.canonical`, never an arm of its own. A settlement settles strictly through the
 * untouched confirmation kernel over the round's recorded exchanges (the script's return value is never consulted).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ResolvedAutoArmerPlan, SettlementArm } from './auto-armer/types.ts'
import type { StoredSinkAttempt } from './auto-armer/families/stored-sink.ts'
import type { ComputeExprReplay } from './projector/builders/compute-expr.ts'
import type { DropWatch } from './projector/builders/blind-exec-sentinel.ts'
import type { EgressDrain } from './projector/builders/egress-exfil.ts'
import type { HeaderContractWitness } from './projector/builders/header-contract.ts'
import type { QueryDiffReplay } from './projector/builders/query-differential.ts'
import type { PreparedAntiAbuse } from './projector/anti-abuse-settlement.ts'
import type { PreparedDisclosure } from './projector/disclosure-settlement.ts'
import type { PreparedExportedArtifact } from './projector/exported-artifact-settlement.ts'
import type { SealedRound } from './projector/sealed-settlement.ts'
import type { VfsReadRun } from './prove-file-boundary-vfs.ts'
import type { SealedBrowserExecRound } from './prove-causal-browser-exec-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { PreparedAnonymousCreate } from './prove-missing-auth-settlement.ts'
import type { ProveOobRoundAttestation } from './prove-oob-custody.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { SealedRoundFacts } from './prove-sealed-round-facts.ts'
import type { TimingDoseCollection } from './prove-timing-dose-settlement.ts'

/**
 * The round a host preparation `preparations/<name>.ts` readies: the host-owned round state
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
 * The generated route-settlement index: the arms still settled by an `oracles/<kind>.settle.ts` (a non-arm key is a tsc
 * error). An absent arm settles through its projector: {@link ArmSettlementTable} is where every arm must have one.
 */
export type RouteSettlementIndex = Readonly<Partial<Record<SettlementArm, RouteSettle>>>

/** What a projector settlement reads: the finished round alone (no prior confirmations, no plaintexts to consume). */
export type ProjectorSettlementContext = Pick<RouteSettlementContext, 'core' | 'state' | 'input'>

/**
 * What the host's preparation step (`preparations/<name>.ts`) did for an arm before its settlement ran:
 *   - `transcript`: any control it sent is an ordinary recorded exchange of the round;
 *   - every other kind: the facts its sends or waits produced that no recorded exchange carries (the bound citation of a
 *     `sensitive_disclosure` round, the host-timed dose trials, the closed drop-tree watch of a `blind_exec_sentinel`
 *     round, the drained OOB callbacks of an `egress_exfil` round, a `browser_exec` round's sealed navigations and its
 *     stored-sink re-arms, a `compute_expr` round's replayed twins and actor boundary, a `query_differential` round's
 *     differential windows, the sensor-fenced re-run of a blind `file_boundary` read, the browser witness of a `header_contract` round, the OOB attestation of a `terminal` round, and the
 *     sealed arms of a `missing_authentication` round: its anti-abuse burst, exported artifact or anonymous create, and every
 *     sealed kernel judgment of a `tenancy` or `intra_tenant_rbac` round).
 */
export type PreparedRound =
  | { readonly kind: 'transcript' }
  | { readonly kind: 'disclosure'; readonly disclosure: PreparedDisclosure }
  | { readonly kind: 'timing_dose'; readonly collection: TimingDoseCollection }
  | { readonly kind: 'drop_watch'; readonly watch: DropWatch }
  | { readonly kind: 'oob_drain'; readonly drain: EgressDrain }
  | {
      readonly kind: 'browser_exec'
      readonly round: SealedBrowserExecRound
      readonly rearmed: readonly StoredSinkAttempt[]
    }
  | { readonly kind: 'compute_expr'; readonly replay: ComputeExprReplay }
  | { readonly kind: 'query_differential'; readonly replay: QueryDiffReplay }
  | { readonly kind: 'file_boundary_vfs'; readonly run: VfsReadRun }
  | { readonly kind: 'header_contract'; readonly witness: HeaderContractWitness }
  | { readonly kind: 'oob_attestation'; readonly attestation: ProveOobRoundAttestation }
  | { readonly kind: 'anti_abuse'; readonly round: PreparedAntiAbuse }
  | { readonly kind: 'exported_artifact'; readonly artifact: PreparedExportedArtifact }
  | { readonly kind: 'anonymous_create'; readonly create: PreparedAnonymousCreate }
  | { readonly kind: 'tenancy' | 'intra_tenant_rbac'; readonly round: SealedRound }

/**
 * A round its arm settles, or one the arm's oracle does not judge: the terminal settlement's, or (an anonymous private
 * read claimed as `missing_authentication --mode read`) the tenancy read kernel's.
 */
export type Preparation =
  | PreparedRound
  | { readonly kind: 'terminal' }
  | { readonly kind: 'tenancy_read' }

/**
 * A migrated arm's host preparation (`preparations/<name>.ts`, `export const prepare: ArmPrepare`): every request its
 * builder's kernel input still needs goes on the wire here, before the builder runs.
 */
export type ArmPrepare = (ctx: RouteSettlementContext) => Promise<Preparation>

/** The generated preparation index: an absent arm settles the round as it was recorded. */
export type ArmPreparationIndex = Readonly<Partial<Record<SettlementArm, ArmPrepare>>>

/** The finished round plus what the host prepared for it. */
export interface PreparedSettlementContext extends ProjectorSettlementContext {
  readonly prepared: PreparedRound
}

/** A migrated arm's settlement (`projector/builders/<name>.ts`): synchronous, so it can neither send nor drain. */
export type ProjectorSettle = (ctx: PreparedSettlementContext) => RoundExecutionResult

/** The generated projector-settlement index: the arms whose custody builder settles through a pure projector. */
export type ProjectorSettlementIndex = Readonly<Partial<Record<SettlementArm, ProjectorSettle>>>

/** Every settlement arm's one settlement: an arm with neither a route nor a projector settlement is a tsc error. */
export type ArmSettlementTable = Readonly<Record<SettlementArm, RouteSettle | ProjectorSettle>>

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
