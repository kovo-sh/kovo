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
 * Every resolved settlement arm (`choreography/arm-plan.ts` `SettlementArm`, a route row's settlement kind) settles one way.
 * Its host preparation `preparations/<name>.ts` (`export const prepare: ArmPrepare<E>`) sends whatever the round still needs,
 * then its custody builder `projector/builders/<name>.ts` (`export const settle: ProjectorSettle<E>`; `<name>` is
 * `[a-z][a-z0-9_-]*`, its arm key is `<name>` with `-` -> `_`), pure and synchronous, judges on the kernel through
 * `projector/kernel-kis-judge.ts` (`GENERATED_PROJECTOR_SETTLEMENTS`). Either may sit beside `oracles/<name>.variant.ts` and a
 * companion helper directory `oracles/<name>/{*.obligation.ts,*.variant.ts,owner-binding.ts,reject-notes.ts}`. A settlement
 * under `oracles/` is rejected by the generator and the `no-async-oracle-adapters` invariant. A
 * canonical sub-route that orders its own kernel choreography inside a shared kind is a `<name>.variant.ts` its kind's
 * preparation selects on `plan.route.canonical`, never an arm of its own. A settlement settles strictly through the
 * untouched confirmation kernel over the round's recorded exchanges (the script's return value is never consulted).
 *
 * The sends an oracle's round leaves to the host are a `choreography/families/<name>.choreography.ts` module
 * (`choreography/contract.ts`), discovered into `oracles/generated-oracle-choreographies.ts`.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ResolvedAutoArmerPlan, SettlementArm } from './choreography/arm-plan.ts'
import type { Choreography, ChoreographyKey } from './choreography/contract.ts'
import type { SettlementPhase } from './choreography/spine.ts'
import type { GENERATED_PROJECTOR_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import type { ArmedAuthContract } from './prove-auth-contract-arms.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProofRoundEnvelope } from './prove-round-envelope.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { SealedRoundFacts } from './prove-sealed-round-facts.ts'

/**
 * The round a host preparation `preparations/<name>.ts` readies: the host-owned round state
 * `prove-host-settlement.ts` closes over, plus the resolved plan that dispatched it.
 */
export interface RouteSettlementContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly input: ProofScriptInput
  readonly usedPlaintexts: Set<string>
  readonly plan: ResolvedAutoArmerPlan
}

/** What a projector settlement reads: the finished round alone (no prior confirmations, no plaintexts to consume). */
export type ProjectorSettlementContext = Pick<RouteSettlementContext, 'core' | 'state' | 'input'>

/** The evidence of an arm whose whole kernel input is the round as recorded (a control its preparation sent included). */
export interface TranscriptRound {
  readonly kind: 'transcript'
}

/**
 * What a preparation made of the round: its arm's evidence `E`, the facts its sends, waits or kernel evaluations produced
 * that no recorded exchange carries, or a single-hop auth round the terminal settlement judges, its host arms sent.
 */
export type Preparation<E> =
  | { readonly kind: 'ready'; readonly evidence: E }
  | { readonly kind: 'terminal'; readonly armed: ArmedAuthContract }

/** The finished round, the evidence `E` its preparation readied, and its envelope, sealed once that preparation had ended. */
export interface PreparedSettlementContext<E> extends ProjectorSettlementContext {
  readonly prepared: E
  readonly envelope: ProofRoundEnvelope
}

/**
 * An arm's host preparation (`preparations/<name>.ts`, `export const prepare: ArmPrepare<E>`): every request its builder's
 * kernel input still needs goes on the wire here, before the builder runs.
 */
export type ArmPrepare<E> = (ctx: RouteSettlementContext) => Promise<Preparation<E>>

/** An arm's settlement (`projector/builders/<name>.ts`): synchronous, so it can neither send nor drain. */
export type ProjectorSettle<E> = (ctx: PreparedSettlementContext<E>) => RoundExecutionResult

/** One settlement arm over its own evidence: the builder reads exactly what its preparation readied. */
export interface ArmLifecycle<E> {
  readonly prepare: ArmPrepare<E>
  readonly settle: ProjectorSettle<E>
}

/** The generated projector-settlement index: the arms whose custody builder settles through a pure projector. */
export type ProjectorSettlementIndex = Readonly<
  Partial<Record<SettlementArm, ProjectorSettle<never>>>
>

/** The evidence a builder declares it reads (one declaring none settles the recorded round). */
type EvidenceOf<S> = S extends (ctx: infer C) => unknown
  ? C extends { readonly prepared: infer E }
    ? E
    : TranscriptRound
  : never

/** Every arm's evidence, read off its generated builder: an arm no builder settles is a tsc error here. */
export type ArmEvidence = {
  readonly [A in SettlementArm]: EvidenceOf<(typeof GENERATED_PROJECTOR_SETTLEMENTS)[A]>
}

/** The generated preparation index: an arm without one, or one readying other evidence than its builder reads, is a tsc error. */
export type ArmPreparationIndex = {
  readonly [A in SettlementArm]: ArmPrepare<ArmEvidence[A]>
}

/** Every settlement arm's one settlement. */
export type ArmSettlementTable = { readonly [A in SettlementArm]: ProjectorSettle<ArmEvidence[A]> }

/** The generated choreography index: an oracle without a module leaves no leg to the host; an unknown key is a tsc error. */
export type ChoreographyIndex = Readonly<Partial<Record<ChoreographyKey, Choreography>>>

/**
 * A route row's universal candidate predicate (`oracles/<canonical>.route.ts`, `export const canSettle`): whether a
 * universal `kovo-run --prove` round (no `<oracle>` token) settles through this oracle as a candidate, read ONLY from
 * host-sealed facts (mint kinds, param names, the bound slots and arms). Never a verdict: every candidate still
 * settles through the untouched kernel, and only a kernel confirmation stands.
 */
export type RouteCanSettle = (facts: SealedRoundFacts) => boolean

/** One mode of an oracle a universal round claims, settled as `--prove <oracle> --mode <mode>` would be. */
export interface OracleModeClaim {
  /** The registry mode; `null`: the route's `defaultMode`. */
  readonly mode: string | null
  /** What its settlement sends: every read-only one settles before any that writes, and a fork-disposing one last. */
  readonly phase: SettlementPhase
}

/**
 * A route row's or v8 candidate's universal settlement modes (`export const admitModes`, optional): every registry mode
 * the round's own host-sealed facts name (a mint, a param name, the tagged slots, the probe's decoded operation). Read only
 * where `canSettle` holds. Like {@link RouteCanSettle} it only picks what the untouched kernel judges.
 */
export type RouteAdmitModes = (facts: SealedRoundFacts) => readonly OracleModeClaim[]

/** The generated mode index: every candidate of {@link RouteCanSettleIndex} (one exporting none claims its default). */
export type RouteAdmitModesIndex = Readonly<Record<string, RouteAdmitModes>>

/** The single mode `protocol_state` reads off the round until it exports `admitModes` too (EFP Wave 2). */
export type RouteSelectMode = (facts: SealedRoundFacts) => string | null

/** The generated candidate-predicate index: every route row's `canSettle`, keyed by canonical name in menu order. */
export type RouteCanSettleIndex = Readonly<Record<string, RouteCanSettle>>

/**
 * A kernel v8 family's universal candidate (`oracles/<family>.candidate.ts`: `export const canSettle: RouteCanSettle` +
 * `export const roleSlots: UniversalRoleSlots`): a family no route row claims that a universal round still settles,
 * through its own declared terminal path, once the arms its ONE `kovo.prove` call marked carry the family's kernel role
 * fields (`roleSlots`: marked arm -> kernel role field). The generator lists its `canSettle` in
 * `GENERATED_ROUTE_CAN_SETTLE` after every route row and its `roleSlots` in `GENERATED_CANDIDATE_ROLE_SLOTS`. A family
 * with its own route row (`economic_conservation.route.ts`) exports `roleSlots` there instead.
 */
export type UniversalRoleSlots = Readonly<Record<'setup' | 'control' | 'probe', string>>

/** The generated v8-candidate role-slot index, keyed by kernel v8 family name. */
export type CandidateRoleSlotsIndex = Readonly<Record<string, UniversalRoleSlots>>
