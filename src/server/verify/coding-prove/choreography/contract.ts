/**
 * Choreography module contract (`layer: verify`, types only; Golden Architecture Law #8 zero-contention registries).
 *
 * The sends one oracle's round leaves to the host are one module `choreography/families/<name>.choreography.ts`
 * (`export const choreography: Choreography`), never a new row in a per-oracle table. `<name>` is `[a-z][a-z0-9_-]*`, its
 * key is `<name>` with `-` -> `_`, and the key names a settlement arm, a `protocol_state` sub-oracle or a part of the
 * `intra_tenant_rbac` arm ({@link RbacFamilyPart}); any other key is a tsc error in the generated index. `scripts/gen-oracle-module-index.mts --write` discovers every module and
 * regenerates `oracles/generated-oracle-choreographies.ts`.
 *
 * A `legs` module declares WHEN each leg goes out; it never settles. A leg only puts a request on the wire and records
 * it: it returns nothing, so the untouched kernel judges every arm. A `judged` module orders sends that depend on the
 * kernel's last verdict, so it judges as it goes, on the pass's one judge buffer (the arm's builder commits it). Which roles are the host's stays in the route row's
 * `hostRoles`, and a leg sends only a role the round has not bound.
 */
import type { SettlementArm } from './arm-plan.ts'
import type {
  PreProbeWitnessDeps,
  PreProbeWrite,
  RbacArmBrokerDeps,
  RbacCausalArms,
} from './families/rbac-witnesses.choreography.ts'
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import type { JudgeBuffer } from '../projector/judge-buffer.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { ProtocolSubOracle } from '../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'

/** What a leg sends on and records into. */
export interface ChoreographyRound {
  readonly core: ProveHostCore
  readonly state: RoundState
}

/**
 * One host leg and the point of the round it goes out at:
 *  - `after_control`: once the `kovo.diff` `control` phase resolved its exchange, before the call's first `observe`;
 *  - `before_settle`: after the script's last hop, before the arm's builder reads the sealed round.
 */
export type ChoreographyLeg =
  | {
      readonly hook: 'after_control'
      readonly send: (round: ChoreographyRound, control: RecordedProveExchange) => Promise<void>
    }
  | {
      readonly hook: 'before_settle'
      readonly send: (round: ChoreographyRound) => Promise<void>
    }

/** One oracle's host legs, sent in declared order within a hook. */
export interface LegChoreography {
  readonly kind: 'legs'
  readonly legs: readonly ChoreographyLeg[]
}

/** A family whose next send depends on the kernel's last verdict: every evaluation is made once, on `buffer`. */
export interface JudgedChoreography {
  readonly kind: 'judged'
  readonly settle: (
    buffer: JudgeBuffer,
    ctx: RouteSettlementContext,
  ) => Promise<RoundExecutionResult>
}

/**
 * Host reads that witness another family's premise: they send and record only, never a verdict. That family's settlement
 * and the pre-probe spine import the module itself; the generated index only registers it.
 */
export interface WitnessChoreography {
  readonly kind: 'witnesses'
  /** Last before a write probe reaches the wire. */
  readonly beforeProbe: (
    deps: PreProbeWitnessDeps,
    probe: PreProbeWrite,
    round: readonly RecordedProveExchange[],
  ) => Promise<void>
  /** After the probe, before the settlement seals its verdict (`null`: no ledger is bound). */
  readonly beforeVerdict: (
    deps: RbacArmBrokerDeps,
    probe: RecordedProveExchange,
    exchanges: readonly RecordedProveExchange[],
    tenant: string,
    orderOf: () => (persona: string, than: string, tenant: string | null) => boolean,
    marker: string | null,
  ) => Promise<RbacCausalArms | null>
}

export type Choreography = LegChoreography | JudgedChoreography | WitnessChoreography

/** The tenant-wide part of the `intra_tenant_rbac` arm and its witness reads (the arm's C59 sub-oracles are variants). */
export type RbacFamilyPart = 'rbac' | 'rbac_witnesses'

/** What a choreography module may be named after. */
export type ChoreographyKey = SettlementArm | ProtocolSubOracle | RbacFamilyPart
