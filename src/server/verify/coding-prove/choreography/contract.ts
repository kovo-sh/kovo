/**
 * Choreography module contract (`layer: verify`, types only; Golden Architecture Law #8 zero-contention registries).
 *
 * The host legs one oracle's round leaves to the host are one module `choreography/<name>.choreography.ts`
 * (`export const choreography: Choreography`), never a new row in a per-oracle table. `<name>` is `[a-z][a-z0-9_-]*`, its
 * key is `<name>` with `-` -> `_`, and the key names a settlement arm or a `protocol_state` sub-oracle (any other key is
 * a tsc error in the generated index). `scripts/gen-oracle-module-index.mts --write` discovers every module and
 * regenerates `oracles/generated-oracle-choreographies.ts`.
 *
 * A module declares WHEN each leg goes out; it never settles. A leg only puts a request on the wire and records it: it
 * returns nothing, so the untouched kernel judges every arm. Which roles are the host's stays in the route row's
 * `hostRoles`, and a leg sends only a role the round has not bound.
 */
import type { SettlementArm } from '../auto-armer/types.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { ProtocolSubOracle } from '../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'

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
export interface Choreography {
  readonly legs: readonly ChoreographyLeg[]
}

/** What a choreography module may be named after. */
export type ChoreographyKey = SettlementArm | ProtocolSubOracle
