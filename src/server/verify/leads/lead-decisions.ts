/**
 * What the wire selector (`lead-admission.ts`) decided about one rejected proof attempt, for the run timeline. It mirrors
 * the branch the selector took and decides nothing itself.
 */
import type { WireLeadDrop } from './lead-admission.ts'

interface DecidedAttempt {
  readonly kisSnapshotId: string
  readonly oracle: string
  readonly reasonCode: string
  /** Null when the probe names no operation the host can bind. */
  readonly origin: string | null
  readonly operationKey: string | null
  readonly probeExchangeId: string | null
}
type LeadDisposition =
  /** `alternate`: it rides a kept lead of the same operation as a further witness. */
  | { readonly disposition: 'kept' | 'alternate' }
  | {
      readonly disposition: 'dropped'
      readonly dropReason: WireLeadDrop
      /** The token behind `reject_code_unregistered`; null for every other reason. */
      readonly unregisteredCode: string | null
    }
export type WireLeadDecision = DecidedAttempt & LeadDisposition

/** The scalars of the selector's row summary a decision keeps. */
interface DecidedRow {
  readonly id: string
  readonly oracle: string
  readonly reasonCode: string
  readonly bound: {
    readonly origin: string
    readonly operationKey: string
    readonly probeExchangeId: string
  } | null
}

export const leadDecisionOf = (
  row: DecidedRow,
  disposition: LeadDisposition,
): WireLeadDecision => ({
  kisSnapshotId: row.id,
  oracle: row.oracle,
  reasonCode: row.reasonCode,
  origin: row.bound?.origin ?? null,
  operationKey: row.bound?.operationKey ?? null,
  probeExchangeId: row.bound?.probeExchangeId ?? null,
  ...disposition,
})
