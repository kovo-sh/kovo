import { ECON_ROLES } from '../../../kernel/support/hydrate-3.ts'
import type { ConservationRejectCode } from '../../../kernel/oracles/conservation.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

/** A kernel role field's `checkRecord` label: `baselineReadback` -> `baseline_readback` (`checkConservationWindow`). */
const recordLabelOf = (role: string): string =>
  [...role].map(c => (c >= 'A' && c <= 'Z' ? `_${c.toLowerCase()}` : c)).join('')

/**
 * The templated `checkRecord` (`kernel/oracles/family-2.ts`) codes over every `ECON_ROLES` readback label: an absent or
 * id-less record is host-suppliable evidence the script did not bind; an unsigned record, or one whose timestamp or
 * host signature fails verification, is an integrity failure (never retryable evidence).
 */
const ECON_RECORD_CHECK_CODES: Readonly<Record<string, NonRefutedRejectClass>> = Object.fromEntries(
  ECON_ROLES.flatMap(([role]) => {
    const l = recordLabelOf(role)
    return [
      [`missing_${l}_record`, 'flash_suppliable'],
      [`empty_${l}_id`, 'flash_suppliable'],
      [`unsigned_${l}_record`, 'integrity'],
      [`invalid_${l}_timestamp`, 'integrity'],
      [`invalid_${l}_signature`, 'integrity'],
    ] as const
  }),
)

const REFUTED = {
  async_mutation_unsettled: true,
  burst_conserved: 'target_safe',
  burst_delta_not_unit_multiple: true,
  burst_delta_outside_admitted_range: true,
  burst_insufficient_successes: true,
  conservation_leaf_missing_or_non_numeric: true,
  serial_twin_no_success: true,
  serial_twin_no_unit_effect: true,
  serial_twin_unreconciled: true,
  twins_start_state_mismatch: true,
  unattributed_heterogeneous_commits: true,
} as const satisfies Partial<Record<ConservationRejectCode, RefutedReading>>

const KERNEL = {
  // C23 W0 conservation / temporal-revocation oracles: a missing twin / control, or a scheduling artifact (non-concurrent
  // burst, interleaved windows, unexcluded intervening writes), is retryable host-suppliable evidence, never a refutation.
  intervening_mutations_not_excluded: 'flash_suppliable',
  missing_serial_twin: 'flash_suppliable',
  missing_concurrent_burst: 'flash_suppliable',
  burst_not_concurrent: 'flash_suppliable',
  twin_windows_interleave: 'flash_suppliable',
  // R305-CW-CRITICAL: a sequential "burst" or an unsettled tail read (lagging replica) is a scheduling artifact.
  burst_not_overlapping: 'flash_suppliable',
  after_read_unsettled: 'flash_suppliable',
  invalid_leaf_path: 'integrity',
  twin_size_out_of_bounds: 'integrity',
  read_surface_mismatch: 'integrity',
  twin_workload_mismatch: 'integrity',
  mutation_is_read_surface: 'integrity',
  // BH6-C23: cross-persona conservation reads / a revocation event not bound to the replayed principal are mis-bound evidence.
  read_binding_mismatch: 'integrity',
  ...ECON_RECORD_CHECK_CODES,
} as const satisfies Record<
  Exclude<ConservationRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** `economic_conservation` oracle reject codes (`kernel/oracles/conservation.ts`). */
export const CONSERVATION_REJECT_CODES: OracleRejectCodes = {
  registry: 'conservation',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
