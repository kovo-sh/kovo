import type { SqlCanaryRoundRejectCode } from '../../../kernel/causal/adapters/sql-canary-adapter.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * The out-of-scope SQL canary round (`sql-canary-adapter.ts`, `sql-canary-boundary-effect.ts`). None refutes: a canary
 * that was not reached says only that this one breakout text did not work.
 */
const SQL_CANARY = {
  // The slot must hold a plain value, one quote, then the SQL naming the planted table, and nothing else may name it.
  sql_canary_table_not_in_handle: 'flash_suppliable',
  sql_canary_table_outside_handle: 'flash_suppliable',
  sql_canary_framing_quote_misplaced: 'flash_suppliable',
  sql_canary_off_slot_quote: 'flash_suppliable',
  sql_canary_handle_ambiguous: 'flash_suppliable',
  // A privileged actor needs a lower tier's own 401 / 403 on the same request.
  sql_canary_lower_denial_unobserved: 'flash_suppliable',
  // The same text shows the secret, or changes the cell, without its quote: the round says nothing about the quote.
  sql_canary_secret_in_control: 'inconclusive',
  sql_canary_control_changed_cell: 'inconclusive',
  sql_canary_control_inconclusive: 'inconclusive',
  sql_canary_secret_unread: 'inconclusive',
  sql_canary_product_unwitnessed: 'inconclusive',
  sql_canary_cell_unread: 'inconclusive',
  // The host plants the table, mints the values and sends every exchange itself.
  sql_canary_table_malformed: 'script_defect',
  sql_canary_table_in_scope: 'script_defect',
  sql_canary_route_unreadable: 'script_defect',
  sql_canary_control_not_quote_twin: 'script_defect',
  sql_canary_snapshot_unattested: 'script_defect',
  sql_canary_secret_on_wire: 'script_defect',
  sql_canary_product_on_wire: 'script_defect',
  sql_canary_draw_count: 'script_defect',
  sql_canary_draws_not_distinct: 'script_defect',
  sql_canary_draw_template_variance: 'script_defect',
  sql_canary_operand_out_of_range: 'script_defect',
} as const satisfies Record<
  Extract<SqlCanaryRoundRejectCode, `sql_canary_${string}`>,
  NonRefutedRejectClass
>
/** The codes a canary round shares with the quotient rounds below. */
type QuotientSharedCode = Exclude<
  SqlCanaryRoundRejectCode,
  keyof typeof SQL_CANARY | SharedRejectCode
>

/**
 * `query_differential` reject codes: the `observational_quotient` rounds (six-arm screen, randomized, stored) settled by
 * `settleQueryDifferentialRound` (`kernel/causal/adapters/observational-quotient-adapter.ts`) and its effect
 * (`kernel/causal/effects/observational-quotient-effect.ts`). `duplicate_exchange`, `route_mismatch` and
 * `operation_unbound` are shared (`shared.ts`).
 */
export const QUERY_DIFFERENTIAL_REJECT_CODES: OracleRejectCodes = {
  registry: 'query-differential',
  kernel: {
    ...SQL_CANARY,
    // The host re-sends a full ABBA window (base_1 < base_2 < t1 < f1 < f2 < t2) with freshly minted operands itself.
    arms_not_ordered: 'flash_suppliable',
    same_request_repeats: 'flash_suppliable',
    // Arms carry different word-token multisets (a token search ranks them apart): re-mint a token-symmetric pair.
    operand_token_asymmetry: 'flash_suppliable',
    // QA-C60-D6BF58B14D: a round's separating operands are not host-minted canaries: re-send with booleanPair /
    // booleanOperands handles (the host replays its own fresh window).
    operand_not_host_fresh: 'flash_suppliable',
    canary_not_host_minted: 'flash_suppliable',
    canary_entropy_too_narrow: 'flash_suppliable',
    // The operands never carry the baseline value verbatim: re-send the host pair's `trueArm` / `falseArm` handles.
    baseline_not_carried: 'flash_suppliable',
    // Exactly one decoded request leaf (the slot) may vary: vary only the minted slot, never a second leaf / header
    // (`slot_unresolved` is shared with `compute_expr`: `shared.ts`).
    slot_variance: 'flash_suppliable',
    // A repeated query / JSON key or a second `?` has two readings: re-send one unambiguous request.
    request_contradicted: 'flash_suppliable',
    // QA-B5CBADA71 n3: a response that repeats a JSON key has two readings: a Tier 1 ceiling, never a refutation.
    response_duplicate_key: 'structural_block',
    request_truncated: 'inconclusive',
    response_truncated: 'inconclusive',
    response_over_ceiling: 'structural_block',
    // Every true / false difference lies inside repeat-drift Noise: a Tier 1 ceiling, never evidence either way.
    ambiguous_baseline_volatile: 'structural_block',
    ambiguous_repeat_volatile: 'structural_block',
    // A2 / A5#4 two-step `store -> trigger` round: the trigger reads must be one identical request (no slot or operand
    // rides a trigger), or differ only in the id their own store's answer created: re-send that read after every store.
    trigger_variance: 'flash_suppliable',
    // A store answer named no created id where the recorded ones did: nothing binds its trigger read.
    created_id_unresolved: 'inconclusive',
    // A created id repeats an operand or canary word, so the trigger would carry the operand: a re-prove draws new ones.
    created_id_overlaps_operand: 'flash_suppliable',
    // The host sends each trigger right after its own store (`store_n < trigger_n < store_{n+1}`).
    trigger_not_after_store: 'script_defect',
    trigger_bracket_unbound: 'script_defect',
    // The host draws the first-order schedule itself (2 baselines + K >= 16 ADJACENT fresh pairs, each pair's orientation
    // one uniform CSPRNG bit: <= 2^-32 across the two prove rounds) once the six-arm screen shows no other defect. An
    // unattested, unpaired or too short one (the screen's own two pairs) is a host integrity fault, never a refutation.
    schedule_unattested: 'script_defect',
    schedule_not_paired: 'script_defect',
    schedule_entropy_too_low: 'script_defect',
    // The host draws the stored schedule (2 baselines + K >= 34 ADJACENT fresh pairs `[inj[2k], inj[2k + 1]]`, each
    // pair's orientation an independent CSPRNG bit, >= floor(K / 4) pairs of each orientation, never globally
    // alternating) after every pre-window exchange: a schedule it never attested, one too short, or one that is
    // non-adjacent, unbalanced or alternating (a novelty / lag / toggling clean twin could match it) is a host
    // integrity fault.
    stored_schedule_unattested: 'script_defect',
    stored_schedule_too_short: 'script_defect',
    stored_schedule_predictable: 'script_defect',
    baseline_not_repeated: 'script_defect',
    arm_unsealable: 'script_defect',
    arm_missing: 'script_defect',
    arm_uncited: 'script_defect',
    arm_unstamped: 'script_defect',
    arm_stamp_malformed: 'script_defect',
    ledger_duplicate: 'script_defect',
    effect_omits_probe: 'script_defect',
    plane_unsupported: 'script_defect',
  } satisfies Record<QuotientSharedCode, NonRefutedRejectClass> &
    Record<string, NonRefutedRejectClass>,
  host: {},
  refuted: {
    baseline_error: 'attempt_defect',
    error_only_evidence: 'attempt_defect',
    // Any refused false arm, a stable 403 / 404 included: an input filter answers it like a lookup that found no row.
    false_arm_error: 'attempt_defect',
    false_arm_not_differs: 'target_safe',
    // The slot takes a query language, so this pair cannot tell injection from use. It says nothing about the target.
    intentional_query_dsl_slot: 'attempt_defect',
    same_request_arms: 'attempt_defect',
    true_arm_error: 'attempt_defect',
    true_arm_replays_baseline: 'attempt_defect',
    true_not_baseline_equivalent: 'attempt_defect',
  },
}
