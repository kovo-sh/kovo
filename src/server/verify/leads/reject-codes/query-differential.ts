import type { OracleRejectCodes } from './types.ts'

/** `query_differential` oracle reject codes (`kernel/oracles/query-differential.ts`). */
export const QUERY_DIFFERENTIAL_REJECT_CODES: OracleRejectCodes = {
  registry: 'query-differential',
  kernel: {
    // query_differential: the host re-sends nested (ABBA) rounds with freshly minted operands itself.
    arms_not_nested: 'flash_suppliable',
    same_request_repeats: 'flash_suppliable',
    // Arms carry different word-token multisets (a token search ranks them apart): re-mint a token-symmetric pair.
    operand_token_asymmetry: 'flash_suppliable',
    // QA-C60-D6BF58B14D: a round's separating operands are not host-minted canaries: re-send with booleanPair /
    // booleanOperands handles (the host replays its own fresh second pair).
    operand_not_host_fresh: 'flash_suppliable',
    // QA-B5CBADA71 n3: a response that repeats a JSON key has two readings: missing evidence, never a refutation.
    response_duplicate_key: 'inconclusive',
  },
  host: {},
  refuted: {
    baseline_error: true,
    error_only_evidence: true,
    false_arm_error: true,
    false_arm_not_error: true,
    false_arm_unstable: true,
    identical_error_envelopes: true,
    identical_true_false: true,
    intentional_query_dsl_slot: true,
    non_repeatable_pair: true,
    same_request_arms: true,
    true_arm_replays_baseline: true,
    true_not_baseline_equivalent: true,
    volatile_only_divergence: true,
  },
}
