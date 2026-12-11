/**
 * Rejection fidelity for inline `query_differential` / `compute_expr` kernel custody (`ctx.prove.booleanDiff` /
 * `ctx.prove.injection`).
 *
 * Failure class: a kernel custody rejection still emitted its claim, so the script settled as a generic
 * `oracle_failed` (`structural_diff` / `host_evaluated_expression`) and the kernel's exact reasonCode was erased.
 * A rejected custody verdict records no claim and relays the EXACT kernel reasonCode as a code-shaped token.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { kernelCustodyRejectionToken } from '../src/server/verify/inline/verify-prove-handlers-differential.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
/** verify-runner's code-shaped preflight token contract (`PREFLIGHT_REJECTED_BY_RE`). */
const RELAY_TOKEN_RE = /^[a-z][a-z0-9_]{1,47}$/

const QUERY_DIFF_CODES = [
  'malformed_input',
  'input_over_cap',
  'duplicate_exchange',
  'route_mismatch',
  'same_request_arms',
  'true_arm_replays_baseline',
  'baseline_error',
  'identical_error_envelopes',
  'true_not_baseline_equivalent',
  'identical_true_false',
  'volatile_only_divergence',
  'non_repeatable_pair',
  'false_arm_unstable',
  'false_arm_error',
  'false_arm_not_error',
] as const
const COMPUTE_EXPR_CODES = [
  'malformed_input',
  'input_over_cap',
  'duplicate_exchange',
  'challenge_trivial',
  'challenge_product_mismatch',
  'challenge_not_distinct',
  'route_mismatch',
  'control_not_prior',
  'answer_in_request',
  'challenge_not_sent',
  'control_lacks_literal',
  'control_not_ok',
  'probe_not_ok',
  'answer_in_benign_control',
  'raw_expression_echoed',
  'stale_answer_cross_talk',
  'challenge_unsolved',
  'single_challenge_only',
  'origin_mismatch',
  'order_violation',
  'inert_control_missing',
  'inert_control_evaluated',
  'answer_in_baseline',
  'eval_request_carries_expr',
  'operand_outside_expr',
] as const

const outcome = (family: NonAuthzCustodyOutcome['family'], reasonCode: string, confirmed = false) =>
  ({
    family,
    oracle: family,
    confirmed,
    reasonCode,
    reason: reasonCode,
    witnessId: null,
    missingEvidence: [],
  }) as const

describe('inline kernel custody token: exact reasonCode survives the SDK preflight relay', () => {
  test('every query_differential / compute_expr code round-trips within the relay token contract', () => {
    for (const [family, codes] of [
      ['query_differential', QUERY_DIFF_CODES],
      ['compute_expr', COMPUTE_EXPR_CODES],
    ] as const) {
      for (const code of codes) {
        const token = kernelCustodyRejectionToken(outcome(family, code))
        assert.ok(token && RELAY_TOKEN_RE.test(token), `${family}:${code} -> ${token}`)
        assert.ok(token.endsWith(`_kernel_${code}`), `${family}:${code} -> ${token}`)
      }
    }
    assert.equal(
      kernelCustodyRejectionToken(outcome('query_differential', 'confirmed', true)),
      null,
    )
    assert.equal(kernelCustodyRejectionToken(outcome('timing_dose', 'flat_dose')), null)
    assert.equal(kernelCustodyRejectionToken(null), null)
  })

  test('a real query_differential kernel rejection keeps its exact code end to end', () => {
    let seq = 0
    const ex = (id: string, q: string) => ({
      exchangeId: id,
      seq: ++seq,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/items?q=${q}`,
      status: 200,
      requestHeaders: null,
      requestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ rows: [{ id: 1, name: 'alpha' }] }),
    })
    const k = dispatchNonAuthzCustody({
      family: 'query_differential',
      input: {
        vulnClass: 'sqli_boolean',
        baseline: ex('b', 'base'),
        pair1: { trueStep: ex('t1', 'true1'), falseStep: ex('f1', 'false1') },
        pair2: { trueStep: ex('t2', 'true2'), falseStep: ex('f2', 'false2') },
      },
    })
    assert.equal(k.confirmed, false)
    const token = kernelCustodyRejectionToken(k)
    assert.equal(token, `qdiff_kernel_${k.reasonCode}`)
    assert.ok(RELAY_TOKEN_RE.test(token!), token ?? '')
  })
})
