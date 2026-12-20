/**
 * Rung-1 (<5s, $0) guard for C74 M7: the closed `retryDisposition` attribute on the reject lattice.
 *   - admission: every declared disposition names a classified reject code whose lattice class admits it;
 *   - parity: the declared mapping equals the five retry-category sets held before M7.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import { mergeRetryDispositions } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  type CoachedRetryDisposition,
  RETRY_DISPOSITION_CLASSES,
} from '../src/server/verify/leads/reject-codes/types.ts'

/** The five retry-category sets held before C74 M7, verbatim. */
const PRE_M7: Readonly<Record<CoachedRetryDisposition, readonly string[]>> = {
  transient_glue: ['throttled_429', 'throttled_503'],
  reanchorable_setup: ['intervening_share_or_grant'],
  window_scheduling: [
    'anon_window_tainted',
    'anon_control_inconclusive',
    'origin_unquiesced',
    'origin_quiesce_uncertain_epoch',
    'foreign_mutations_in_window',
    'foreign_activity_in_window',
    'stale_generation_evidence',
    'intervening_mutation',
    'intervening_mutations_not_excluded',
    'burst_not_concurrent',
    'twin_windows_interleave',
  ],
  owner_seed_absence: ['canary_absent_from_probe_data'],
  state_readback: ['missing_state_readback', 'serial_twin_race_missing_state_readback'],
}

test('admission: every declared disposition names a classified code its lattice class admits', () => {
  for (const [code, d] of Object.entries(mergeRetryDispositions())) {
    assert.ok(isClassifiedRejectCode(code), `${code}: disposition on an unclassified code`)
    const admits: readonly string[] = RETRY_DISPOSITION_CLASSES[d]
    assert.ok(
      admits.includes(classifyKernelRejectCode(code)),
      `${code}: ${d} on an incompatible class`,
    )
  }
})

test('parity: declared dispositions equal the pre-M7 retry sets exactly', () => {
  const declared = mergeRetryDispositions()
  assert.ok(Object.isFrozen(declared))
  const expected = Object.fromEntries(
    Object.entries(PRE_M7).flatMap(([d, codes]) => codes.map(c => [c, d])),
  )
  assert.deepEqual({ ...declared }, expected)
})
