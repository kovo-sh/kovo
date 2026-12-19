/**
 * Rung-1 (<5s, $0) guard for C74 M7: the closed `retryDisposition` attribute on the reject lattice.
 *   - totality: every registered reject code (bare and protocol-state prefixed) resolves to exactly one member of the
 *     closed disposition union, and every declared disposition sits on a lattice class that admits it;
 *   - parity: the declared mapping equals the five retry-category sets held before M7;
 *   - Harness Law 3 (no `src/` / `worker/` module imports `retryDispositionOf`) is
 *     `scripts/static-invariants/reject-lattice-retry-disposition.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  classifyKernelRejectCode,
  retryDispositionOf,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  mergeRetryDispositions,
  ORACLE_REJECT_CODE_REGISTRIES,
} from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  type CoachedRetryDisposition,
  RETRY_DISPOSITION_CLASSES,
  type RetryDisposition,
} from '../src/server/verify/leads/reject-codes/types.ts'

const PREFIXED_IDS = [
  'jwt_oauth_bypass',
  'csrf_bypass',
  'serial_twin_race',
  'mixed_op_race',
  'authority_twin_mass_assign',
  'step_up_bypass',
  'protocol_state',
]

const CLOSED: ReadonlySet<RetryDisposition> = new Set<RetryDisposition>([
  'class_default',
  ...(Object.keys(RETRY_DISPOSITION_CLASSES) as CoachedRetryDisposition[]),
])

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

const registeredCodes = (): string[] =>
  ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => [
    ...Object.keys(r.kernel),
    ...Object.keys(r.host),
    ...Object.keys(r.refuted),
  ])

test('totality: every registered code (bare and prefixed) resolves to one closed disposition its class admits', () => {
  const codes = registeredCodes()
  assert.ok(codes.length > 900, `registry scan found only ${codes.length} codes`)
  for (const code of [...codes, ...codes.flatMap(c => PREFIXED_IDS.map(id => `${id}_${c}`))]) {
    const d = retryDispositionOf(code)
    assert.ok(CLOSED.has(d), `${code}: disposition ${d} outside the closed union`)
    if (d === 'class_default') continue
    const admits: readonly string[] = RETRY_DISPOSITION_CLASSES[d]
    assert.ok(
      admits.includes(classifyKernelRejectCode(code)),
      `${code}: ${d} on an incompatible class`,
    )
  }
  for (const code of ['', '   ', 'unregistered_code_x', 'preflight_x', 'guard_anchor_x'])
    assert.equal(retryDispositionOf(code), 'class_default', code)
  assert.equal(
    retryDispositionOf(' Throttled_429 '),
    'transient_glue',
    'normalized like the lattice',
  )
})

test('parity: declared dispositions equal the pre-M7 retry sets exactly', () => {
  const declared = mergeRetryDispositions()
  assert.ok(Object.isFrozen(declared))
  const expected = Object.fromEntries(
    Object.entries(PRE_M7).flatMap(([d, codes]) => codes.map(c => [c, d])),
  )
  assert.deepEqual({ ...declared }, expected)
  for (const [code, d] of Object.entries(expected)) assert.equal(retryDispositionOf(code), d, code)
  // Only the serial-twin spelling of the readback literal carries the disposition (no prefix generalisation).
  assert.equal(retryDispositionOf('mixed_op_race_missing_state_readback'), 'class_default')
})
