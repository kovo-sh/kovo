/**
 * The dispatcher pre-check's TP-invariance lane, real processes (split from
 * `tests/kernel-clean-twin-fuzzer-tp-precheck.test.ts`): an untransformed clean twin that confirms rejects.
 */
import { describe, test } from 'node:test'

import { tpPrecheckHarness } from './helpers/tp-invariance-precheck.ts'

describe('cleanTwinFuzzPrecheck TP-invariance lane (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { rejectsConfirming } = tpPrecheckHarness()
  test('an untransformed clean twin that confirms rejects as an FP identity miss (real TP-invariance fuzzer)', () =>
    rejectsConfirming(
      'identity-miss',
      "c === source.fixtures.find(f => f.side === 'fp').source",
      'FP_IDENTITY_MISS',
    ))
})
