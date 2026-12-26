/**
 * The dispatcher pre-check's TP-invariance lane, real processes (split from
 * `tests/kernel-clean-twin-fuzzer-tp-precheck.test.ts`): a transformed clean twin that confirms rejects.
 */
import { describe, test } from 'node:test'

import { tpPrecheckHarness } from './helpers/tp-invariance-precheck.ts'

describe('cleanTwinFuzzPrecheck TP-invariance lane (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { rejectsConfirming } = tpPrecheckHarness()
  test('a transformed clean twin that confirms rejects as a mirror-decoy FP (real TP-invariance fuzzer)', () =>
    rejectsConfirming(
      'mirror-decoy',
      '!source.fixtures.some(f => f.source === c)',
      'MIRROR_DECOY_FP',
    ))
})
