/** Main's tests/QUARANTINE.json holding the auto-quarantine entries of `gens` (flaky-quarantine-sweep tests). */
import type { QuarantineDoc } from '../../scripts/lib/flaky-auto-quarantine.mts'
import type { QuarantineGen } from '../../scripts/lib/flaky-quarantine-sweep.mts'
import { flakyStream } from '../../scripts/lib/flaky-test-ledger.mts'

export function quarantineDocOf(gens: readonly QuarantineGen[]): QuarantineDoc {
  return {
    version: 1,
    maxQuarantinedCases: 0,
    entries: gens.flatMap(g =>
      g.cases.map(testName => ({
        file: g.test,
        testName,
        ownerStream: flakyStream(g.test),
        reason: 'auto-quarantine: FLAKY 1/3 base re-runs (merge-batch)',
        expires: g.expiresAt.slice(0, 10),
        autoQuarantine: {
          kind: 'flaky' as const,
          quarantinedAt: g.quarantinedAt,
          expiresAt: g.expiresAt,
          ledgerRef: 'flaky-tests.jsonl#x',
        },
      })),
    ),
  }
}
