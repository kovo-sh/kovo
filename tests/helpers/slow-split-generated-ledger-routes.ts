/**
 * Shared ledger expectations for the merge-gate graph-lane suites (`tests/test-impact-generated-ledgers*.test.ts`):
 * each generated ledger / manifest / baseline JSON, its derived route mode, and the governing suites its selection
 * must reach (a `kernel-metadata` route names them; a `referrers` JSON reaches them through its readers), plus the
 * merge-gate graph lane (`kernelScope: 'pre-enqueue-closure'`, as `scripts/lib/gate-graph-select.mts` calls it).
 */
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  computeImpactedTests,
  importGraphSession,
  type ScriptsJsonRoute,
} from '../../scripts/lib/test-impact.ts'

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
/** A move-ledger drop-in as a split stream adds it (`scripts/lib/path-aliases.ts` merges every `*.json` there). */
export const DROP_IN = 'scripts/path-moves.d/ledger-split-example.json'
export const MOVE_SUITES = [
  'tests/arch-suite-bench-scoring-and-move-ledgers.test.ts',
  'tests/arch-w4d-closeout.test.ts',
  'tests/conserved-mass-live-shim-split.test.ts',
  'tests/conserved-mass-baseline-pooling.test.ts',
]
export const EXPECTED: Readonly<
  Record<string, { mode: ScriptsJsonRoute['mode']; tests: string[] }>
> = {
  'scripts/evidence-view-pending.json': {
    mode: 'referrers',
    tests: ['tests/kernel-evidence-view-firewall.test.ts'],
  },
  'scripts/bl-heuristic-baseline.json': {
    mode: 'referrers',
    tests: [
      'tests/bl-factory-ranker-and-ratchet.test.ts',
      'tests/bl-ledger-baseline-identity.test.ts',
      'tests/bl-definition-vs-reference-inventory.test.ts',
    ],
  },
  'scripts/path-moves.json': { mode: 'referrers', tests: MOVE_SUITES },
  [DROP_IN]: { mode: 'referrers', tests: MOVE_SUITES },
  'scripts/kernel-manifest.json': {
    mode: 'kernel-metadata',
    tests: [
      'tests/kernel-parity-pin.test.ts',
      'tests/kernel-split-manifest-scc-planner.test.ts',
      'tests/layering-and-static-analysis-architecture.test.ts',
    ],
  },
  'scripts/size-baseline.json': {
    mode: 'referrers',
    tests: ['tests/suite-governance-ratchets.test.ts'],
  },
}
/** One import-graph + repo-guard session per test process: no suite importing this edits the tree between calls. */
export const graphs = importGraphSession()
export const gateLane = (changed: string[]) =>
  computeImpactedTests(ROOT, changed, {
    env: {},
    kernelScope: 'pre-enqueue-closure',
    maxClosureRatio: 1,
    graphs,
  })
