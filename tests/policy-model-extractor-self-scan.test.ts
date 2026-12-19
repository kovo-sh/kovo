/**
 * Polyglot Policy Model & Role-Restriction Premise Extractor over Kovo's own `src/` tree: a large non-target codebase
 * must yield zero policy leads. Isolated in its own file because the source scan dominates the extractor suites'
 * runtime. Shared fixtures: `tests/helpers/policy-model-fixtures.ts`.
 *
 * Fixed-cost corpus: the scan runs under the extractor's own operator byte budget (`limits.maxTotalBytes`), so the walk
 * reads its tier-ordered prefix (every handler-shaped file first, then server-tier files in walk order) exactly as on
 * any over-budget target repo. An unbounded scan of the live tree grows with every merge (26 MB / 1,956 files:
 * ~12 s CPU and a ~1.8 GB heap against the fast runner's 2,048 MB heap cap), and ~3x host-load slowdown pushed it past
 * the 55 s per-file wall budget. The bounded scan costs about a third of that, independent of repo growth.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import test from 'node:test'
import { usePolicySyntaxIndex } from './helpers/policy-model-fixtures.ts'

const { extractPolicyModel } = usePolicySyntaxIndex()

/** Source chars the self-scan reads: covers every handler-shaped (tier 0, ~1.8 MiB) `src/` file plus a server prefix. */
const SELF_SCAN_MAX_TOTAL_BYTES = 8 * 1024 * 1024

test("Kovo's own src/ yields zero policy leads (no false positives on a large non-target codebase)", () => {
  const m = extractPolicyModel({
    repoRoot: join(import.meta.dirname, '..', 'src'),
    env: {},
    limits: { maxTotalBytes: SELF_SCAN_MAX_TOTAL_BYTES },
  })
  assert.ok(m.filesScanned > 500, 'the source walk actually covered a large slice of src/')
  assert.ok(
    m.rules.length > 0,
    'the corpus still exercises rule extraction (non-vacuous zero-lead check)',
  )
  assert.deepEqual(
    m.missingGuardLeads.map(l => `${l.file}#${l.enclosingSymbol}`),
    [],
  )
})
