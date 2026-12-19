// KERNEL-PARALLELISM-CD c: a confirmation-kernel diff is graph-scoped at pre-enqueue (kernel/parity suite + import
// closure + always-on), while the gate's graph selector (`worker-gate.sh` → gate-graph-select) and the test-impact
// CLI keep it FULL. Runs the real selectors over the real repo graph.
// Sharing one graph session avoids a second cold repo-guard scan if another worktree refreshes the host cache.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { selectMergeGateTests } from '../scripts/lib/gate-graph-select.mts'
import { selectPreEnqueueTests } from '../scripts/lib/pre-enqueue-check.mts'
import {
  computeImpactedTests,
  importGraphSession,
  listFastTests,
} from '../scripts/lib/test-impact.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/oracles/timing-dose.ts'
const KERNEL_SUITE = [
  'tests/kernel-evidence-binding-coverage.test.ts',
  'tests/arch-w0b-kernel-gov.test.ts',
  'tests/arch-w4c1-kernel-purity.test.ts',
  'tests/path-parity.test.ts',
  'tests/kernel-parity-pin.test.ts',
  'tests/kernel-prop/kernel-soundness-fuzz.test.ts',
  'tests/sys-contract-canary.test.ts',
]
const UNRELATED = ['tests/kovo-seed-cli.test.ts', 'tests/telemetry-ui-model.test.ts']
// One import-graph + repo-guard session for every in-process selection here: no case edits the tree between calls.
const graphs = importGraphSession()

describe('kernel pre-enqueue closure scope', () => {
  it('pre-enqueue selects the kernel/parity suite + import closure and skips unrelated UI/seed-CLI suites', () => {
    const { universe } = listFastTests(ROOT)
    // Pin the FULL-fallback ratio: this case checks closure composition, and the live repo's kernel closure share
    // drifts across the 40% default as tests are added (that fallback has its own fixture coverage).
    const sel = selectPreEnqueueTests(ROOT, [KERNEL_FILE], {}, { maxClosureRatio: 1, graphs })
    assert.match(sel.selection, /^scoped: pre-enqueue kernel-closure \(1 kernel file\(s\)\)/)
    const picked = new Set(sel.tests)
    for (const t of KERNEL_SUITE) assert.ok(picked.has(t), `kernel suite test ${t} selected`)
    const suiteRe = /^tests\/(?:kernel-[^/]+|kernel-prop\/[^/]+|[^/]*parity[^/]*)\.test\.ts$/
    for (const t of universe.filter(t => suiteRe.test(t))) assert.ok(picked.has(t), `${t} selected`)
    const impact = computeImpactedTests(ROOT, [KERNEL_FILE], {
      maxClosureRatio: 1,
      env: {},
      kernelScope: 'pre-enqueue-closure',
      graphs,
    })
    assert.ok(impact.closureTests.length > 0, 'the kernel file has TS importers')
    for (const t of [...impact.closureTests, ...impact.opaqueTests]) {
      assert.ok(picked.has(t), `closure/opaque test ${t} selected (never clipped)`)
    }
    for (const t of UNRELATED) {
      assert.ok(universe.includes(t), `${t} is a fast test`)
      assert.ok(!picked.has(t), `${t} sits outside the kernel closure`)
    }
    assert.ok(picked.size < universe.length, 'pre-enqueue does not run the full inventory')
  })

  it('pre-enqueue still fails closed to FULL when the kernel diff also edits a shell entrypoint', () => {
    const sel = selectPreEnqueueTests(ROOT, [KERNEL_FILE, 'scripts/worker-gate.sh'], {}, { graphs })
    assert.match(sel.selection, /^full: touches gate selection machinery: scripts\/worker-gate\.sh/)
    assert.equal(sel.tests.length, listFastTests(ROOT).universe.length)
  })

  it('the gate selector and the test-impact CLI keep kernel diffs FULL', () => {
    const merge = selectMergeGateTests(ROOT, [KERNEL_FILE], 'HEAD')
    assert.deepEqual(
      [merge.kind, merge.reason],
      ['full', `touches confirmation-kernel file: ${KERNEL_FILE}`],
    )
    const cli = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/lib/test-impact.ts'), '--root', ROOT, '--changed', KERNEL_FILE],
      { encoding: 'utf8', env: { ...process.env, KOVO_GATE_FULL: '' }, timeout: 20_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const out = JSON.parse(cli.stdout) as { mode: string; reason: string }
    assert.equal(out.mode, 'full')
    assert.match(out.reason, /touches confirmation-kernel file/)
  })
})
