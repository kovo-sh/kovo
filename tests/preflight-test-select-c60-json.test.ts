// C60-MIGRATION-SPEEDUP a: the pre-enqueue selector graph-traces the generated kernel-baseline/pending JSONs and the
// parity corpus/pin JSONs (kernel/parity suite + manifest readers + their own readers) instead of escalating to the
// whole fast inventory, while every other scripts/** file and the merge train stay fail-closed FULL.
// Every selection here runs over the same unchanged tree, so one shared `importGraphSession()` builds the repo import
// graph once and each change set is queried against it (the production selectors run unchanged).
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { selectPreEnqueueTests } from '../scripts/lib/pre-enqueue-check.mts'
import {
  computeImpactedTests,
  importGraphSession,
  listFastTests,
} from '../scripts/lib/test-impact.ts'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_ORACLE = 'src/server/kernel/oracles/timing-dose.ts'
const PENDING = 'scripts/evidence-view-pending.json'
const METADATA_JSONS = [
  PENDING,
  'scripts/evidence-binding-baseline.json',
  'scripts/kernel-seq-window-baseline.json',
  'scripts/kernel-manifest.json',
]
const GUARDS = [
  'tests/kernel-evidence-view-firewall.test.ts',
  'tests/kernel-parity-pin.test.ts',
  'tests/kernel-evidence-binding-coverage.test.ts',
  'tests/kernel-seq-window-guard.test.ts',
]
const firstJson = (dir: string): string =>
  `${dir}/${
    readdirSync(join(ROOT, dir))
      .filter(f => f.endsWith('.json'))
      .sort()[0]!
  }`
const graphs = importGraphSession()
const preEnqueue = (changed: string[], maxClosureRatio?: number) =>
  computeImpactedTests(ROOT, changed, {
    env: {},
    kernelScope: 'pre-enqueue-closure',
    graphs,
    ...(maxClosureRatio === undefined ? {} : { maxClosureRatio }),
  })

// Derive the per-host repo-guard cache ONCE up front so the first selector case does not pay the cold lane-parallel
// scan inside its own timeout.
repoGuardTests(ROOT)
const corpusJson = firstJson('tests/parity/corpus')
const pinJson = firstJson('tests/parity/pin-signatures')
const SCOPED_CHANGES = [METADATA_JSONS, [corpusJson], [pinJson]]

describe('pre-enqueue routing of C60 kernel-metadata JSONs', () => {
  it('evidence-view-pending.json + a kernel oracle is scoped: guards + parity pin + oracle closure, not FULL', () => {
    // The live kernel-oracle closure share drifts around the 40% ratio fallback (own fixture coverage); pin it here.
    const impact = preEnqueue([PENDING, KERNEL_ORACLE], 1)
    assert.equal(impact.mode, 'scoped', impact.reason)
    assert.match(
      impact.reason,
      /^pre-enqueue kernel-closure \(1 kernel file\(s\)\) \+ 1 kernel-metadata file\(s\), /,
    )
    const picked = new Set(impact.selectedTests)
    for (const t of GUARDS) assert.ok(picked.has(t), `${t} selected`)
    const oracleOnly = preEnqueue([KERNEL_ORACLE], 1)
    assert.ok(oracleOnly.closureTests.length > 0, 'the kernel oracle has TS importers')
    for (const t of oracleOnly.selectedTests)
      assert.ok(picked.has(t), `oracle closure test ${t} kept`)
    assert.ok(picked.size < impact.fastTestCount, 'not the full inventory')
    // At the default ratio the JSON never decides FULL: only the closure-ratio fallback may.
    const dflt = preEnqueue([PENDING, KERNEL_ORACLE])
    if (dflt.mode === 'full') assert.match(dflt.reason, /^impacted closure .* exceeds 40%/)
    // The pre-enqueue entrypoint itself runs the same scoped selection.
    const sel = selectPreEnqueueTests(
      ROOT,
      [PENDING, KERNEL_ORACLE],
      {},
      { maxClosureRatio: 1, graphs },
    )
    assert.match(sel.selection, /^scoped: pre-enqueue kernel-closure/)
    for (const t of GUARDS) assert.ok(sel.tests.includes(t), `${t} run`)
  })

  it('the kernel-metadata JSONs and parity corpus/pin files are scoped and always run the parity pin', () => {
    const corpus = corpusJson
    for (const changed of SCOPED_CHANGES) {
      const impact = preEnqueue(changed, 1)
      const label = changed.join(',')
      assert.equal(impact.mode, 'scoped', `${label}: ${impact.reason}`)
      assert.match(
        impact.reason,
        new RegExp(` \\+ ${changed.length} kernel-metadata file\\(s\\), `),
      )
      for (const t of changed === METADATA_JSONS ? GUARDS : GUARDS.slice(0, 2))
        assert.ok(impact.selectedTests.includes(t), `${label} runs ${t}`)
      if (changed[0] === corpus)
        assert.ok(
          impact.closureTests.includes('tests/kernel-parity-pin.test.ts'),
          'parity pin observes the corpus through the graph, not only via the always-on suite',
        )
    }
  })

  it('gate machinery, shell scripts, full/unclassified scripts JSONs, and other parity paths still fail closed to FULL', () => {
    for (const [changed, why] of [
      [['scripts/worker-gate.sh'], /gate selection machinery: scripts\/worker-gate\.sh/],
      [[PENDING, 'scripts/worker-gate.sh'], /gate selection machinery: scripts\/worker-gate\.sh/],
      [['scripts/sim-gate.sh'], /non-TS script, shell, or config/],
      [['scripts/layer-map.json'], /full-suite config JSON \(architecture layer DAG/],
      [['scripts/new-ratchet-baseline.json'], /unclassified scripts\/\*\.json/],
      [['tests/parity/golden-oss-transcripts/x.json'], /parity corpus \(tests\/parity\/\*\*\)/],
    ] as const) {
      const impact = preEnqueue([...changed], 1)
      assert.equal(impact.mode, 'full', changed.join(','))
      assert.match(impact.reason, why)
    }
    const sel = selectPreEnqueueTests(ROOT, ['scripts/worker-gate.sh'], {}, { graphs })
    assert.match(sel.selection, /^full: /)
    assert.equal(sel.tests.length, listFastTests(ROOT).universe.length)
  })

  it('shell-invoked and check-* scripts are graph-scoped through their importers and entrypoint spawners', () => {
    for (const file of ['scripts/kovo-dispatch.mjs', 'scripts/check-kernel-evidence-firewall.ts']) {
      const impact = preEnqueue([file], 1)
      assert.equal(impact.mode, 'scoped', `${file}: ${impact.reason}`)
      assert.ok(impact.selectedTests.length < impact.fastTestCount, impact.reason)
    }
  })

  it('the merge train (test-impact CLI, real process) keeps every kernel-metadata JSON FULL', () => {
    const cli = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/lib/test-impact.ts'),
        '--root',
        ROOT,
        '--changed',
        METADATA_JSONS.join(','),
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_GATE_FULL: '' }, timeout: 20_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const out = JSON.parse(cli.stdout) as { mode: string; reason: string }
    assert.equal(out.mode, 'full')
    assert.match(out.reason, /touches (?:non-TS script|gate\/runner\/selector tooling)/)
  })
})
