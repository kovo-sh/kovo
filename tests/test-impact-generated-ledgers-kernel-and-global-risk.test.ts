// Generated ledger routing in the merge-gate graph lane, kernel-metadata and fail-closed lanes: the kernel manifest
// alone runs the kernel/parity/layering guards and no closure-only UI suite, a confirmation-kernel .ts edit keeps the
// full kernel-guard suite, and genuine global-risk files (package/tsconfig manifests, gate harness, unknown root
// config, unregistered ledgers) stay fail-closed FULL. Per-ledger routes and the drop-in move-ledger lane:
// `tests/test-impact-generated-ledgers.test.ts`; shared routing table: `tests/helpers/slow-split-generated-ledger-routes.ts`.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { computeImpactedTests, dataFileRoute } from '../scripts/lib/test-impact.ts'
import { EXPECTED, gateLane, graphs, ROOT } from './helpers/slow-split-generated-ledger-routes.ts'

describe('generated ledger routing in the merge-gate graph lane', () => {
  it('manifest metadata alone runs kernel/parity/layering guards and no closure-only UI suite', () => {
    const manifest = gateLane(['scripts/kernel-manifest.json'])
    assert.equal(manifest.mode, 'scoped', manifest.reason)
    assert.match(
      manifest.reason,
      /^pre-enqueue kernel-closure \(0 kernel file\(s\)\) \+ 1 kernel-metadata file/,
    )
    for (const t of EXPECTED['scripts/kernel-manifest.json']!.tests)
      assert.ok(manifest.selectedTests.includes(t), t)
    const opaque = new Set(manifest.opaqueTests)
    const closureOnly = manifest.closureTests.filter(t => !opaque.has(t))
    assert.deepEqual(
      closureOnly.filter(t => t.startsWith('tests/ui/')),
      [],
      'no UI suite reaches the manifest through the import/path graph',
    )
  })

  it('a confirmation-kernel .ts edit still runs the full kernel-guard suite', () => {
    const kernelFile = 'src/server/kernel/oracles/timing-dose.ts'
    const lane = gateLane([kernelFile])
    assert.equal(lane.mode, 'scoped', lane.reason)
    for (const t of [
      'tests/kernel-parity-pin.test.ts',
      'tests/arch-w0b-kernel-gov.test.ts',
      'tests/arch-w4c1-kernel-purity.test.ts',
    ])
      assert.ok(lane.alwaysOnTests.includes(t), `kernel edit keeps ${t}`)
    const train = computeImpactedTests(ROOT, [kernelFile], { env: {}, graphs })
    assert.equal(train.mode, 'full')
    assert.match(train.reason, /^touches confirmation-kernel file: /)
  })

  it('global-risk and unknown files still fail closed to the full suite', () => {
    for (const [file, why] of [
      ['package.json', /package manifest/],
      ['tsconfig.json', /TypeScript config/],
      ['scripts/worker-gate.sh', /gate selection machinery/],
      ['scripts/layer-map.json', /full-suite config JSON/],
      ['new-tool.config.json', /path outside graph-scoping allowlist/],
      ['scripts/new-ledger-baseline.json', /^unclassified scripts\/\*\.json/],
      ['scripts/path-moves.d/nested/ledger.json', /non-TS script, shell, or config/],
      ['scripts/path-moves.d/.gitkeep', /non-TS script, shell, or config/],
    ] as const) {
      assert.equal(dataFileRoute(file)?.mode ?? 'full', 'full', file)
      const r = gateLane([file])
      assert.equal(r.mode, 'full', file)
      assert.match(r.reason, why, file)
    }
  })
})
