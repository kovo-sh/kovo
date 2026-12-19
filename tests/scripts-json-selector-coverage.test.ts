// Static guard: every checked-in `scripts/*.json` gets a DERIVED data route (`dataFileRoute`, no per-file table):
// structural config runs FULL, the kernel manifest is kernel metadata, and every other baseline / ledger is traced
// through its readers (the checker naming it, or the shell entry passing it to the unconditional static phase), so a
// new ratchet JSON never needs registering and never escalates a migration diff to the whole fast inventory, while a
// JSON nothing reads fails closed to FULL.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  computeImpactedTests,
  dataFileRoute,
  importGraphSession,
} from '../scripts/lib/test-impact.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const STRUCTURAL = ['scripts/brand-registry.json', 'scripts/layer-map.json']
const onDisk = readdirSync(join(ROOT, 'scripts'))
  .filter(f => f.endsWith('.json'))
  .map(f => `scripts/${f}`)
  .sort()
const traced = onDisk.filter(f => dataFileRoute(f)?.mode === 'referrers')
// One import-graph + repo-guard session for every selection here: no case edits the tree between calls.
const graphs = importGraphSession()
const preEnqueue = (changed: string[]) =>
  computeImpactedTests(ROOT, changed, {
    env: {},
    kernelScope: 'pre-enqueue-closure',
    maxClosureRatio: 1,
    graphs,
  })

describe('scripts/*.json derived selector routing', () => {
  it('every scripts/*.json on disk derives a route: structural FULL, manifest metadata, the rest traced', () => {
    for (const f of onDisk) {
      const route = dataFileRoute(f)
      const want = STRUCTURAL.includes(f)
        ? 'full'
        : f === 'scripts/kernel-manifest.json'
          ? 'kernel-metadata'
          : 'referrers'
      assert.equal(route?.mode, want, f)
    }
    assert.ok(traced.length > 0, 'the checkout ships traced baseline JSONs')
    // A drop-in of a `<name>.d/` directory is traced too; build inputs and deeper nesting are not routed data.
    assert.equal(dataFileRoute('scripts/path-moves.d/split-x.json')?.mode, 'referrers')
    for (const f of [
      'scripts/package.json',
      'scripts/tsconfig.json',
      'scripts/lib/nested.json',
      'scripts/a.d/b/c.json',
    ])
      assert.equal(dataFileRoute(f), undefined, f)
  })

  it('pre-enqueue scopes every traced JSON to its readers (one reader each, no full inventory)', () => {
    const impact = preEnqueue(traced)
    assert.equal(impact.mode, 'scoped', impact.reason)
    assert.ok(impact.selectedTests.length < impact.fastTestCount / 2, impact.reason)
    assert.match(
      impact.reason,
      new RegExp(`^pre-enqueue ${traced.length} scoped-json file\\(s\\), graph-scoped: `),
    )
    assert.equal(impact.kernelTouched, false, 'baseline JSONs never widen to the kernel suite')
    // The reader's direct suite runs (size-baseline.json's checker is exercised by its ratchet suite).
    const size = preEnqueue(['scripts/size-baseline.json'])
    assert.equal(size.mode, 'scoped', size.reason)
    assert.ok(size.selectedTests.includes('tests/suite-governance-ratchets.test.ts'))
    const prose = preEnqueue(['scripts/prose-coaching-baseline.json'])
    assert.equal(prose.mode, 'scoped', prose.reason)
    assert.ok(prose.selectedTests.includes('tests/check-prose-coaching-ratchet.test.ts'))
    for (const file of STRUCTURAL) {
      const full = preEnqueue([file])
      assert.equal(full.mode, 'full', file)
      assert.match(full.reason, /^touches full-suite config JSON \(/)
    }
  })

  it('an unread JSON, nested / non-JSON scripts/**, and the merge train fail closed', () => {
    for (const [changed, why] of [
      ['scripts/new-thing-baseline.json', /^data JSON has no reader outside tests\//],
      ['scripts/lib/nested-baseline.json', /non-TS script, shell, or config/],
      ['scripts/new-config.yaml', /non-TS script, shell, or config/],
      ['scripts/worker-gate.sh', /gate selection machinery/],
    ] as const) {
      const impact = preEnqueue([changed])
      assert.equal(impact.mode, 'full', changed)
      assert.match(impact.reason, why)
    }
    const train = computeImpactedTests(ROOT, ['scripts/size-baseline.json'], { env: {}, graphs })
    assert.equal(train.mode, 'full')
    assert.match(train.reason, /non-TS script, shell, or config/)
  })

  it('worker preflight (real process) reaches a changed baseline JSON reader suite', () => {
    const cli = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/lib/preflight-test-select.ts'),
        '--root',
        ROOT,
        '--changed',
        'scripts/size-baseline.json',
        '--jobs',
        '1',
        '--budget-ms',
        '600000',
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_FAST_TEST_TIMINGS: 'off' }, timeout: 20_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const out = JSON.parse(cli.stdout) as { mode: string; hopsByTest: Record<string, number> }
    assert.equal(out.mode, 'scoped')
    assert.ok(out.hopsByTest['tests/suite-governance-ratchets.test.ts'] !== undefined, cli.stdout)
  })
})
