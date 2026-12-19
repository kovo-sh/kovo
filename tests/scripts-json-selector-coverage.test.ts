// Static guard: every checked-in `scripts/*.json` is classified in SCRIPTS_JSON_TEST_ROUTING (scoped/kernel-metadata
// with guard suites, or explicitly full-suite), so a new ratchet/baseline JSON never silently escalates every
// migration diff to the whole fast inventory at pre-enqueue, and an unclassified one fails closed with a fix hint.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  preEnqueueContractFailure,
  scriptContractSuites,
} from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import {
  computeImpactedTests,
  importGraphSession,
  listFastTests,
  SCRIPTS_JSON_TEST_ROUTING,
} from '../scripts/lib/test-impact.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const onDisk = readdirSync(join(ROOT, 'scripts'))
  .filter(f => f.endsWith('.json'))
  .map(f => `scripts/${f}`)
  .sort()
const entries = Object.entries(SCRIPTS_JSON_TEST_ROUTING)
const routedTests = entries.flatMap(([file, r]) =>
  r.mode === 'full' ? [] : [{ file, tests: r.tests }],
)
// One import-graph + repo-guard session for every selection here: no case edits the tree between calls.
const graphs = importGraphSession()
const preEnqueue = (changed: string[]) =>
  computeImpactedTests(ROOT, changed, {
    env: {},
    kernelScope: 'pre-enqueue-closure',
    maxClosureRatio: 1,
    graphs,
  })

describe('scripts/*.json pre-enqueue selector coverage', () => {
  it('every scripts/*.json on disk is classified, and no entry is stale', () => {
    const missing = onDisk.filter(f => !Object.hasOwn(SCRIPTS_JSON_TEST_ROUTING, f))
    assert.deepEqual(
      missing,
      [],
      `unclassified scripts/*.json: ${missing.join(', ')}. Add each to SCRIPTS_JSON_TEST_ROUTING in ` +
        "scripts/lib/test-impact-routes.mts as scoped('tests/<guard>.test.ts', ...) for generated " +
        "ratchet/baseline/pending/ledger data, or { mode: 'referrers', tests, reason } for structural config.",
    )
    const stale = entries.map(([f]) => f).filter(f => !onDisk.includes(f))
    assert.deepEqual(
      stale,
      [],
      `stale SCRIPTS_JSON_TEST_ROUTING entries (file gone): ${stale.join(', ')}`,
    )
  })

  it('every guard suite is a live fast test and every full entry states a reason', () => {
    const universe = new Set(listFastTests(ROOT).universe)
    for (const { file, tests } of routedTests) {
      for (const t of tests) {
        assert.ok(existsSync(join(ROOT, t)), `${file}: guard suite ${t} does not exist`)
        assert.ok(
          universe.has(t),
          `${file}: guard suite ${t} is not in the fast-test universe (tier-excluded?)`,
        )
      }
    }
    for (const [file, r] of entries)
      if (r.mode === 'full') assert.ok(r.reason.trim(), `${file}: empty reason`)
    // Structural registries are traced through their referrers (full reverse reach), never the whole inventory.
    for (const file of ['scripts/layer-map.json', 'scripts/brand-registry.json'])
      assert.equal(SCRIPTS_JSON_TEST_ROUTING[file]?.mode, 'referrers', file)
  })

  it('pins data-backed contracts for checker edits and baseline edits', () => {
    for (const [file, route] of entries) {
      if (route.mode !== 'scoped' || route.preEnqueueChecker === null) continue
      const checker = route.preEnqueueChecker
      assert.ok(existsSync(join(ROOT, checker)), `${file}: checker ${checker} does not exist`)
      for (const change of [checker, file]) {
        const selected = scriptContractSuites(ROOT, [change])
        assert.deepEqual(selected.triggers, [change])
        for (const suite of route.tests)
          assert.ok(selected.tests.includes(suite), `${change} selects ${suite}`)
      }
      const failure = preEnqueueContractFailure({
        reason: 'fast-test',
        failedFiles: [...route.tests],
        firstError: '',
      })
      assert.deepEqual(failure?.failedContractSuites, [...route.tests].sort())
      assert.ok(failure?.diagnostics.some(line => line.includes(`${checker} / ${file}`)))
    }
  })

  it('pre-enqueue scopes every routed JSON to its guards (no full inventory); full entries stay FULL', () => {
    const impact = preEnqueue(routedTests.map(r => r.file))
    assert.equal(impact.mode, 'scoped', impact.reason)
    assert.ok(impact.selectedTests.length < impact.fastTestCount, 'not the full inventory')
    const kinds = (m: string) =>
      routedTests.filter(r => SCRIPTS_JSON_TEST_ROUTING[r.file]?.mode === m).length
    assert.ok(
      impact.reason.startsWith(
        `pre-enqueue kernel-closure (0 kernel file(s)) + ${kinds('kernel-metadata')} kernel-metadata file(s) + ` +
          `${kinds('scoped')} scoped-json file(s), graph-scoped: `,
      ),
      impact.reason,
    )
    for (const { file, tests } of routedTests)
      for (const t of tests) assert.ok(impact.selectedTests.includes(t), `${file} selects ${t}`)
    // The merge-gate lane (not only pre-enqueue) always runs this coverage guard for a changed scripts/*.json.
    assert.ok(impact.selectedTests.includes('tests/scripts-json-selector-coverage.test.ts'))
    const scopedOnly = preEnqueue(['scripts/size-baseline.json'])
    assert.equal(scopedOnly.mode, 'scoped', scopedOnly.reason)
    assert.match(scopedOnly.reason, /^pre-enqueue 1 scoped-json file\(s\), graph-scoped: /)
    assert.ok(scopedOnly.selectedTests.includes('tests/suite-governance-ratchets.test.ts'))
    // Kernel/parity suites join only a kernel lane (arch-w0b-kernel-gov may still be always-on as a repo guard).
    assert.equal(scopedOnly.kernelTouched, false, 'no kernel suite')
    for (const [file, r] of entries) {
      if (r.mode !== 'full') continue
      const full = preEnqueue([file])
      assert.equal(full.mode, 'full', file)
      assert.match(full.reason, /^touches full-suite config JSON \(/)
    }
  })

  it('unclassified JSON and non-JSON scripts/** fail closed; the merge train never routes', () => {
    for (const [changed, why] of [
      [
        'scripts/new-thing-baseline.json',
        /^unclassified scripts\/\*\.json \(register it in SCRIPTS_JSON_TEST_ROUTING\)/,
      ],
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

  it('worker preflight (real process) selects a changed JSON guard suite at hop 1', () => {
    const cli = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/lib/preflight-test-select.ts'),
        '--root',
        ROOT,
        '--changed',
        'scripts/handle-leak-baseline.json',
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
    assert.equal(out.hopsByTest['tests/leak-detector-preload.test.ts'], 1)
  })
})
