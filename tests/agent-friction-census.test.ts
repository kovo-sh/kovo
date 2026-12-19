import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = fileURLToPath(new URL('../scripts/agent-friction-census.mts', import.meta.url))
const DIGEST_SCHEMA = 'kovo.bench-trajectory-digest/v1'
const DAY_MS = 86_400_000

interface RunSpec {
  app: string
  runDir: string
  proveCalls: number | null
  proveResult?: [string, number][]
  rejects?: [string, number][]
}

function run(spec: RunSpec) {
  return {
    app: spec.app,
    runDir: spec.runDir,
    trajectory: spec.proveCalls === null ? null : { proveCalls: spec.proveCalls },
    topRejectReasons: (spec.rejects ?? []).map(([reasonCode, count]) => ({ reasonCode, count })),
    sdkFriction:
      spec.proveCalls === null
        ? null
        : {
            proveResult: {
              total: 0,
              byReason: (spec.proveResult ?? []).map(([reason, count]) => ({
                reason,
                count,
                sampleTurns: [],
              })),
            },
          },
  }
}

function put(path: string, text: string, ageMs = 0) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
  const at = new Date(Date.now() - ageMs)
  utimesSync(path, at, at)
}

function overview(path: string, runs: RunSpec[], ageMs = 0) {
  put(path, JSON.stringify({ schema: DIGEST_SCHEMA, runs: runs.map(run) }), ageMs)
}

function fixture(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-friction-census-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const runs = join(home, 'runs')
  const outMd = join(home, 'out', 'census.md')
  const outJson = join(home, 'out', 'census.json')
  function census(args: string[] = []) {
    const result = spawnSync(
      process.execPath,
      [SCRIPT, '--runs-dir', runs, '--out-md', outMd, '--out-json', outJson, ...args],
      {
        timeout: 4_000,
        encoding: 'utf8',
        env: { ...process.env, HOME: home, NODE_TEST_CONTEXT: '' },
      },
    )
    assert.ifError(result.error)
    return result
  }
  const json = () => JSON.parse(readFileSync(outJson, 'utf8'))
  return { home, runs, outMd, outJson, census, json }
}

test('real-process census aggregates multi-app digests, breach flags, median proves/app and 0600 outputs', t => {
  const fx = fixture(t)
  // cross-app cluster: 6 + 5 = 11 hits across 2 apps => breached; loop cluster: 15 on one app => breached.
  overview(join(fx.runs, 'digest-a', 'overview.json'), [
    {
      app: 'alpha',
      runDir: 'alpha-1',
      proveCalls: 20,
      proveResult: [['prove_result_unparsed', 6]],
    },
    { app: 'alpha', runDir: 'alpha-2', proveCalls: 4, rejects: [['missing_premise', 15]] },
  ])
  overview(join(fx.runs, 'nested', 'bench', 'digest-b', 'overview.json'), [
    { app: 'beta', runDir: 'beta-1', proveCalls: 10, proveResult: [['prove_result_unparsed', 5]] },
    { app: 'gamma', runDir: 'gamma-1', proveCalls: 2, rejects: [['quiet_reason', 9]] },
    { app: 'delta', runDir: 'delta-1', proveCalls: null },
  ])
  // overlapping re-digest of alpha-1 is deduped by runDir (the newest digest wins, never double counted).
  overview(
    join(fx.runs, 'digest-old', 'overview.json'),
    [
      {
        app: 'alpha',
        runDir: 'alpha-1',
        proveCalls: 99,
        proveResult: [['prove_result_unparsed', 50]],
      },
    ],
    DAY_MS,
  )
  const res = fx.census(['--quiet', '--fail-on-breach'])
  assert.equal(res.status, 10, res.stderr)
  assert.equal(res.stdout, '')
  const c = fx.json()
  assert.equal(c.schema, 'kovo.agent-friction-census/v1')
  assert.deepEqual(c.scan, {
    digests: 3,
    runs: 5,
    skipped: { stale: 0, corrupt: 0, oversized: 0 },
    truncatedDirs: 0,
  })
  assert.equal(c.proveCalls, 36)
  assert.equal(c.distinctOutcomeClasses, 4)
  assert.equal(c.repeatLoopRatio, 9)
  // per-app proves: alpha 24, beta 10, gamma 2 (delta has no transcript) => median 10.
  assert.equal(c.medianProvesPerApp, 10)
  assert.deepEqual(
    c.clusters.map((r: Record<string, unknown>) => [
      r.key,
      r.totalHits,
      r.distinctApps,
      r.maxSingleAppHits,
      r.breached,
      r.direction,
    ]),
    [
      ['reject:missing_premise', 15, 1, 15, true, 'new'],
      ['proveResult:prove_result_unparsed', 11, 2, 6, true, 'new'],
      ['reject:quiet_reason', 9, 1, 9, false, 'new'],
    ],
  )
  assert.deepEqual(c.breachedClusters, [
    'reject:missing_premise',
    'proveResult:prove_result_unparsed',
  ])
  for (const path of [fx.outMd, fx.outJson]) assert.equal(statSync(path).mode & 0o777, 0o600)
  const md = readFileSync(fx.outMd, 'utf8')
  assert.match(md, /^## Agent friction census \(168h window, \$0\)/)
  assert.match(
    md,
    /\| `reject:missing_premise` \| non_kernel_friction \| 15 \| 41\.67% \| 1 \| 15 \| \+15 \| new \| \*\*yes\*\* \|/,
  )
  assert.match(md, /Actionable friction breached: 2/)
  assert.match(md, /median 10 proves\/app/)

  // Second tick: delta trend vs the previous snapshot; a 3-day window drops nothing here, a 1h one drops the old digest.
  overview(join(fx.runs, 'digest-c', 'overview.json'), [
    { app: 'gamma', runDir: 'gamma-2', proveCalls: 1, rejects: [['quiet_reason', 1]] },
  ])
  const second = fx.census(['--json', '--window-hours', '1'])
  assert.equal(second.status, 0, second.stderr)
  const again = JSON.parse(second.stdout)
  assert.equal(again.scan.skipped.stale, 1)
  const byKey = new Map(again.clusters.map((r: Record<string, unknown>) => [r.key, r]))
  assert.deepEqual(
    [...byKey.entries()].map(([k, r]) => [
      k,
      (r as Record<string, unknown>).deltaHits,
      (r as Record<string, unknown>).direction,
    ]),
    [
      ['reject:missing_premise', 0, 'flat'],
      ['proveResult:prove_result_unparsed', 0, 'flat'],
      ['reject:quiet_reason', 1, 'up'],
    ],
  )
})

test('corrupt, foreign and missing digests fail open with counts and exit 0 even under --fail-on-breach', t => {
  const fx = fixture(t)
  put(join(fx.runs, 'broken', 'overview.json'), '{ not json')
  put(join(fx.runs, 'foreign', 'overview.json'), JSON.stringify({ schema: 'other/v1', runs: [] }))
  overview(join(fx.runs, 'ok', 'overview.json'), [
    { app: 'alpha', runDir: 'alpha-1', proveCalls: 3, rejects: [['x', 2]] },
  ])
  put(fx.outJson, 'corrupt previous snapshot')
  const res = fx.census(['--fail-on-breach'])
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /Skipped: 0 stale · 2 corrupt · 0 oversized/)
  const c = fx.json()
  assert.equal(c.scan.digests, 1)
  assert.equal(c.clusters[0].direction, 'new')
  assert.deepEqual(c.breachedClusters, [])

  // An absent runs dir is an empty census, not a crash.
  rmSync(fx.runs, { recursive: true, force: true })
  const empty = fx.census(['--quiet'])
  assert.equal(empty.status, 0, empty.stderr)
  assert.equal(fx.json().medianProvesPerApp, 0)
  assert.match(readFileSync(fx.outMd, 'utf8'), /_No friction clusters in window\._/)
})

test('the census can be imported by an eval process with a non-file argument', t => {
  const { home } = fixture(t)
  const result = spawnSync(
    process.execPath,
    ['--input-type=commonjs', '-e', 'require(process.argv[2])', join(home, 'missing'), SCRIPT],
    {
      timeout: 4_000,
      encoding: 'utf8',
      env: { ...process.env, HOME: home, NODE_TEST_CONTEXT: '' },
    },
  )
  assert.ifError(result.error)
  assert.equal(result.status, 0, result.stderr)
  assert.equal(result.stdout, '')
})

test('usage errors exit 2 without writing outputs', t => {
  const fx = fixture(t)
  for (const args of [['--window-hours', '0'], ['--bogus']]) {
    const res = fx.census(args)
    assert.equal(res.status, 2)
    assert.match(res.stderr, /usage: node scripts\/agent-friction-census\.mts/)
  }
  assert.throws(() => statSync(fx.outJson), { code: 'ENOENT' })
})

test('informational prove states and kernel refutations never breach, even at 1,000 hits', t => {
  const fx = fixture(t)
  overview(join(fx.runs, 'd', 'overview.json'), [
    {
      app: 'alpha',
      runDir: 'a-1',
      proveCalls: 10,
      proveResult: [['dry_run_ready', 1000]],
      rejects: [['canary_absent_from_probe_data', 1000]],
    },
    {
      app: 'beta',
      runDir: 'b-1',
      proveCalls: 10,
      proveResult: [['dry_run_ready', 1000]],
      rejects: [['canary_absent_from_probe_data', 1000]],
    },
  ])
  const res = fx.census(['--quiet', '--fail-on-breach'])
  assert.equal(res.status, 0, res.stderr)
  const byKey = new Map(fx.json().clusters.map((r: Record<string, unknown>) => [r.key, r]))
  const info = byKey.get('proveResult:dry_run_ready') as Record<string, unknown>
  const refuted = byKey.get('reject:canary_absent_from_probe_data') as Record<string, unknown>
  assert.deepEqual([info.category, info.breached], ['informational', false])
  assert.deepEqual([refuted.category, refuted.breached], ['kernel_refutation', false])
  const md = readFileSync(fx.outMd, 'utf8')
  assert.doesNotMatch(md, /dry_run_ready|canary_absent_from_probe_data/)
  assert.match(md, /Actionable friction breached: 0/)
})

test('flat or declining friction vs the previous snapshot does not breach; a rising one does', t => {
  const fx = fixture(t)
  const tick = (hits: number) =>
    overview(join(fx.runs, 'd', 'overview.json'), [
      { app: 'alpha', runDir: 'a-1', proveCalls: 100, rejects: [['oracle_disagreement', hits]] },
      { app: 'beta', runDir: 'b-1', proveCalls: 100, rejects: [['oracle_disagreement', hits]] },
    ])
  tick(20) // baseline: 40 hits / 200 proves = 20% => breaches
  assert.equal(fx.census(['--quiet', '--fail-on-breach']).status, 10)
  const flat = fx.census(['--quiet', '--fail-on-breach'])
  assert.equal(flat.status, 0, flat.stderr)
  assert.equal(fx.json().clusters[0].category, 'non_kernel_friction')
  tick(10) // declining
  assert.equal(fx.census(['--quiet', '--fail-on-breach']).status, 0)
  tick(30) // rising above volume/rate thresholds
  const rising = fx.census(['--quiet', '--fail-on-breach'])
  assert.equal(rising.status, 10, rising.stderr)
  const c = fx.json()
  assert.deepEqual(c.breachedClusters, ['reject:oracle_disagreement'])
  assert.equal(c.clusters[0].direction, 'up')
})
