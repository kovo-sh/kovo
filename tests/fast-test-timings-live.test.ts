import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import {
  emaMs,
  LIVE_TIMINGS_EMA_ALPHA,
  liveTimingsLocation,
  mergeLiveTimings,
  readLiveTimings,
  TIMINGS_SEED_REL,
  writeLiveTimingsAtomic,
} from '../scripts/lib/fast-test-timings-live.mts'
import { seedDrift, SEED_DRIFT_MAX_RATIO } from '../scripts/lib/fast-test-timings-refresh.mts'
import { medianExpectedMs, readPlacementTimings } from '../scripts/lib/gate-shard-balance.mts'

const REPO_ROOT = resolve('.')
const REFRESH_CLI = resolve('scripts/lib/fast-test-timings-refresh.mts')
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ftl-'))
  roots.push(root)
  return root
}

/** A throwaway repo root holding `tests/<name>.test.ts` for every name, plus `scripts/`. */
function fakeRepo(names: readonly string[]): string {
  const root = tempRoot()
  mkdirSync(join(root, 'tests'))
  mkdirSync(join(root, 'scripts'))
  for (const n of names) writeFileSync(join(root, 'tests', `${n}.test.ts`), '')
  return root
}

const seedText = (files: Record<string, number>) => `${JSON.stringify({ version: 1, files })}\n`

test('liveTimingsLocation: XDG cache default, explicit override, 0/off disable', () => {
  assert.deepEqual(liveTimingsLocation({ XDG_CACHE_HOME: '/x/cache', HOME: '/h' }), {
    kind: 'enabled',
    path: '/x/cache/kovo/fast-test-timings-live.json',
  })
  assert.deepEqual(liveTimingsLocation({ HOME: '/h' }), {
    kind: 'enabled',
    path: '/h/.cache/kovo/fast-test-timings-live.json',
  })
  assert.deepEqual(liveTimingsLocation({ KOVO_FAST_TEST_TIMINGS: '/t/live.json' }), {
    kind: 'enabled',
    path: '/t/live.json',
  })
  for (const off of ['0', 'off'])
    assert.deepEqual(liveTimingsLocation({ KOVO_FAST_TEST_TIMINGS: off }), { kind: 'disabled' })
})

test('mergeLiveTimings: EMA per file, CPU dropped when unmeasured, deleted tests pruned', () => {
  assert.equal(emaMs(undefined, 1234), 1234)
  assert.equal(emaMs(10_000, 2_000), Math.round(10_000 + LIVE_TIMINGS_EMA_ALPHA * (2_000 - 10_000)))
  const prev = {
    files: new Map([
      ['tests/a.test.ts', 10_000],
      ['tests/b.test.ts', 500],
      ['tests/gone.test.ts', 9_000],
    ]),
    cpuMs: new Map([
      ['tests/a.test.ts', 8_000],
      ['tests/b.test.ts', 400],
      ['tests/gone.test.ts', 7_000],
    ]),
  }
  const merged = mergeLiveTimings(
    prev,
    [
      { file: 'tests/a.test.ts', ms: 2_000, cpuMs: 1_000 },
      { file: 'tests/b.test.ts', ms: 600, cpuMs: null },
      { file: 'tests/new.test.ts', ms: 300, cpuMs: 250 },
    ],
    f => f !== 'tests/gone.test.ts',
  )
  assert.deepEqual(Object.fromEntries(merged.files), {
    'tests/a.test.ts': 7_600,
    'tests/b.test.ts': 530,
    'tests/new.test.ts': 300,
  })
  assert.deepEqual(Object.fromEntries(merged.cpuMs), {
    'tests/a.test.ts': 5_900,
    'tests/new.test.ts': 250,
  })
  assert.equal(prev.files.get('tests/a.test.ts'), 10_000, 'pure: the input maps are untouched')
})

test('live overlay round-trips atomically; a corrupt overlay reads as empty', () => {
  const root = tempRoot()
  const path = join(root, 'nested', 'live.json')
  writeLiveTimingsAtomic(path, {
    files: new Map([
      ['tests/z.test.ts', 2],
      ['tests/a.test.ts', 1],
    ]),
    cpuMs: new Map(),
  })
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(path, 'utf8')).files), [
    'tests/a.test.ts',
    'tests/z.test.ts',
  ])
  assert.equal(readLiveTimings(path).files.get('tests/z.test.ts'), 2)
  writeFileSync(path, '{not json')
  assert.equal(readLiveTimings(path).files.size, 0)
})

test('readPlacementTimings: seed < gate store < live overlay, deleted tests ignored', () => {
  const root = fakeRepo(['a', 'b', 'c', 'd'])
  writeFileSync(
    join(root, TIMINGS_SEED_REL),
    seedText({
      'tests/a.test.ts': 1_000,
      'tests/b.test.ts': 2_000,
      'tests/c.test.ts': 3_000,
      'tests/dead-seed.test.ts': 99_000,
    }),
  )
  const store = join(root, 'gate-test-timings.json')
  writeFileSync(
    store,
    seedText({
      'tests/b.test.ts': 20_000,
      'tests/c.test.ts': 30_000,
      'tests/dead-store.test.ts': 99_000,
    }),
  )
  const live = join(root, 'live.json')
  writeFileSync(
    live,
    seedText({ 'tests/c.test.ts': 300, 'tests/d.test.ts': 400, 'tests/dead-live.test.ts': 99_000 }),
  )
  const timings = readPlacementTimings(store, root, { KOVO_FAST_TEST_TIMINGS: live })
  assert.deepEqual(Object.fromEntries([...timings].sort()), {
    'tests/a.test.ts': 1_000,
    'tests/b.test.ts': 20_000,
    'tests/c.test.ts': 300,
    'tests/d.test.ts': 400,
  })
  // Dead keys never weigh the unknown-file median (the 99s entries would have dominated it).
  assert.equal(medianExpectedMs(timings)('tests/unknown.test.ts'), 400)
  const noLive = readPlacementTimings(store, root, { KOVO_FAST_TEST_TIMINGS: 'off' })
  assert.equal(noLive.get('tests/c.test.ts'), 30_000)
  assert.equal(noLive.has('tests/d.test.ts'), false)
})

test('seedDrift: dead + missing keys over discovered tests, stale above 10%', () => {
  const discovered = Array.from({ length: 20 }, (_, i) => `tests/t${i}.test.ts`)
  const full = new Map(discovered.map(f => [f, 100]))
  const exists = (f: string) => discovered.includes(f)
  assert.deepEqual(seedDrift(full, discovered, exists), {
    dead: [],
    missing: [],
    ratio: 0,
    stale: false,
  })
  const twoMissing = new Map([...full].slice(2))
  assert.equal(seedDrift(twoMissing, discovered, exists).stale, false, '2/20 = 10% is not above')
  const drifted = new Map([...twoMissing, ['tests/gone.test.ts', 100]])
  const d = seedDrift(drifted, discovered, exists)
  assert.deepEqual(d.dead, ['tests/gone.test.ts'])
  assert.deepEqual(d.missing, ['tests/t0.test.ts', 'tests/t1.test.ts'])
  assert.ok(d.ratio > SEED_DRIFT_MAX_RATIO && d.stale)
})

test('refresh CLI --check / --if-stale: read-only verdict, a fresh seed is never rewritten', () => {
  const root = fakeRepo(Array.from({ length: 10 }, (_, i) => `t${i}`))
  const seedPath = join(root, TIMINGS_SEED_REL)
  const fresh = seedText(
    Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`tests/t${i}.test.ts`, 100])),
  )
  writeFileSync(seedPath, fresh)
  const cli = (args: string[]) =>
    spawnSync(process.execPath, [REFRESH_CLI, ...args, '--repo', root], {
      cwd: root,
      encoding: 'utf8',
    })
  const ok = cli(['--check'])
  assert.equal(ok.status, 0, ok.stderr)
  assert.match(ok.stdout, /^FRESH: .*0 dead, 0 missing \(0\.0% drift/m)
  const log = join(root, 'gate.log')
  writeFileSync(
    log,
    'Fast-test summary (1.0s): 10/10 files passed, 0 failed (10/10 cases passed)\n' +
      `GATE_FILE_MS ${JSON.stringify({ 'tests/t0.test.ts': 5_000 })}\n`,
  )
  const logDir = join(root, 'logs')
  mkdirSync(logDir)
  writeFileSync(join(logDir, 'gate.log'), readFileSync(log))
  const skipped = cli(['--if-stale', '--log-dir', logDir, '--last', '1'])
  assert.equal(skipped.status, 0, skipped.stderr)
  assert.match(skipped.stdout, /^FRESH: .* left as is/m)
  assert.equal(readFileSync(seedPath, 'utf8'), fresh, 'fresh seed untouched')

  writeFileSync(seedPath, seedText({ 'tests/t0.test.ts': 100, 'tests/gone.test.ts': 100 }))
  const stale = cli(['--check'])
  assert.equal(stale.status, 1)
  assert.match(stale.stdout, /^STALE: .*1 dead, 9 missing/m)
  const backfilled = cli(['--if-stale', '--backfill', '--log', log])
  assert.equal(backfilled.status, 0, backfilled.stderr)
  assert.match(backfilled.stdout, /^STALE: refreshing/m)
  assert.deepEqual(JSON.parse(readFileSync(seedPath, 'utf8')).files, { 'tests/t0.test.ts': 100 })
})

test('run-fast-tests.sh folds a finished run into the live overlay (EMA) and prunes deleted tests', () => {
  const dir = tempRoot()
  const live = join(dir, 'live.json')
  const file = 'tests/safety-primitives-semantics.test.ts'
  writeFileSync(
    live,
    `${JSON.stringify({ version: 1, files: { [file]: 600_000, 'tests/gone-zz.test.ts': 5 }, cpuMs: {} })}\n`,
  )
  const res = spawnSync(
    'bash',
    [join(REPO_ROOT, 'scripts/run-fast-tests.sh'), '--suites-only', '--jobs', '1', '--file', file],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 120_000,
      env: {
        ...process.env,
        KOVO_FAST_TEST_TIMINGS: live,
        KOVO_NO_FLAKE_RETRY: '1',
        KOVO_AFFECTED_FIRST: '0',
        KOVO_CACHE_DIR: join(dir, 'kovo-cache'),
        // The host's shared compile cache is the outer runner's to prune, never this nested run's.
        KOVO_FAST_TEST_COMPILE_CACHE: '0',
      },
    },
  )
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  const after = readLiveTimings(live)
  assert.equal(after.files.has('tests/gone-zz.test.ts'), false, 'deleted test pruned')
  const ms = after.files.get(file)
  assert.ok(
    ms !== undefined && ms < 600_000 && ms >= 600_000 * (1 - LIVE_TIMINGS_EMA_ALPHA),
    `EMA step: ${ms}`,
  )
  assert.ok((after.cpuMs.get(file) ?? -1) >= 0, 'CPU sample recorded')
})
