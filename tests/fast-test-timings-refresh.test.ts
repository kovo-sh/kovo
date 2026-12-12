import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import {
  isPassingGateLog,
  medianTimings,
  mergeTimingsSeed,
  writeTimingsSeedAtomic,
} from '../scripts/lib/fast-test-timings-refresh.mts'

const SCRIPT = resolve('scripts/lib/fast-test-timings-refresh.mts')
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ftr-'))
  roots.push(root)
  mkdirSync(join(root, 'tests'), { recursive: true })
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'logs'), { recursive: true })
  for (const f of ['a', 'b', 'c']) writeFileSync(join(root, 'tests', `${f}.test.ts`), '')
  return root
}

function gateLog(failed: number, ms: Record<string, number>): string {
  return `noise\nFast-test summary (9.1s): 3/${3 + failed} files passed, ${failed} failed (1/1 cases)\nGATE_FILE_MS ${JSON.stringify(ms)}\n`
}

test('passing-log detection requires a summary with 0 failed', () => {
  assert.equal(isPassingGateLog(gateLog(0, {})), true)
  assert.equal(isPassingGateLog(gateLog(0, {}) + gateLog(2, {})), false)
  assert.equal(isPassingGateLog('GATE_FILE_MS {}\n'), false)
})

test('median merge, prune of deleted files, kept entries', () => {
  const med = medianTimings([
    new Map([
      ['tests/a.test.ts', 100],
      ['tests/b.test.ts', 900],
    ]),
    new Map([['tests/a.test.ts', 300]]),
    new Map([['tests/a.test.ts', 5000]]),
  ])
  assert.equal(med.get('tests/a.test.ts'), 300)
  const exists = (f: string) => f !== 'tests/gone.test.ts'
  const r = mergeTimingsSeed(
    new Map([
      ['tests/gone.test.ts', 500],
      ['tests/c.test.ts', 700],
      ['tests/a.test.ts', 9999],
    ]),
    med,
    exists,
  )
  assert.deepEqual(r.files, {
    'tests/a.test.ts': 300,
    'tests/b.test.ts': 900,
    'tests/c.test.ts': 700,
  })
  assert.deepEqual([r.measured, r.kept, r.pruned], [2, 1, 1])
})

test('atomic write keeps schema and leaves no temp files', () => {
  const root = fixtureRepo()
  const seed = join(root, 'scripts', 'fast-test-timings.json')
  writeTimingsSeedAtomic(seed, { 'tests/a.test.ts': 100 })
  assert.deepEqual(JSON.parse(readFileSync(seed, 'utf8')), {
    version: 1,
    files: { 'tests/a.test.ts': 100 },
  })
  assert.deepEqual(readdirSync(join(root, 'scripts')), ['fast-test-timings.json'])
})

test('CLI end to end: newest passing logs only, median, prune, schema', () => {
  const root = fixtureRepo()
  const seed = join(root, 'scripts', 'fast-test-timings.json')
  writeFileSync(
    seed,
    JSON.stringify({ version: 1, files: { 'tests/gone.test.ts': 1, 'tests/c.test.ts': 400 } }),
  )
  const logs: [string, string][] = [
    ['merge-batch-1.log', gateLog(0, { 'tests/a.test.ts': 1000, 'tests/b.test.ts': 2000 })],
    ['merge-batch-2.log', gateLog(0, { 'tests/a.test.ts': 3000 })],
    ['merge-batch-3.log', gateLog(1, { 'tests/a.test.ts': 99999 })],
    ['merge-batch-4.log', gateLog(0, { 'tests/a.test.ts': 2040 })],
  ]
  logs.forEach(([name, text], i) => {
    const p = join(root, 'logs', name)
    writeFileSync(p, text)
    utimesSync(p, 1_000_000 + i, 1_000_000 + i)
  })
  const run = spawnSync(
    process.execPath,
    [SCRIPT, '--log-dir', join(root, 'logs'), '--last', '2', '--repo', root],
    {
      encoding: 'utf8',
      timeout: 4000,
    },
  )
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stdout, /from 2 log\(s\): 1 measured, 1 kept, 1 pruned/)
  // newest two passing logs: batch-4 (2040) and batch-2 (3000) -> median 2520 -> 2500
  assert.deepEqual(JSON.parse(readFileSync(seed, 'utf8')), {
    version: 1,
    files: { 'tests/a.test.ts': 2500, 'tests/c.test.ts': 400 },
  })
  const empty = spawnSync(
    process.execPath,
    [SCRIPT, '--log-dir', join(root, 'none'), '--last', '3', '--repo', root],
    {
      encoding: 'utf8',
      timeout: 4000,
    },
  )
  assert.equal(empty.status, 1)
  assert.match(empty.stderr, /no passing merge-gate log/)
})
