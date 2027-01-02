/**
 * The gate worker health ledger (lib/gate-worker-health.mts) stays under its read ceiling: an append that would pass it
 * keeps what `computeHealth` and `computeBreaker` still count and drops the rest, so later reads say nothing. A read
 * that really misses rows still says so.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  GATE_HEALTH_LEDGER_READ_BYTES,
  appendHealthRows,
  compactHealthRows,
  computeBreaker,
  computeHealth,
  gateWorkerHealthPath,
  readHealthRows,
  type HealthRow,
} from '../scripts/lib/gate-worker-health.mts'

const NOW = Date.parse('2026-12-01T12:00:00Z')
const at = (minutesAgo: number) => new Date(NOW - minutesAgo * 60_000).toISOString()
const pass = (node: string, m: number): HealthRow => ({ kind: 'gate_pass', at: at(m), node })
const infra = (node: string, m: number): HealthRow => ({
  ...{ kind: 'gate_infra', at: at(m), node },
  reason: 'ssh_unreachable',
})
const run = (node: string, m: number, hostSpecific: string[] = []): HealthRow => ({
  ...{ kind: 'gate_run', at: at(m), node },
  ...{ hostSpecific, real: [] },
})
const probe = (node: string, m: number, ok: boolean): HealthRow => ({
  ...{ kind: 'probe', at: at(m), node },
  ...{ file: 'tests/x.test.ts', pass: ok },
})

/** Old and recent rows of every kind: `a` is unhealthy, `b` was restored by a probe, `c` trips the breaker. */
const HISTORY: HealthRow[] = [
  ...Array.from({ length: 40 }, (_, i) => run(i % 2 ? 'b' : 'c', 9000 - i)),
  ...[800, 700, 600].map(m => run('b', m, ['tests/b.test.ts'])),
  probe('b', 500, true),
  ...[400, 300, 200].map(m => run('a', m, [`tests/a${m}.test.ts`])),
  probe('a', 150, false),
  probe('d', 140, true),
  ...[120, 110, 100].map(m => infra('a', m)),
  run('b', 90),
  pass('b', 29),
  run('a', 20, ['tests/last.test.ts']),
  probe('b', 15, true),
  ...[12, 8, 4].map(m => infra('c', m)),
]

function ledger(t: { after: (fn: () => void) => void }, rows: readonly HealthRow[]) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-health-compact-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = gateWorkerHealthPath(dir)
  const save = (r: readonly HealthRow[]) =>
    writeFileSync(file, r.map(x => `${JSON.stringify(x)}\n`).join(''))
  save(rows)
  const said: string[] = []
  return { dir, file, said, save, say: (l: string) => void said.push(l) }
}
/** Old passes (rows no reader counts any more) of at least `bytes`. */
const filler = (bytes: number) => {
  const row = pass('b', 5000)
  return Array<HealthRow>(Math.ceil(bytes / (JSON.stringify(row).length + 1))).fill(row)
}

test('compaction keeps every health and breaker result, now and after a second compaction', () => {
  assert.equal(computeHealth(HISTORY).find(h => h.node === 'a')?.unhealthy, true)
  assert.equal(computeBreaker(HISTORY, NOW).find(b => b.node === 'c')?.tripped, true)
  const once = compactHealthRows(HISTORY, NOW)
  assert.ok(once.length < HISTORY.length / 2, `${once.length} rows`)
  for (const now of [NOW, NOW + 10 * 60_000, NOW + 24 * 3_600_000]) {
    for (const rows of [once, compactHealthRows(once, now)]) {
      assert.deepEqual(computeHealth(rows), computeHealth(HISTORY))
      assert.deepEqual(computeBreaker(rows, now), computeBreaker(HISTORY, now))
    }
  }
})

test('an append at the ceiling compacts without losing a counted row, and no later read is truncated', t => {
  const old = filler(GATE_HEALTH_LEDGER_READ_BYTES)
  // Just under the ceiling, the rows that count first: a cut to the newest bytes would lose them.
  const size = (rows: readonly HealthRow[]) =>
    rows.reduce((n, r) => n + JSON.stringify(r).length + 1, 0)
  const spare = Math.ceil(size(HISTORY) / (JSON.stringify(old[0]).length + 1)) + 1
  const early = HISTORY.filter(r => Date.parse(r.at) < NOW - 31 * 60_000)
  const recent = HISTORY.slice(early.length)
  const l = ledger(t, [...early, ...old.slice(spare), ...recent])
  assert.ok(statSync(l.file).size <= GATE_HEALTH_LEDGER_READ_BYTES)
  for (let i = 0; i < 3; i++) appendHealthRows(l.dir, [pass('b', 1)], l.say, NOW)
  const rows = readHealthRows(l.dir, l.say)
  assert.deepEqual(l.said, [])
  assert.ok(statSync(l.file).size < GATE_HEALTH_LEDGER_READ_BYTES / 2)
  assert.deepEqual(computeHealth(rows), computeHealth(HISTORY))
  assert.equal(computeBreaker(rows, NOW).find(b => b.node === 'c')?.tripped, true)
})

test('a ledger already past the ceiling reports the truncation until one append compacts it', t => {
  const l = ledger(t, filler(GATE_HEALTH_LEDGER_READ_BYTES + 1000))
  const status = () =>
    spawnSync(process.execPath, [resolve('scripts/lib/gate-worker-health.mts'), '--status'], {
      env: { ...process.env, KOVO_GATE_STATE_DIR: l.dir, KOVO_COMPUTE_POOL: 'local' },
      encoding: 'utf8',
    })
  assert.match(status().stderr, /GATE_WORKER_HEALTH_TRUNCATED/)
  appendHealthRows(l.dir, [run('b', 0)], l.say, NOW)
  assert.equal(l.said.filter(x => x.startsWith('GATE_WORKER_HEALTH_TRUNCATED')).length, 1)
  const after = status()
  assert.equal(after.status, 0, after.stderr)
  assert.doesNotMatch(after.stderr, /GATE_WORKER_HEALTH/)
  assert.match(after.stdout, /node=b runs=1 /)
})

test('rows that still count and do not fit are a real truncation: the message stays', t => {
  const row = run('a', 1, ['tests/x.test.ts'])
  const n = Math.ceil(GATE_HEALTH_LEDGER_READ_BYTES / (JSON.stringify(row).length + 1)) + 10
  const l = ledger(t, Array<HealthRow>(n).fill(row))
  appendHealthRows(l.dir, [row, row], () => {}, NOW)
  readHealthRows(l.dir, l.say)
  assert.match(l.said.join('\n'), /GATE_WORKER_HEALTH_TRUNCATED/)
})
