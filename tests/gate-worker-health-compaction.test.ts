/**
 * The gate worker health ledger (lib/gate-worker-health.mts) stays under its read ceiling: an append that would pass it
 * keeps what `computeBreaker` still counts and drops the rest, so later reads say nothing. A read
 * that really misses rows still says so.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createGateHealthRecorder } from '../scripts/lib/gate-worker-health-evidence.mts'
import {
  GATE_HEALTH_LEDGER_READ_BYTES,
  appendHealthRows,
  compactHealthRows,
  computeBreaker,
  drainUnhealthyGateNodes,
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

/** Old and recent rows of every kind: only `c` trips the breaker. */
const HISTORY: HealthRow[] = [
  ...Array.from({ length: 40 }, (_, i) => run(i % 2 ? 'b' : 'c', 9000 - i)),
  ...[800, 700, 600].map(m => run('b', m, ['tests/b.test.ts'])),
  ...[400, 300, 200].map(m => run('a', m, [`tests/a${m}.test.ts`])),
  ...[120, 110, 100].map(m => infra('a', m)),
  run('b', 90),
  pass('b', 29),
  run('a', 20, ['tests/last.test.ts']),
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

test('compaction keeps every breaker result, now and after a second compaction', () => {
  assert.equal(computeBreaker(HISTORY, NOW).find(b => b.node === 'c')?.tripped, true)
  const once = compactHealthRows(HISTORY, NOW)
  assert.ok(once.length < HISTORY.length / 2, `${once.length} rows`)
  for (const now of [NOW, NOW + 10 * 60_000, NOW + 24 * 3_600_000]) {
    for (const rows of [once, compactHealthRows(once, now)]) {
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
  assert.equal(computeBreaker(rows, NOW).find(b => b.node === 'c')?.tripped, true)
})

test('old `probe` and `gate_run_total` rows are read without a message, shut nobody out and go at the next compaction', t => {
  const file = 'tests/x.test.ts'
  const old = [3, 2, 1].flatMap(m => [
    { kind: 'gate_run_total', at: at(m), node: 'a', runs: 9, hostSpecific: 9, lastFile: file },
    { kind: 'probe', at: at(m), node: 'a', file, pass: false },
  ])
  const text = old.map(r => `${JSON.stringify(r)}\n`).join('')
  const l = ledger(t, [])
  // As full as a ledger gets before an append compacts it.
  const max = GATE_HEALTH_LEDGER_READ_BYTES
  writeFileSync(l.file, text.repeat(Math.floor(max / text.length)).padEnd(max, '\n'))
  const nodes = ['a', 'b'].map(name => ({ name, host: name, online: true }))
  const env = { KOVO_GATE_STATE_DIR: l.dir }
  assert.deepEqual(drainUnhealthyGateNodes(nodes, { env, say: l.say, now: NOW }), nodes)
  assert.deepEqual([readHealthRows(l.dir, l.say), l.said], [[], []])
  // The next merge batch: `file` fails an assertion on `a` and passes on `b`.
  const logPath = join(l.dir, 'gate.log')
  const log = [
    '==== shard 1/1 @ a (exit 1)',
    `  FAIL ${file} (1 unlisted / 1 cases, 9ms) — x — boom`,
    '==== shard 1/1 @ b (exit 0)',
    `GATE_FILE_MS ${JSON.stringify({ [file]: 9 })}`,
  ]
  writeFileSync(logPath, log.join('\n'))
  const recorder = createGateHealthRecorder({
    ...{ stateDir: l.dir, dryRun: false, now: () => NOW, say: l.say },
    nodes: () => nodes,
  })
  recorder.gate({ host: 'sharded:a+b', sha: 'c'.repeat(40), logPath, unavailable: false })
  recorder.flush()
  assert.deepEqual(l.said, [`GATE_HOST_SPECIFIC node=a files=${file} (passed on another host)`])
  assert.equal(readFileSync(l.file, 'utf8'), `${JSON.stringify(run('a', 0, [file]))}\n`)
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
  assert.match(after.stdout, /^GATE_WORKER_HEALTH no gate events window_ms=1800000$/m)
})

test('rows that still count and do not fit are a real truncation: the message stays', t => {
  const row = run('a', 1, ['tests/x.test.ts'])
  const n = Math.ceil(GATE_HEALTH_LEDGER_READ_BYTES / (JSON.stringify(row).length + 1)) + 10
  const l = ledger(t, Array<HealthRow>(n).fill(row))
  appendHealthRows(l.dir, [row, row], () => {}, NOW)
  readHealthRows(l.dir, l.say)
  assert.match(l.said.join('\n'), /GATE_WORKER_HEALTH_TRUNCATED/)
})
