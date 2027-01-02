/**
 * Every gate role that runs `pool-scheduler remote-gate` (merge-batch, pre-enqueue shards, post-job) records its passing
 * verdicts as `gate_pass` rows next to its host-faulting no-verdict `gate_infra` rows (lib/gate-worker-health.mts
 * `recordGateHostOutcome`), so the circuit breaker sees a balanced pass/infra history: a stray ssh blip among a
 * pre-enqueue host's passing shards no longer trips it. Thresholds are unchanged: a real streak still trips.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Worker } from 'node:worker_threads'
import { createGateHealthRecorder } from '../scripts/lib/gate-worker-health-evidence.mts'
import {
  GATE_HEALTH_LEDGER_READ_BYTES,
  appendHealthRows,
  computeBreaker,
  gateWorkerHealthPath,
  readHealthRows,
  recordGateHostOutcome,
} from '../scripts/lib/gate-worker-health.mts'

/** How long the mid-compaction append waits for the unlocked peer to land (it never lands while the lock holds). */
const PEER_WINDOW_MS = 500
const NOW = Date.parse('2026-12-01T12:00:00Z')
const PASS = { ok: true, fallbackLocal: false, reason: 'pass' }
const BLIP = { ok: false, fallbackLocal: true, reason: 'ssh_unreachable' }
const FAILED = { ok: false, fallbackLocal: false, reason: 'gate_failed' }
const SPAWN = { ok: false, fallbackLocal: true, reason: 'gate_infra_spawn' }

function ledger(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-breaker-balance-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { KOVO_GATE_STATE_DIR: dir }
  const record = (res: typeof PASS, minutesAgo: number) =>
    recordGateHostOutcome(res, 'kovo-test-a', {
      env,
      say: () => {},
      now: NOW - minutesAgo * 60_000,
    })
  const breaker = () =>
    computeBreaker(
      readHealthRows(dir, () => {}),
      NOW,
    ).find(b => b.node === 'kovo-test-a')
  return { dir, record, breaker }
}

test('a pre-enqueue host whose passing shards are recorded never trips on scattered ssh blips', t => {
  const { record, breaker } = ledger(t)
  // Three 3-shard pre-enqueue gates over the window, each with one ssh blip among its passing shards.
  for (const start of [25, 15, 5]) {
    assert.equal(record(PASS, start), true, 'a passing verdict writes a gate_pass row')
    assert.equal(record(BLIP, start - 1), true)
    assert.equal(record(PASS, start - 2), true)
  }
  const b = breaker()
  assert.equal(b?.failures, 3)
  assert.equal(b?.events, 9)
  assert.equal(b?.tripped, false, JSON.stringify(b))
})

test('the same blips without recorded passes trip (the imbalance the pass rows remove); a real streak still trips', t => {
  const unbalanced = ledger(t)
  for (const m of [24, 14, 4]) unbalanced.record(BLIP, m)
  assert.equal(unbalanced.breaker()?.tripped, true)
  const streak = ledger(t)
  streak.record(PASS, 10)
  for (const m of [3, 2, 1]) streak.record(BLIP, m)
  assert.equal(streak.breaker()?.consecutive, 3)
  assert.equal(streak.breaker()?.tripped, true)
})

test('a failing verdict and a non-host no-verdict write no row', t => {
  const { record, breaker } = ledger(t)
  assert.equal(record(FAILED, 2), false)
  assert.equal(record(SPAWN, 1), false)
  assert.equal(breaker(), undefined)
})

test('a gate that passed on a host is one event there: merge-batch evidence adds no second row for it', t => {
  const { dir, record, breaker } = ledger(t)
  const logPath = join(dir, 'gate.log')
  writeFileSync(logPath, 'GATE_PLACEMENT node=kovo-test-a\nGATE_FILE_MS {"tests/x.test.ts":9}\n')
  const recorder = createGateHealthRecorder({
    ...{ stateDir: dir, dryRun: false, now: () => NOW, say: () => {} },
    nodes: () => [],
  })
  assert.equal(record(PASS, 0), true)
  recorder.gate({ host: 'kovo-test-a', sha: 'c'.repeat(40), logPath, unavailable: false })
  recorder.flush()
  assert.deepEqual([breaker()?.events, readHealthRows(dir, () => {}).length], [1, 1])
})

test('two concurrent appends past the read ceiling both survive the compaction (shared state-file lock)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-health-concurrent-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  // Seed a ledger past the read ceiling: every append compacts it (readTail, tmp, rename).
  const filler = `${JSON.stringify({ kind: 'gate_pass', at: '2026-12-01T00:00:00Z', node: 'kovo-filler' })}\n`
  writeFileSync(
    gateWorkerHealthPath(dir),
    filler.repeat(Math.ceil(GATE_HEALTH_LEDGER_READ_BYTES / filler.length) + 16),
  )
  const row = (node: string) => ({ kind: 'gate_pass' as const, at: '2026-12-01T11:00:00Z', node })
  // Peer appender on its own thread: it appends `kovo-peer` as soon as the main append is mid-compaction.
  const cell = new Int32Array(new SharedArrayBuffer(4))
  const peer = new Worker(
    `const { workerData: w } = require('node:worker_threads')
     import(w.mod).then(m => {
       Atomics.wait(w.cell, 0, 0)
       m.appendHealthRows(w.dir, [w.row], () => {})
       Atomics.store(w.cell, 0, 2)
       Atomics.notify(w.cell, 0)
     })`,
    {
      eval: true,
      workerData: {
        mod: new URL('../scripts/lib/gate-worker-health.mts', import.meta.url).href,
        cell,
        dir,
        row: row('kovo-peer'),
      },
    },
  )
  const exited = new Promise<number>(res => peer.once('exit', res))
  // The main append's tail read reports truncation between reading the tail and renaming the compacted copy: release
  // the peer there and give it a window to finish. Unlocked, the peer lands in the file the rename then replaces;
  // locked, it waits for this append to release and appends after it.
  appendHealthRows(dir, [row('kovo-main')], () => {
    if (Atomics.load(cell, 0) !== 0) return
    Atomics.store(cell, 0, 1)
    Atomics.notify(cell, 0)
    Atomics.wait(cell, 0, 1, PEER_WINDOW_MS)
  })
  assert.equal(await exited, 0)
  const nodes = readHealthRows(dir, () => {}).map(r => r.node)
  assert.ok(nodes.includes('kovo-main'), 'the main append was lost')
  assert.ok(
    nodes.includes('kovo-peer'),
    'the concurrent peer append was lost to the compaction rename',
  )
})
