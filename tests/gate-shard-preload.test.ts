/**
 * Shard-1 static-phase pre-load: harvested from a recorded 3-shard gate log (shard 1 the long pole: typecheck +
 * strict-scope overlap its fast suites), stored next to the file timings, and charged by the LPT packer and the
 * gate-demand savings prediction alike. Missing / corrupt history => zero pre-load (plain LPT).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  balanceShardsByCapacity,
  harvestGateLogTimings,
  predictFastSuiteMs,
  readGateTimings,
  readShard1PreloadMs,
  shard1PreloadSample,
} from '../scripts/lib/gate-shard-balance.mts'

const FAST = 'fast-behavioral-suites-quarantine-orphan-check'
/** Evidence gate (2026-12-12, bh-fix-persona-liveness-redirect-policy): files and walls per shard. */
const SHARDS = [
  {
    n: 747,
    wallS: 123,
    phases: `static-checks-9-9:14.2,strict-scope-typecheck-ratchet:22.2,typecheck:63.7`,
  },
  { n: 690, wallS: 76, phases: '' },
  { n: 613, wallS: 72, phases: '' },
]
/** The balancer packed equal predicted loads (300s of summed per-file ms per shard). */
const SHARD_LOAD_MS = 300_000

function fixture() {
  const timings = new Map<string, number>()
  const lists: string[][] = SHARDS.map((sh, k) => {
    const files = Array.from({ length: sh.n }, (_, i) => `tests/s${k + 1}-f${i}.test.ts`)
    for (const f of files) timings.set(f, SHARD_LOAD_MS / sh.n)
    return files
  })
  const section = (k: number) => {
    const sh = SHARDS[k]
    const ms = Object.fromEntries(lists[k].map(f => [f, Math.round(SHARD_LOAD_MS / sh.n)]))
    const phases = [sh.phases, `${FAST}:${sh.wallS.toFixed(1)}`].filter(Boolean).join(',')
    return (
      `\n==== shard ${k + 1}/3 @ node${k + 1} (exit 0)\nGATE_FILE_MS ${JSON.stringify(ms)}\n` +
      `GATE_TIMING phases=${phases} selected=${sh.n}/2050 shards=${sh.wallS * 1000}\nworker-gate: PASS (${sh.wallS}s)\n`
    )
  }
  const log =
    `[sharded-gate] FAST_LANE=full selected=2050/2050 (full) K=3 weights=node1:1.00,node2:1.00,node3:1.00\n` +
    `GATE_TIMING phases=typecheck:63.7,${FAST}:123.0 selected=2050/2050 shards=123000,76000,72000 K=3\n` +
    `[sharded-gate] PASS\n${[0, 1, 2].map(section).join('')}`
  return { timings, files: lists.flat(), log }
}

test('recorded 3-shard log: pre-load learned, shard 1 gets fewer files, predicted max-shard wall drops', () => {
  const { timings, files, log } = fixture()
  const dir = mkdtempSync(join(tmpdir(), 'gate-shard-preload-'))
  try {
    const store = join(dir, 'gate-test-timings.json')
    writeFileSync(store, JSON.stringify({ version: 1, files: Object.fromEntries(timings) }))
    assert.equal(readShard1PreloadMs(store), 0, 'no sharded history yet => zero pre-load')
    const logPath = join(dir, 'gate.log')
    writeFileSync(logPath, log)
    assert.equal(harvestGateLogTimings(logPath, store), files.length)
    const preload = readShard1PreloadMs(store)
    // s = 600000 load-ms / 148000 wall-ms; P = 123000 * s - 300000 ~= 198.6k (the overlap-aware ~47s excess).
    assert.ok(Math.abs(preload - 198_649) <= 2, `preload ${preload}`)
    assert.equal(readGateTimings(store).size, files.length, 'file timings kept beside the pre-load')

    const s = (2 * SHARD_LOAD_MS) / ((76 + 72) * 1000) // sibling throughput, load-ms per wall-ms
    const before = balanceShardsByCapacity(files, [1, 1, 1], readGateTimings(store))
    const beforeWalls = before.map((sh, i) => (sh.expectedMs + (i === 0 ? preload : 0)) / s / 1000)
    const after = balanceShardsByCapacity(files, [1, 1, 1], readGateTimings(store), preload)
    const afterWalls = after.map(sh => sh.expectedMs / s / 1000)
    const fmt = (w: number[]) => w.map(x => `${x.toFixed(1)}s`).join('/')
    process.stdout.write(
      `# predicted shard walls before ${fmt(beforeWalls)} after ${fmt(afterWalls)}\n`,
    )
    assert.ok(after[0].files.length < before[0].files.length, 'shard 1 gets fewer files')
    assert.ok(after[0].files.length < Math.min(after[1].files.length, after[2].files.length))
    assert.ok(
      Math.max(...afterWalls) < Math.max(...beforeWalls) - 25,
      'predicted max-shard wall drops',
    )
    assert.ok(Math.max(...afterWalls) - Math.min(...afterWalls) < 1, 'shards finish together')
    assert.deepEqual(
      after.flatMap(sh => sh.files).sort(),
      [...files].sort(),
      'exact disjoint cover',
    )

    // The gate-demand prediction charges the same pre-load (single node runs static too).
    const pred = predictFastSuiteMs(files, 1, 3, readGateTimings(store), preload)
    assert.equal(pred.shardedMs, Math.max(...after.map(sh => sh.expectedMs)))
    assert.ok(
      Math.abs(pred.singleMs - (3 * SHARD_LOAD_MS + preload)) < 1000,
      'single node carries it too',
    )

    // EWMA: a second identical gate keeps the estimate; the sample count grows.
    harvestGateLogTimings(logPath, store)
    const raw = JSON.parse(readFileSync(store, 'utf8'))
    assert.equal(raw.shard1.samples, 2)
    assert.ok(Math.abs(raw.shard1.preloadMs - preload) < 1000)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('missing store, corrupt history, single-node or failed shard logs => zero pre-load', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-shard-preload-'))
  try {
    const store = join(dir, 'gate-test-timings.json')
    assert.equal(readShard1PreloadMs(store), 0, 'missing store')
    writeFileSync(store, '{not json')
    assert.equal(readShard1PreloadMs(store), 0, 'unreadable store')
    for (const shard1 of [
      { preloadMs: -5, samples: 1 },
      { preloadMs: 'x', samples: 1 },
      { preloadMs: 9, samples: 0 },
    ]) {
      writeFileSync(store, JSON.stringify({ version: 1, files: {}, shard1 }))
      assert.equal(readShard1PreloadMs(store), 0, `malformed ${JSON.stringify(shard1)}`)
    }
    const { timings, log } = fixture()
    assert.equal(
      shard1PreloadSample('GATE_FILE_MS {"tests/a.test.ts":5}\n', timings, new Map()),
      null,
    )
    assert.equal(shard1PreloadSample(log.replace('(exit 0)', '(exit 1)'), timings, new Map()), null)
    assert.equal(
      shard1PreloadSample(log.replace(/^\[sharded-gate\] FAST_LANE.*$/m, ''), timings, new Map()),
      null,
    )
    const files = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', 'tests/d.test.ts']
    assert.deepEqual(
      balanceShardsByCapacity(files, [1, 1], new Map(), 0),
      balanceShardsByCapacity(files, [1, 1], new Map()),
      'zero pre-load is plain LPT',
    )
    assert.throws(() => balanceShardsByCapacity(files, [1, 1], new Map(), Number.NaN), /pre-load/)
    // A huge pre-load still leaves shard 1 one file (non-empty floor) and covers every file.
    const skew = balanceShardsByCapacity(files, [1, 1], new Map(), 1e9)
    assert.equal(skew[0].files.length, 1)
    assert.deepEqual(skew.flatMap(sh => sh.files).sort(), files)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
