/**
 * The standing consumer's append-only log gets one `MERGE_LOG_CLOCK` line per train cycle (fix-p0-clock-lock-leak P2).
 * One `drainRollingTrain` call loops over many cycles; a clock written once per drain call dated every later cycle's
 * lines at the drain start, so `windowedMergeLines` dropped them (gate-cache hit %, BATCH_ADAPT, SOLO_FANOUT and
 * MERGE_INFRA_FAULT read low). The drain now writes the clock at each cycle boundary through its own log.
 * Real process: a child node runs the real `drainRollingTrain` (injected cycle runner, flock and freshness probe) and
 * the parent dates the child's real stderr with the reader's own `dateMergeLogLines`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { MERGE_LOG_CLOCK_TAG, dateMergeLogLines } from '../scripts/lib/merge-log-clock.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE = pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
const CYCLES_WITH_WORK = 2

/** Child: a drain over CYCLES_WITH_WORK landing cycles + the empty one; each cycle stamps its start/end on stderr. */
const CHILD = `
const q = await import(${JSON.stringify(QUEUE)})
const dir = process.argv[1]
let ran = 0
const pause = () => new Promise(r => setTimeout(r, 15))
const r = await q.drainRollingTrain({ base: 'main' }, {
  file: dir + '/q.json',
  lockPath: dir + '/l',
  redLock: dir + '/main-red.lock',
  stopped: () => false,
  coalesce: async () => null,
  sweepOrphans: async () => {},
  codeFreshness: { check: () => ({ stale: false }) },
  acquireLock: () => ({ release() {} }),
  runCycle: async () => {
    ran += 1
    process.stderr.write('CYCLE_START n=' + ran + ' ms=' + Date.now() + '\\n')
    process.stderr.write('merge-batch: GATE_CACHE hit n=' + ran + '\\n')
    await pause()
    process.stderr.write('CYCLE_END n=' + ran + ' ms=' + Date.now() + '\\n')
    await pause()
    return ran <= ${CYCLES_WITH_WORK}
      ? { dequeued: 1, merged: ['b' + ran], queue: { settled: { failed: [] } } }
      : { dequeued: 0 }
  },
})
process.stdout.write(JSON.stringify({ status: r.status, cycles: r.cycles.length, ran }))
`

test('a multi-cycle drain writes one MERGE_LOG_CLOCK line per cycle; each cycle dates at its own start', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drain-clock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD, dir], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as { status: string; cycles: number; ran: number }
  assert.deepEqual(out, { status: 'DRAINED', cycles: CYCLES_WITH_WORK, ran: CYCLES_WITH_WORK + 1 })

  const lines = r.stderr.split('\n')
  const clocks = lines.filter(l => l.includes(`${MERGE_LOG_CLOCK_TAG} at=`))
  assert.equal(clocks.length, out.ran, `one clock line per cycle:\n${r.stderr}`)
  // Every cycle's clock precedes its own lines (the cycle boundary), never one clock for the whole drain.
  const order = lines.filter(l => l.includes(MERGE_LOG_CLOCK_TAG) || l.startsWith('CYCLE_START'))
  for (let i = 0; i < out.ran; i++) {
    assert.ok(order[2 * i]?.includes(MERGE_LOG_CLOCK_TAG), `clock before cycle ${i + 1}`)
    assert.ok(order[2 * i + 1]?.startsWith(`CYCLE_START n=${i + 1} `), `cycle ${i + 1}`)
  }

  // The reader dates each cycle's gate line inside that cycle: past the previous cycle's end, never at drain start.
  const stamp = (tag: string, n: number) =>
    Number(new RegExp(`^${tag} n=${n} ms=(\\d+)$`, 'm').exec(r.stderr)?.[1])
  const dated = dateMergeLogLines(r.stderr, null)
  const drainStartMs = Date.parse(/ at=(\S+)/.exec(clocks[0] ?? '')?.[1] ?? '')
  for (let n = 1; n <= out.ran; n++) {
    const row = dated.find(d => d.line.endsWith(`GATE_CACHE hit n=${n}`))
    assert.ok(
      row && row.time.kind === 'at',
      `cycle ${n} gate line is dated: ${JSON.stringify(row)}`,
    )
    assert.ok(row.time.ms <= stamp('CYCLE_START', n), `cycle ${n} clock never postdates its lines`)
    if (n === 1) continue
    assert.notEqual(row.time.ms, drainStartMs, `cycle ${n} is never dated at the drain start`)
    assert.ok(
      row.time.ms >= stamp('CYCLE_END', n - 1),
      `cycle ${n} is dated after cycle ${n - 1} ended, not at drain start`,
    )
  }
})
