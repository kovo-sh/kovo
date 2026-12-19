/**
 * The fast-test runner's ONE unit pool (scripts/lib/fast-test-file-stream.mts `runUnitPool`) fed by a batch source,
 * with stub unit runners and fake timings (no real test children):
 *   - three batches, one slow file each: the wall is ~max(longest file, work / slots), not the sum of per-batch
 *     maxima (the per-batch run path idled every slot until each batch's slowest file drained);
 *   - a real failure in batch 2 stops the stream (no later batch is pulled, queued units never run) and the fake
 *     shard process exits 1; a contention flake settled by the retry hook resumes the pool;
 *   - longest-first holds across batch boundaries: a later batch's slow file starts before earlier short ones;
 *   - real process: the fake shard (REAL pool + REAL gate batch source) against the REAL coordinator dispatch;
 *   - idle telemetry: a slow batch delivery lands in `waitBatchMs` (matching the markers' `t=` stamps), a single long
 *     tail unit in `drainMs`, and the buckets partition the idle slot time.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  openGateBatchSource,
  runUnitPool,
  staticUnitSource,
  unitOrder,
  type PoolTiming,
  type PoolUnit,
  type UnitSource,
} from '../scripts/lib/fast-test-file-stream.mts'
import { createBatchDispatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FAKE_SHARD = join(ROOT, 'tests', 'helpers', 'fake-stream-shard.ts')

interface Result {
  readonly file: string
  readonly ok: boolean
}
const sleep = (ms: number) => new Promise(res => setTimeout(res, ms))
const unit = (file: string, ms: number): PoolUnit => ({
  files: [file],
  expectedMs: ms,
  affected: false,
})

/** In-process source over fixed batches (group 0 = first batch), delivered after a short "round trip". */
function batchSource(batches: readonly (readonly PoolUnit[])[]) {
  const settled: Array<[number, boolean]> = []
  const pulled: number[] = []
  let closedStopped: boolean | null = null
  let i = 0
  const source: UnitSource<Result> = {
    async next() {
      await sleep(5)
      if (i >= batches.length) return null
      pulled.push(i)
      return { id: i, units: batches[i++] }
    },
    settled: (id, _results, ok) => void settled.push([id, ok]),
    close: stopped => void (closedStopped = stopped),
  }
  return { source, settled, pulled, closed: () => closedStopped }
}

const ms = (u: PoolUnit) => u.expectedMs

test('three batches, one slow file each: wall ~ max(longest, work / slots), not the sum of batch maxima', async () => {
  const SLOW = 300
  const batches = [1, 2, 3].map(b => [
    unit(`tests/slow-${b}.test.ts`, SLOW),
    ...[1, 2, 3, 4].map(k => unit(`tests/fast-${b}-${k}.test.ts`, 20)),
  ])
  const { source, settled } = batchSource(batches)
  const t0 = Date.now()
  const out = await runUnitPool<PoolUnit, Result>({
    jobs: 3,
    limited: { test: () => false, max: 1 },
    source,
    run: async u => {
      await sleep(ms(u))
      return { results: [{ file: u.files[0], ok: true }], requeue: [] }
    },
    settle: null,
  })
  const wall = Date.now() - t0
  const work = batches.flat().reduce((n, u) => n + ms(u), 0)
  const ideal = Math.max(SLOW, work / 3)
  const perBatchSum = 3 * SLOW
  assert.equal(out.results.length, 15)
  assert.equal(out.stopped, false)
  assert.deepEqual(settled.map(([id]) => id).sort(), [0, 1, 2])
  assert.ok(settled.every(([, ok]) => ok))
  // The three slow files overlap: well under the 900ms the per-batch path needed, near the 300ms ideal.
  assert.ok(
    wall < (ideal + perBatchSum) / 2,
    `wall ${wall}ms, ideal ${ideal}ms, per-batch ${perBatchSum}ms`,
  )
})

test('a real failure in batch 2 stops the stream: no later batch is pulled and the pool reports stopped', async () => {
  const batches = [1, 2, 3, 4].map(b => [1, 2].map(k => unit(`tests/b${b}-${k}.test.ts`, 10)))
  const { source, settled, pulled, closed } = batchSource(batches)
  const ran: string[] = []
  const hook: string[][] = []
  const out = await runUnitPool<PoolUnit, Result>({
    jobs: 2,
    limited: { test: () => false, max: 1 },
    source,
    run: async u => {
      ran.push(u.files[0])
      await sleep(ms(u))
      return {
        results: [{ file: u.files[0], ok: u.files[0] !== 'tests/b2-1.test.ts' }],
        requeue: [],
      }
    },
    settle: async failed => (hook.push(failed.map(r => r.file)), false),
  })
  assert.equal(out.stopped, true)
  assert.equal(closed(), true)
  assert.deepEqual(hook, [['tests/b2-1.test.ts']])
  assert.ok(!ran.some(f => f.startsWith('tests/b4-')), `batch 4 never ran: ${ran}`)
  assert.ok(!pulled.includes(3), `batch 4 never pulled: ${pulled}`)
  assert.deepEqual(
    settled.find(([id]) => id === 1),
    [1, false],
    'the failing batch settles not-ok',
  )
})

test('a contention flake settled by the retry hook resumes the pool and every batch settles ok', async () => {
  const batches = [1, 2, 3].map(b => [1, 2].map(k => unit(`tests/f${b}-${k}.test.ts`, 5)))
  const { source, settled } = batchSource(batches)
  const out = await runUnitPool<PoolUnit, Result>({
    jobs: 2,
    limited: { test: () => false, max: 1 },
    source,
    run: async u => {
      await sleep(ms(u))
      return {
        results: [{ file: u.files[0], ok: u.files[0] !== 'tests/f1-2.test.ts' }],
        requeue: [],
      }
    },
    settle: async () => true,
  })
  assert.equal(out.stopped, false)
  assert.equal(out.results.length, 6)
  assert.deepEqual(
    settled.sort(([a], [b]) => a - b),
    [
      [0, true],
      [1, true],
      [2, true],
    ],
  )
})

test('longest-first ordering holds across batch boundaries; requeued units go first', async () => {
  // 2 slots: batch 0's long file + short files fill them; once fewer than 2 units are queued the pool pulls batch 1,
  // whose slow file must start before batch 0's last short file (expected-time order, not delivery order).
  const batches = [
    [1, 2, 3]
      .map(k => unit(`tests/a-short-${k}.test.ts`, 4 - k))
      .concat(unit('tests/a-long.test.ts', 40)),
    [unit('tests/b-slow.test.ts', 30), unit('tests/b-tiny.test.ts', 0)],
  ]
  const { source, pulled } = batchSource(batches)
  const started: string[] = []
  await runUnitPool<PoolUnit, Result>({
    jobs: 2,
    limited: { test: () => false, max: 1 },
    source,
    run: async u => {
      started.push(u.files[0])
      await sleep(u.files[0] === 'tests/a-long.test.ts' ? 120 : 30)
      return { results: [{ file: u.files[0], ok: true }], requeue: [] }
    },
    settle: null,
  })
  assert.deepEqual(pulled, [0, 1])
  assert.deepEqual(started, [
    'tests/a-long.test.ts',
    'tests/a-short-1.test.ts',
    'tests/a-short-2.test.ts',
    'tests/b-slow.test.ts',
    'tests/a-short-3.test.ts',
    'tests/b-tiny.test.ts',
  ])
  assert.deepEqual(
    [...batches.flat()]
      .sort(unitOrder)
      .map(u => u.files[0])
      .slice(0, 2),
    ['tests/a-long.test.ts', 'tests/b-slow.test.ts'],
  )

  // A rejected shared batch hands its files back: they run before everything still queued.
  const order: string[] = []
  const fallback = unit('tests/z-fallback.test.ts', 0)
  await runUnitPool<PoolUnit, Result>({
    jobs: 1,
    limited: { test: () => false, max: 1 },
    source: batchSource([[unit('tests/batch.test.ts', 50), unit('tests/next.test.ts', 10)]]).source,
    run: async u => {
      order.push(u.files[0])
      const requeue = u.files[0] === 'tests/batch.test.ts' ? [fallback] : []
      return { results: requeue.length ? [] : [{ file: u.files[0], ok: true }], requeue }
    },
    settle: null,
  })
  assert.deepEqual(order, ['tests/batch.test.ts', 'tests/z-fallback.test.ts', 'tests/next.test.ts'])
})

test('real process: a failure in batch 2 stops the shard with exit 1; batch 3 never runs or finishes', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-stream-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const files = ['h', 'b1', 'b2', 'b3'].map(n => `tests/pool-${n}.test.ts`)
  writeFileSync(
    join(dir, 'timings.json'),
    JSON.stringify({ version: 1, files: Object.fromEntries(files.map(f => [f, 20])) }),
  )
  const signal = join(dir, 'signal.log')
  const token = `pool${process.pid}-1`
  // Batch 2's failure settles only after the lookahead batch 3 landed in the inbox: the shard's close removes the
  // inbox, so a delivery racing that removal would hit ENOENT mid tmp+rename (the dispatch rejects the poll).
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FAKE_TIMINGS: join(dir, 'timings.json'),
    FAKE_FAIL: 'tests/pool-b2.test.ts',
    FAKE_FAIL_AFTER: join(dir, '.kovo', 'gate-batches', token, '3'),
    KOVO_GATE_BATCH_SIGNAL: signal,
  }
  delete env.NODE_TEST_CONTEXT
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [FAKE_SHARD, '--token', token, '--head-csv', files[0], '--jobs', '1'],
    { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  let out = ''
  child.stdout?.on('data', c => (out += c))
  child.stderr?.on('data', c => (out += c))
  const done = new Promise<number>(res => child.on('close', code => res(code ?? 1)))
  const shard = { token, logPath: signal, host: 'local' }
  const dispatch = createBatchDispatch(
    [shard],
    [[files[1]], [files[2]], [files[3]]],
    async (_s, inbox, n, list) => {
      writeFileSync(`${inbox}/${n}.tmp`, list ? `${list.join('\n')}\n` : 'END\n')
      renameSync(`${inbox}/${n}.tmp`, `${inbox}/${n}`)
      return true
    },
  )
  let exited = false
  void done.then(() => (exited = true))
  while (!exited) {
    assert.deepEqual(await dispatch.poll(), [])
    await sleep(20)
  }
  assert.equal(await done, 1, out)
  await dispatch.poll()
  assert.match(out, new RegExp(`^\\[gate-batch\\] DONE ${token} 2 files=1 rc=1 t=\\d+$`, 'm'))
  // The lookahead claimed batch 3 while batch 2 ran: it is never DONE (the cover check rejects it) and never ran.
  assert.doesNotMatch(out, new RegExp(`DONE ${token} 3 `))
  assert.deepEqual(
    dispatch.ledgers[0].done.map(d => d.n),
    [1, 2],
  )
  assert.deepEqual(
    dispatch.ledgers[0].claimed.map(c => c.files),
    [[files[3]]],
  )
  assert.deepEqual(dispatch.pending(), [])
  assert.doesNotMatch(out, /UNIT_WALL \d+ tests\/pool-b3/)
})

/** busy + idle = slots x wall, and the idle buckets partition idle (each rounded: a few ms of slack). */
function assertPartition(t: PoolTiming) {
  const parts = t.waitBatchMs + t.drainMs + t.settleMs + t.blockedMs
  assert.equal(t.idleWorkerMs, parts)
  assert.ok(Math.abs(t.busyWorkerMs + t.idleWorkerMs - t.slots * t.wallMs) <= 4, JSON.stringify(t))
}

test('idle telemetry: a slow batch delivery reports waitBatchMs > 0 and matching t= stamps', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pool-idle-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const token = `idle${process.pid}-1`
  const lines: string[] = []
  const source = await openGateBatchSource<Result>({
    token,
    head: [],
    headFiles: 0,
    plan: files => files.map(f => unit(f, 20)),
    root,
    env: {},
    write: line => void lines.push(line),
    waitMs: null,
  })
  const inbox = join(root, '.kovo', 'gate-batches', token)
  const DELAY = 150
  const deliver = (n: number, body: string) => {
    mkdirSync(inbox, { recursive: true })
    writeFileSync(join(inbox, `${n}.tmp`), body)
    renameSync(join(inbox, `${n}.tmp`), join(inbox, String(n)))
  }
  const t1 = setTimeout(() => deliver(1, 'tests/idle-a.test.ts\n'), DELAY)
  const t2 = setTimeout(() => deliver(2, 'END\n'), DELAY + 120)
  t.after(() => (clearTimeout(t1), clearTimeout(t2)))
  const out = await runUnitPool<PoolUnit, Result>({
    jobs: 1,
    limited: { test: () => false, max: 1 },
    source,
    run: async u => (await sleep(20), { results: [{ file: u.files[0], ok: true }], requeue: [] }),
    settle: null,
  })
  assert.equal(out.results.length, 1)
  const stamp = (re: RegExp) => {
    const m = lines.map(l => re.exec(l)).find(x => x !== null)
    assert.ok(m, `${re} in ${lines.join(' | ')}`)
    return Number(m[1])
  }
  const want1 = stamp(new RegExp(`^\\[gate-batch\\] WANT ${token} 1 \\S+ t=(\\d+)$`))
  const done1 = stamp(new RegExp(`^\\[gate-batch\\] DONE ${token} 1 files=1 rc=0 t=(\\d+)$`))
  stamp(new RegExp(`^\\[gate-batch\\] END ${token} 2 t=(\\d+)$`))
  const json = lines.find(l => l.startsWith('GATE_POOL_TIMING '))
  assert.ok(json, lines.join('\n'))
  const timing = JSON.parse(json.slice('GATE_POOL_TIMING '.length)) as PoolTiming & {
    token: string
  }
  assert.equal(timing.token, token)
  assert.equal(timing.units, 1)
  assertPartition(timing)
  // WANT 1 at the pool's start; the slot idled on the source until the batch landed (>= DELAY, < DELAY + polls).
  assert.equal(want1, 0, 'WANT 1 is stamped at the pool start')
  assert.ok(timing.waitBatchMs >= DELAY - 10, JSON.stringify(timing))
  assert.ok(timing.waitBatchMs <= done1 - want1, `wait ${timing.waitBatchMs} vs DONE t=${done1}`)
  assert.ok(done1 - want1 >= timing.waitBatchMs + 15, 'DONE follows the wait plus the unit')
  assert.ok(timing.busyWorkerMs >= 15, JSON.stringify(timing))
})

test('idle telemetry: a single long tail unit shows up in drainMs', async () => {
  let timing: PoolTiming | null = null
  const units = [
    unit('tests/tail-long.test.ts', 200),
    ...[1, 2, 3].map(k => unit(`tests/tail-${k}.test.ts`, 10)),
  ]
  const base = staticUnitSource<Result>(units)
  await runUnitPool<PoolUnit, Result>({
    jobs: 4,
    limited: { test: () => false, max: 4 },
    source: { ...base, close: (_stopped, tm) => void (timing = tm) },
    run: async u => (
      await sleep(ms(u)),
      { results: [{ file: u.files[0], ok: true }], requeue: [] }
    ),
    settle: null,
  })
  assert.ok(timing)
  const tm: PoolTiming = timing
  assertPartition(tm)
  assert.equal(tm.slots, 4)
  assert.equal(tm.units, 4)
  // Every unit started at once; three slots then sat out the long file: ~3 x 190 ms of tail.
  assert.ok(tm.drainMs >= 450, JSON.stringify(tm))
  assert.ok(tm.drainMs > 10 * (tm.waitBatchMs + tm.blockedMs + tm.settleMs), JSON.stringify(tm))
})
