/**
 * Smart merge-train coalesce window (LAST-DATA-BACKED-FRUITS: b): a short-of-target claim waits up to 60s ONLY while
 * a sibling branch holds a live `pre-enqueue-check` pool lease, and claims at once when solo, on a P0, when the
 * target batch fills, or the instant every in-flight sibling has arrived. Virtual clock for the decision table, one
 * real child process over a real pool-leases ledger for the end-to-end early exit.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type ChildProcess } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  COALESCE_WINDOW_MS,
  coalesceSingleTicket,
  type CoalesceOpts,
} from '../scripts/lib/merge-train-coalesce.mts'
import { coalesceTargetSize } from '../scripts/lib/merge-train-batch-size.mts'
import { transactPlacement } from '../scripts/lib/pool-leases.mjs'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
type Ticket = { readonly priority?: unknown }

/** Coalesce on a virtual clock (default 2s poll); `onSleep` runs after each poll's clock advance. */
async function run(
  o: Partial<CoalesceOpts> & {
    tickets: Ticket[]
    feeders: () => number
    onSleep?: (clock: number) => void
  },
) {
  let clock = 0
  const logs: string[] = []
  const r = await coalesceSingleTicket({
    claimable: () => o.tickets,
    targetBatchSize: () => 4,
    log: m => void logs.push(m),
    windowMs: COALESCE_WINDOW_MS,
    activeDrum: () => null,
    gatesInFlight: () => 0,
    now: () => clock,
    sleep: async ms => {
      clock += ms
      o.onSleep?.(clock)
    },
    ...o,
  })
  return { r, logs, clock }
}

test('the default window is 60s', () => {
  assert.equal(COALESCE_WINDOW_MS, 60_000)
})

test('solo: 1 ticket with 0 active pre-enqueue-check leases claims in 0ms', async () => {
  const { r, logs, clock } = await run({ tickets: [{ priority: 'normal' }], feeders: () => 0 })
  assert.deepEqual([r.reason, r.waitedMs, r.queued, r.feeders], ['solo', 0, 1, 0])
  assert.equal(clock, 0, 'never slept')
  assert.deepEqual(logs, [
    'COALESCE_DECISION waited_ms=0 queued=1 active_pre_enqueue=0 reason=solo target=4 window_ms=60000',
  ])
})

test('P0: a critical ticket claims in 0ms even with active siblings, lone or mixed', async () => {
  for (const tickets of [
    [{ priority: 'critical' }],
    [{ priority: 'low' }, { priority: 'critical' }],
  ]) {
    const { r, clock } = await run({ tickets, feeders: () => 5 })
    assert.deepEqual([r.reason, r.waitedMs, clock], ['p0', 0, 0])
  }
})

test('batch_full: a claimable set already at the target claims in 0ms without reading the ledger', async () => {
  const tickets = [{}, {}, {}, {}]
  const { r } = await run({
    tickets,
    feeders: () => {
      throw new Error('ledger must not be read')
    },
  })
  assert.deepEqual([r.reason, r.waitedMs, r.feeders], ['batch_full', 0, null])
})

test('1 queued + 1 active sibling: waits, and exits early the instant the sibling arrives', async () => {
  const tickets: Ticket[] = [{ priority: 'normal' }]
  let active = 1
  const { r, logs } = await run({
    tickets,
    feeders: () => active,
    onSleep: clock => {
      if (clock < 4000) return
      tickets.push({ priority: 'normal' }) // the sibling enqueued and released its pre-enqueue-check lease
      active = 0
    },
  })
  assert.deepEqual(
    [r.reason, r.waitedMs, r.queued, r.feeders],
    ['siblings_arrived', 4000, 2, 0],
    'two 2s polls, not the 60s cap',
  )
  assert.match(
    logs[0]!,
    /^coalesce: 1\/4 claimable ticket\(s\); waiting up to 60000ms for 1 active/,
  )
  assert.equal(
    logs.at(-1),
    'COALESCE_DECISION waited_ms=4000 queued=2 active_pre_enqueue=0 reason=siblings_arrived target=4 window_ms=60000',
  )
})

test('a gate in flight claims at once despite active siblings (no window), and ends a wait when one starts', async () => {
  const idle = await run({ tickets: [{}], feeders: () => 3, gatesInFlight: () => 1 })
  assert.deepEqual([idle.r.reason, idle.r.waitedMs, idle.clock], ['gate_in_flight', 0, 0])
  assert.equal(
    idle.logs.at(-1),
    'COALESCE_DECISION waited_ms=0 queued=1 active_pre_enqueue=3 reason=gate_in_flight target=4 window_ms=60000',
  )
  let gates = 0
  const mid = await run({
    tickets: [{}],
    feeders: () => 3,
    gatesInFlight: () => gates,
    onSleep: clock => void (gates = clock >= 4000 ? 1 : 0),
  })
  assert.deepEqual([mid.r.reason, mid.r.waitedMs], ['gate_in_flight', 4000])
  const broken = await run({
    tickets: [{}],
    feeders: () => 3,
    gatesInFlight: () => {
      throw new Error('ledger torn')
    },
  })
  assert.deepEqual([broken.r.reason, broken.r.waitedMs], ['lease_ledger_error', 0])
})

test('a sibling that never arrives: the wait is capped at the 60s window', async () => {
  const { r, clock } = await run({ tickets: [{}], feeders: () => 1 })
  assert.deepEqual([r.reason, r.waitedMs, clock], ['window_elapsed', 60_000, 60_000])
})

test('mid-window short-circuits: the target fills (batch_full) or a P0 arrives (p0)', async () => {
  const filling: Ticket[] = [{}]
  const full = await run({
    tickets: filling,
    feeders: () => 3,
    onSleep: () => void filling.push({}),
  })
  assert.deepEqual([full.r.reason, full.r.waitedMs, full.r.queued], ['batch_full', 6000, 4])
  const p0: Ticket[] = [{}]
  const pre = await run({
    tickets: p0,
    feeders: () => 3,
    onSleep: () => void p0.push({ priority: 'critical' }),
  })
  assert.deepEqual([pre.r.reason, pre.r.waitedMs], ['p0', 2000])
})

test('disabled window and lone active-drum ticket claim at once; an unreadable ledger never blocks', async () => {
  const off = await run({ tickets: [{}], feeders: () => 9, windowMs: 0 })
  assert.deepEqual([off.r.reason, off.r.waitedMs], ['disabled', 0])
  const drum = await run({
    tickets: [{ priority: 'high', drum: { kind: 'feeds', drumId: 'd1' } } as Ticket],
    feeders: () => 9,
    activeDrum: () => 'd1',
  })
  assert.deepEqual([drum.r.reason, drum.r.waitedMs], ['drum_lane', 0])
  const broken = await run({
    tickets: [{}],
    feeders: () => {
      throw new Error('ledger locked')
    },
  })
  assert.deepEqual([broken.r.reason, broken.r.waitedMs], ['lease_ledger_error', 0])
  assert.match(broken.logs.at(-1)!, /active_pre_enqueue=unknown reason=lease_ledger_error/)
})

test('coalesceTargetSize: adaptive N under the recorded ceiling, clamped into the band, never mutating the queue', () => {
  const now = Date.parse('2026-12-16T00:00:00Z')
  assert.equal(coalesceTargetSize({ entries: [] }, now), 4, 'unrecorded: min(8, default ceiling 4)')
  const q = { entries: [], batchSize: 6, batchCeiling: 12 }
  assert.equal(coalesceTargetSize(q, now), 6)
  assert.deepEqual(q, { entries: [], batchSize: 6, batchCeiling: 12 })
  assert.equal(coalesceTargetSize({ ...q, batchBand: { min: 8, max: 10 } }, now), 8)
})

function tmp(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function liveOwner(t: TestContext): ChildProcess {
  return spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    stdio: 'ignore',
  }).child
}

test('real process: the queue consumer holds while a sibling pre-enqueue-check lease is live, claims when it ends', async t => {
  const dir = tmp(t, 'kovo-smart-coalesce-')
  const ledger = join(dir, 'pool-leases.json')
  const file = join(dir, 'merge-train-queue.json')
  const owner = liveOwner(t)
  transactPlacement({
    env: { KOVO_POOL_LEASES_PATH: ledger },
    jobKind: 'pre-enqueue-check',
    select: () => ({ action: 'place', node: 'kovo-worker-1', local: false, host: 'kovo-worker-1' }),
    lease: () => ({
      jobKind: 'pre-enqueue-check',
      pid: owner.pid!,
      caller: 'smart-coalesce-test',
      ttlMs: 60_000,
      cores: 1,
      ramGb: 1,
      containers: 0,
    }),
  })
  const queueLib = pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href
  const src = `
    const q = await import(${JSON.stringify(queueLib)})
    const file = ${JSON.stringify(file)}
    q.enqueueBranch({ branch: 'agents/a', sha: 'a'.repeat(40) }, { file })
    const r = await q.coalesceSingleTicket({ file, pollMs: 50 })
    console.log(JSON.stringify(r))
  `
  const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', src], {
    cwd: ROOT,
    env: {
      ...process.env,
      KOVO_POOL_LEASES_PATH: ledger,
      KOVO_STATE_DIR: dir,
      KOVO_MERGE_COALESCE_MS: String(COALESCE_WINDOW_MS),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', c => (stdout += c))
  const exited = new Promise<number | null>(r => child.on('close', r))
  await new Promise<void>((resolve, reject) => {
    child.stderr?.on('data', c => {
      stderr += c
      if (/coalesce: 1\/4 claimable ticket/.test(stderr)) resolve()
    })
    void exited.then(code =>
      reject(new Error(`exited (${code}) before holding\n${stdout}\n${stderr}`)),
    )
  })
  const reaped = new Promise(r => owner.once('exit', r))
  owner.kill('SIGKILL') // the sibling's pre-enqueue check ended
  await reaped
  assert.equal(await exited, 0, stderr)
  const r = JSON.parse(stdout.trim())
  assert.deepEqual(
    [r.reason, r.queued, r.feeders, r.targetBatchSize],
    ['siblings_arrived', 1, 0, 4],
  )
  assert.ok(r.waitedMs < COALESCE_WINDOW_MS, 'ended early, not at the 60s cap')
  assert.match(
    stderr,
    /COALESCE_DECISION waited_ms=\d+ queued=1 active_pre_enqueue=0 reason=siblings_arrived/,
  )
})

test('real process: a live merge-gate lease claims at once despite a live sibling pre-enqueue-check lease', async t => {
  const dir = tmp(t, 'kovo-smart-coalesce-gate-')
  const ledger = join(dir, 'pool-leases.json')
  const file = join(dir, 'merge-train-queue.json')
  const owner = liveOwner(t)
  for (const jobKind of ['pre-enqueue-check', 'merge-gate'])
    transactPlacement({
      env: { KOVO_POOL_LEASES_PATH: ledger },
      jobKind,
      select: () => ({
        action: 'place',
        node: 'kovo-worker-1',
        local: false,
        host: 'kovo-worker-1',
      }),
      lease: () => ({
        jobKind,
        pid: owner.pid!,
        caller: 'smart-coalesce-test',
        ttlMs: 60_000,
        cores: 1,
        ramGb: 1,
        containers: 0,
      }),
    })
  const queueLib = pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href
  const src = `
    const q = await import(${JSON.stringify(queueLib)})
    const file = ${JSON.stringify(file)}
    q.enqueueBranch({ branch: 'agents/a', sha: 'a'.repeat(40) }, { file })
    console.log(JSON.stringify(await q.coalesceSingleTicket({ file, pollMs: 50 })))
  `
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    cwd: ROOT,
    encoding: 'utf8',
    env: {
      ...process.env,
      KOVO_POOL_LEASES_PATH: ledger,
      KOVO_STATE_DIR: dir,
      KOVO_MERGE_COALESCE_MS: String(COALESCE_WINDOW_MS),
    },
  })
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout.trim())
  assert.deepEqual([out.reason, out.waitedMs, out.feeders], ['gate_in_flight', 0, 1])
  assert.match(
    r.stderr,
    /COALESCE_DECISION waited_ms=0 queued=1 active_pre_enqueue=1 reason=gate_in_flight/,
  )
})
