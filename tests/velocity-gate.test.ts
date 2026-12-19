import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'velocity-gate.mjs')
const roots: string[] = []

interface Tripwire {
  id: string
  value: number
  threshold: number
  detail: string
}
interface GateResult {
  action: 'GREEN' | 'TRIPPED'
  windowHours: number
  tripped: Tripwire[]
  metrics: Record<string, { value: number; sampleCount: number }>
}
interface MergeMetrics {
  merge_median_sec: { value: number; sampleCount: number; definition: string }
  merge_bounce_rate: {
    value: number
    sampleCount: number
    bounces: number
    byStatus: Record<string, number>
    byReason: Record<string, number>
    firstTryLandings: number
    retriedAttempts: number
  }
}
interface TrainTicket {
  status: string
  state?: 'landed' | 'failed' | 'queued' | 'in_flight'
  /** claim -> settle seconds. */
  sec?: number
  attempts?: number
  stream?: string
  /** Gate log body written next to the ticket and referenced by its failure record. */
  gateLog?: string
  /** Hours before now the ticket settled (default 0.1h, inside the 6h window). */
  ageHours?: number
}

interface Fixture {
  merges?: Array<[status: string, elapsedSec: number]>
  /** merge-train-queue.json entries (the train's settled verdicts). */
  train?: TrainTicket[]
  /** Legacy merge-stream line stream names (default agents/s<i>). */
  mergeStreams?: string[]
  workerLogs?: boolean[]
  timingsMs?: Record<string, number>
  redLockAgeMin?: number
  isolatedFiles?: string[]
  /** Timed files deliberately NOT created on disk (simulates a deleted test). */
  deletedFiles?: string[]
}

function runGate(fx: Fixture): GateResult {
  const root = mkdtempSync(join(tmpdir(), 'velocity-gate-'))
  roots.push(root)
  const mergeDir = join(root, 'merge-logs')
  const workerDir = join(root, 'worker-logs')
  mkdirSync(mergeDir)
  mkdirSync(workerDir)
  ;(fx.merges ?? []).forEach(([status, sec], i) => {
    const stream = fx.mergeStreams?.[i] ?? `agents/s${i}`
    const line = `merge-stream: ${status} (base=main aaaaaaaa..bbbbbbbb, stream=${stream}, elapsed=${sec}s)`
    writeFileSync(join(mergeDir, `agents-s${i}.log`), `worker-gate: PASS\n${line}\n`)
  })
  if (fx.train) {
    const now = Date.now()
    const entries = fx.train.map((t, i) => {
      const settled = now - (t.ageHours ?? 0.1) * 3_600_000
      const logPath = t.gateLog === undefined ? null : join(root, `gate-${i}.log`)
      if (logPath) writeFileSync(logPath, t.gateLog ?? '')
      const state = t.state ?? (t.status === 'MERGED' ? 'landed' : 'failed')
      return {
        branch: `agents/${t.stream ?? `t${i}`}`,
        sha: 'a'.repeat(40),
        stream: t.stream ?? `t${i}`,
        state,
        attempts: t.attempts ?? 1,
        enqueuedAt: new Date(settled - 600_000).toISOString(),
        claimedAt: new Date(settled - (t.sec ?? 60) * 1000).toISOString(),
        updatedAt: new Date(settled).toISOString(),
        status: t.status,
        reason: '',
        logPath,
        failure: logPath ? { status: t.status, logPath, summary: 'gate failed' } : null,
      }
    })
    const queue = {
      schema: 'kovo.merge-train-queue/v1',
      updatedAt: new Date(now).toISOString(),
      entries,
    }
    writeFileSync(join(root, 'merge-train-queue.json'), JSON.stringify(queue))
  }
  ;(fx.workerLogs ?? []).forEach((pool, i) => {
    writeFileSync(
      join(workerDir, `w${i}.log`),
      pool ? '[run-batch] POOL_WAIT reason=headroom\n' : 'done\n',
    )
  })
  for (const rel of fx.isolatedFiles ?? []) {
    mkdirSync(join(root, 'tests'), { recursive: true })
    writeFileSync(join(root, rel), '// @isolated\nimport "node:test"\n')
  }
  const timingsMs = fx.timingsMs ?? { 'tests/a.test.ts': 900 }
  const isolated = new Set(fx.isolatedFiles ?? [])
  const deleted = new Set(fx.deletedFiles ?? [])
  for (const rel of Object.keys(timingsMs)) {
    if (isolated.has(rel) || deleted.has(rel)) continue
    mkdirSync(join(root, 'tests'), { recursive: true })
    writeFileSync(join(root, rel), 'import "node:test"\n')
  }
  const timings = join(root, 'fast-test-timings.json')
  writeFileSync(timings, JSON.stringify({ version: 1, files: timingsMs }))
  const redLock = join(root, 'main-red.lock')
  if (fx.redLockAgeMin !== undefined) {
    writeFileSync(redLock, 'red\n')
    const t = new Date(Date.now() - fx.redLockAgeMin * 60_000)
    utimesSync(redLock, t, t)
  }
  const out = execFileSync(
    process.execPath,
    [
      SCRIPT,
      '--json',
      '--skip-gh',
      '--merge-logs-dir',
      mergeDir,
      '--worker-logs-dir',
      workerDir,
      '--timings-file',
      timings,
      '--red-lock',
      redLock,
    ],
    { encoding: 'utf8', cwd: root, env: { ...process.env, KOVO_STATE_DIR: root } },
  )
  return JSON.parse(out) as GateResult
}

const ids = (r: GateResult) => r.tripped.map(t => t.id)

describe('velocity-gate tripwires', () => {
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })

  it('is GREEN with no tripped metrics when every metric is within threshold', () => {
    const r = runGate({
      merges: [
        ['PASS', 40],
        ['PASS', 55],
        ['PASS', 60],
        ['GATE_FAILED', 50],
        ['PASS', 45],
      ],
      workerLogs: [false, false, true, false, false],
      timingsMs: { 'tests/a.test.ts': 4000, 'tests/b.test.ts': 12_000 },
      redLockAgeMin: 3,
    })
    assert.equal(r.action, 'GREEN')
    assert.deepEqual(r.tripped, [])
    assert.equal(r.windowHours, 6)
    assert.equal(r.metrics.merge_median_sec.value, 50)
    assert.equal(r.metrics.merge_bounce_rate.value, 0.2)
  })

  it('stays GREEN with sampleCount 0 when all telemetry is absent', () => {
    const r = runGate({})
    assert.equal(r.action, 'GREEN')
    assert.equal(r.metrics.merge_median_sec.sampleCount, 0)
    assert.equal(r.metrics.pool_saturation_rate.sampleCount, 0)
    assert.equal(r.metrics.red_lock_stall_min.sampleCount, 0)
  })

  it('trips merge_median_sec when the median merge takes 95s', () => {
    const r = runGate({
      merges: [
        ['PASS', 90],
        ['PASS', 95],
        ['PASS', 120],
      ],
    })
    assert.equal(r.action, 'TRIPPED')
    assert.deepEqual(ids(r), ['merge_median_sec'])
    assert.equal(r.tripped[0].value, 95)
    assert.equal(r.tripped[0].threshold, 75)
  })

  it('trips merge_bounce_rate on 3/5 bounced merges', () => {
    const r = runGate({
      merges: [
        ['PASS', 30],
        ['GATE_FAILED', 30],
        ['BASE_MOVED', 30],
        ['CONFLICT', 30],
        ['PASS', 30],
      ],
    })
    assert.deepEqual(ids(r), ['merge_bounce_rate'])
    assert.equal(r.tripped[0].value, 0.6)
  })

  it('trips red_lock_stall_min on a main-red.lock held for 20 minutes', () => {
    const r = runGate({ redLockAgeMin: 20 })
    assert.deepEqual(ids(r), ['red_lock_stall_min'])
    assert.ok(r.tripped[0].value >= 19.9)
  })

  it('trips pool_saturation_rate when 2/4 worker logs hit POOL_WAIT', () => {
    const r = runGate({ workerLogs: [true, false, true, false] })
    assert.deepEqual(ids(r), ['pool_saturation_rate'])
    assert.equal(r.tripped[0].value, 0.5)
  })

  it('trips slow_fast_test_sec on a 19000ms fast-test file', () => {
    const r = runGate({ timingsMs: { 'tests/fast.test.ts': 2000, 'tests/slow.test.ts': 19_000 } })
    assert.deepEqual(ids(r), ['slow_fast_test_sec'])
    assert.equal(r.tripped[0].value, 19)
    assert.match(r.tripped[0].detail, /tests\/slow\.test\.ts=19s/)
  })

  it('excludes // @isolated files from slow_fast_test_sec', () => {
    const r = runGate({
      timingsMs: { 'tests/iso.test.ts': 30_000 },
      isolatedFiles: ['tests/iso.test.ts'],
    })
    assert.equal(r.action, 'GREEN')
    assert.equal((r.metrics.slow_fast_test_sec as unknown as { excluded: number }).excluded, 1)
  })

  it('ignores stale timing entries for deleted test files', () => {
    const r = runGate({
      timingsMs: { 'tests/kept.test.ts': 2000, 'tests/deleted.test.ts': 17_500 },
      deletedFiles: ['tests/deleted.test.ts'],
    })
    assert.equal(r.action, 'GREEN')
    const m = r.metrics.slow_fast_test_sec as unknown as { stale: number }
    assert.equal(m.stale, 1)
  })

  it('takes merge samples from the merge-train queue when no merge-stream line exists', () => {
    const r = runGate({
      train: [
        { status: 'MERGED', sec: 90 },
        { status: 'MERGED', sec: 100, attempts: 3 },
        { status: 'MERGED', sec: 110 },
        { status: 'CONFLICT_DEFERRED', attempts: 12 },
        { status: 'MERGED', sec: 30, ageHours: 7 }, // settled before the 6h window
        { status: 'MERGED', state: 'in_flight' }, // not settled
      ],
    })
    const m = r.metrics as unknown as MergeMetrics
    assert.equal(m.merge_median_sec.sampleCount, 3)
    assert.equal(m.merge_median_sec.value, 100)
    assert.match(m.merge_median_sec.definition, /claim->land/)
    assert.deepEqual(ids(r), ['merge_median_sec'])
    assert.equal(m.merge_bounce_rate.sampleCount, 3) // CONFLICT_DEFERRED is not a decided gate attempt
    assert.deepEqual(m.merge_bounce_rate.byStatus, { CONFLICT_DEFERRED: 1, MERGED: 3 })
    assert.equal(m.merge_bounce_rate.firstTryLandings, 2)
    assert.equal(m.merge_bounce_rate.retriedAttempts, 2)
  })

  it('still parses legacy merge-stream lines and counts a train duplicate once', () => {
    const r = runGate({
      merges: [
        ['PASS', 40],
        ['GATE_FAILED', 50],
      ],
      mergeStreams: ['agents/dup', 'agents/legacy-only'],
      train: [{ status: 'MERGED', sec: 20, stream: 'dup' }],
    })
    const m = r.metrics as unknown as MergeMetrics
    assert.equal(m.merge_bounce_rate.sampleCount, 2)
    assert.deepEqual(m.merge_bounce_rate.byStatus, { GATE_FAILED: 1, MERGED: 1 })
    assert.equal(m.merge_median_sec.value, 20)
    const sources = (r.metrics.merge_median_sec as unknown as { sources: Record<string, number> })
      .sources
    assert.equal(sources.duplicates, 1)
    assert.equal(sources.mergeStream, 1)
    // pmr-d87f929ebd43: the queue resolves only via queuePath(env) (no hollow computeVelocity trainQueue override).
    const queueFile = (sources as unknown as { queueFile: string }).queueFile
    assert.match(queueFile, /merge-train-queue\.json$/)
    assert.equal(sources.train, 1)
  })

  it('trips merge_bounce_rate with byStatus and GATE_FAILED byReason from the gate log', () => {
    const tsc =
      '== phase summary\n  FAIL         3.0s  typecheck\nworker-gate: FAILED_PHASES=typecheck\n'
    const fast =
      '== phase summary\n  FAIL        20.0s  fast behavioral suites / quarantine / orphan check\n' +
      'worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check\n'
    const r = runGate({
      train: [
        { status: 'MERGED', sec: 30 },
        { status: 'MERGED', sec: 30 },
        { status: 'GATE_FAILED', gateLog: tsc },
        { status: 'GATE_FAILED', gateLog: tsc },
        { status: 'GATE_FAILED', gateLog: fast },
        { status: 'GATE_FAILED', gateLog: 'no verdict here\n' },
        { status: 'BASE_MOVED' },
      ],
    })
    const m = r.metrics as unknown as MergeMetrics
    assert.deepEqual(ids(r), ['merge_bounce_rate'])
    assert.equal(m.merge_bounce_rate.value, 0.714)
    assert.deepEqual(m.merge_bounce_rate.byReason, { 'fast-test': 1, tsc: 2, unclassified: 1 })
    assert.deepEqual(m.merge_bounce_rate.byStatus, { BASE_MOVED: 1, GATE_FAILED: 4, MERGED: 2 })
    assert.match(r.tripped[0].detail, /GATE_FAILED by reason: fast-test=1 tsc=2 unclassified=1/)
  })
})
