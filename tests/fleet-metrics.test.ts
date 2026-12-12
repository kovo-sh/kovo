import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, it } from 'node:test'
import {
  FAILURE_BUCKETS,
  formatFleetMetrics,
  summarizeFleetMetrics,
  type FleetMetrics,
} from '../scripts/fleet-metrics.mts'
import { formatPreEnqueueLine } from '../scripts/lib/pre-enqueue-check.mts'

// Fixtures are rendered by the REAL producers (formatSummary / formatDagSummary / formatPreEnqueueLine), so a
// change to the dispatcher's table or line format breaks this test instead of silently zeroing the metrics.
const lib = (rel: string) =>
  pathToFileURL(resolve(import.meta.dirname, '..', 'scripts', 'lib', rel)).href
type Row = Record<string, unknown>
const { formatSummary } = (await import(lib('kovo-dispatch-results.mjs'))) as {
  formatSummary(rows: Row[], exitCode: number): string
}
const { formatDagSummary } = (await import(lib('kovo-dispatch-dag.mjs'))) as {
  formatDagSummary(nodes: Row[], results: Map<string, Row>, exitCode: number): string
}

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'fleet-metrics.mts')
const MIN = 60_000
const HOUR = 60 * MIN
const NOW = Date.UTC(2026, 11, 12, 12, 0, 0)
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const stamp = (ms: number, withMs = true) =>
  new Date(ms)
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.(\d{3})Z$/, withMs ? '$1Z' : 'Z')
const touch = (path: string, mtimeMs: number) => utimesSync(path, mtimeMs / 1000, mtimeMs / 1000)

interface JobSpec {
  stream: string
  node: string
  exit: number
  minutes: number | null // null: the job log is gone (duration falls back to the coordinator span)
  detail?: string
  repaired?: number
  merge?: Row
  tail?: string
}

/** One coordinator transcript `kovo-dispatch-<ts>-<pid>-<salt>.log` started at `startMs`, last written at `endMs`. */
function coordinatorLog(
  dir: string,
  startMs: number,
  endMs: number,
  pre: string[],
  jobs: JobSpec[],
  extra = '',
) {
  const rows = jobs.map(j => {
    const log = join(dir, `batch-${stamp(startMs, false)}-100-${j.stream}.log`)
    if (j.minutes !== null) {
      writeFileSync(log, '[dispatch-worker] DONE\n')
      touch(log, startMs + j.minutes * MIN)
    }
    return {
      stream: j.stream,
      mode: 'implement',
      model: 'opus',
      node: j.node,
      exit: j.exit,
      detail: j.detail ?? null,
      merge: j.merge ?? null,
      branch: `agents/${j.stream}`,
      repaired: j.repaired ?? 0,
      log: j.minutes === null ? join(dir, 'gone.log') : log,
      tail: j.tail ?? '',
    }
  })
  const exit = jobs.some(j => j.exit !== 0) ? 1 : 0
  const path = join(dir, `kovo-dispatch-${stamp(startMs)}-100-ab12.log`)
  writeFileSync(path, `${pre.join('\n')}\n${formatSummary(rows, exit)}${extra}`)
  touch(path, endMs)
}

function dagMeta(stateDir: string, id: string, closedTs: number, statuses: string[]) {
  const dir = join(stateDir, 'dag-runs', id)
  mkdirSync(dir, { recursive: true })
  const nodes = statuses.map((status, i) => ({
    id: `n${i}`,
    stream: null,
    status,
    lease: null,
    dependsOn: [],
  }))
  writeFileSync(
    join(dir, 'meta.json'),
    JSON.stringify({ version: 1, runId: id, startTs: closedTs - MIN, closedTs, nodes }),
  )
}

/** The shared fixture state dir, relative to `now`. */
function buildState(now: number): string {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-fleet-metrics-'))
  roots.push(stateDir)
  const logs = join(stateDir, 'worker-logs')
  mkdirSync(logs)
  const startA = now - 2 * HOUR // span of log A: 60 min
  const pre = [
    `[kovo-dispatch] start jobs=10 pool=auto base=4179f254 auto_merge=1`,
    `[kovo-dispatch] AUTO_REPAIR job=s-tsc attempt=1/2 reason=tsc`,
    `[kovo-dispatch] AUTO_REPAIR job=s-tsc2 attempt=1/2 reason=tsc`,
    `[kovo-dispatch] AUTO_REPAIR job=s-tsc2 attempt=2/2 reason=tsc`,
    `[kovo-dispatch] AUTO_REPAIR_STOP job=s-tsc2 reason=tsc (budget spent)`,
    `[kovo-dispatch] AUTO_REPAIR_STOP job=s-unwired reason=unwired (not mechanically repairable)`,
    `[kovo-dispatch] AUTO_REPAIR_OXFMT job=s-fmt fixed=1`,
    `[kovo-dispatch] ${formatPreEnqueueLine('job=s-fast', {
      ok: false,
      reason: 'fast-test',
      detail: 'impacted test failed',
      failedFiles: ['tests/x.test.ts'],
      firstError: 'not ok 1 - x',
      selected: 3,
      elapsedMs: 900,
      deferredBuild: 0,
      selection: 'impact',
    })}`,
    `[kovo-dispatch] DAG_LEASE_VIOLATION id=s-lease lease-violation (1 file(s) outside lease): src/a.ts`,
  ]
  const failedMerge = { exit: 1, line: 'merge-train: GATE_FAILED' }
  coordinatorLog(
    logs,
    startA,
    startA + HOUR,
    pre,
    [
      { stream: 's-clean', node: 'local', exit: 0, minutes: 10 },
      { stream: 's-fmt', node: 'local', exit: 0, minutes: 6 },
      {
        stream: 's-unwired',
        node: 'local',
        exit: 1,
        minutes: 8,
        detail: 'merge-failed',
        merge: failedMerge,
      },
      {
        stream: 's-tsc',
        node: 'kovo-worker-1',
        exit: 0,
        minutes: 20,
        repaired: 1,
        merge: { exit: 0 },
      },
      {
        stream: 's-tsc2',
        node: 'kovo-worker-1',
        exit: 1,
        minutes: 30,
        detail: 'merge-failed',
        merge: failedMerge,
      },
      {
        stream: 's-fast',
        node: 'kovo-worker-1',
        exit: 1,
        minutes: 12,
        detail: 'merge-failed',
        merge: failedMerge,
      },
      { stream: 's-lease', node: 'kovo-worker-2', exit: 1, minutes: 15 },
      {
        stream: 's-kr',
        node: 'kovo-worker-2',
        exit: 1,
        minutes: 25,
        detail: 'kernel-review-failed',
      },
      { stream: 's-timeout', node: 'kovo-worker-3', exit: 124, minutes: 40 },
      {
        stream: 's-ssh',
        node: 'kovo-worker-4',
        exit: 1,
        minutes: null,
        tail: 'ssh: connect to host kovo-worker-4 port 22: Connection refused',
      },
    ],
    formatDagSummary(
      [
        { id: 'build', kind: 'cmd', dependsOn: [] },
        { id: 's-clean', kind: 'job', dependsOn: ['build'] },
      ],
      new Map([
        ['build', { status: 'failed', exit: 124, detail: 'cmd-timeout' }],
        ['s-clean', { status: 'ok', exit: 0 }],
      ]),
      1,
    ),
  )
  // 48h old: outside a 24h window, inside a 72h one.
  coordinatorLog(
    logs,
    now - 49 * HOUR,
    now - 48 * HOUR,
    [],
    [{ stream: 's-old', node: 'local', exit: 1, minutes: 5, detail: 'no-commits' }],
  )
  // A dispatch-worker transcript whose worktree is named `kovo-dispatch-wt-*`: never a coordinator log.
  const decoy = join(logs, `kovo-dispatch-wt-AbCdEf-${stamp(now - HOUR)}-7-zz99.log`)
  writeFileSync(
    decoy,
    formatSummary(
      [{ stream: 'decoy', mode: 'implement', model: 'opus', node: 'local', exit: 1 }],
      1,
    ),
  )
  touch(decoy, now - HOUR)
  dagMeta(stateDir, 'run-new', now - HOUR, ['ok', 'failed', 'skipped-upstream-failed'])
  dagMeta(stateDir, 'run-old', now - 30 * HOUR, ['failed'])
  return stateDir
}

const bucketView = (m: FleetMetrics) => m.buckets.map(b => [b.bucket, b.jobs, b.wastedMin])

describe('fleet-metrics', () => {
  const stateDir = buildState(NOW)

  it('ranks failure buckets by job count, then wasted minutes, from the shared classifiers', () => {
    const m = summarizeFleetMetrics({ stateDir, sinceHours: 24, nowMs: NOW })
    assert.deepEqual(bucketView(m), [
      ['timeout', 2, 100],
      ['tsc-error', 2, 40],
      ['ssh-infra', 1, 60],
      ['kernel-review-reject', 1, 25],
      ['lease-violation', 1, 15],
      ['preflight-fast-test', 1, 12],
      ['unwired-export', 1, 8],
      ['oxfmt', 1, 3],
      ['other', 0, 0],
    ])
    assert.equal(m.buckets.length, FAILURE_BUCKETS.length)
    const reasons = Object.fromEntries(m.buckets.map(b => [b.bucket, b.reasons]))
    assert.deepEqual(reasons.timeout, { timeout: 2 })
    assert.deepEqual(reasons['ssh-infra'], { 'ssh-transport': 1 })
    assert.deepEqual(m.jobs, { total: 11, ok: 3, failed: 8, repaired: 3, firstTryClean: 1 })
    assert.equal(m.wastedMin, 263)
    assert.deepEqual(m.sources, { dispatchLogs: 1, dagRuns: 1, durationFallbacks: 2 })
    assert.deepEqual(m.warnings, [])
  })

  it('computes per-node jobs, first-try clean rate and median duration', () => {
    const m = summarizeFleetMetrics({ stateDir, sinceHours: 24, nowMs: NOW })
    assert.deepEqual(m.nodes, [
      { node: 'local', jobs: 4, ok: 2, clean: 1, cleanRate: 0.25, medianMin: 9 },
      { node: 'kovo-worker-1', jobs: 3, ok: 1, clean: 0, cleanRate: 0, medianMin: 20 },
      { node: 'kovo-worker-2', jobs: 2, ok: 0, clean: 0, cleanRate: 0, medianMin: 20 },
      { node: 'kovo-worker-3', jobs: 1, ok: 0, clean: 0, cleanRate: 0, medianMin: 40 },
      { node: 'kovo-worker-4', jobs: 1, ok: 0, clean: 0, cleanRate: 0, medianMin: 60 },
    ])
    const text = formatFleetMetrics(m)
    assert.ok(text.split('\n').filter(Boolean).length <= 18)
    assert.ok(
      text.startsWith('fleet-metrics: window=24h jobs=11 ok=3 failed=8 repaired=3 wasted=263m'),
    )
  })

  it('filters coordinator logs and DAG runs by the time window', () => {
    const wide = summarizeFleetMetrics({ stateDir, sinceHours: 72, nowMs: NOW })
    assert.equal(wide.jobs.total, 12)
    assert.equal(wide.sources.dispatchLogs, 2)
    assert.deepEqual(wide.buckets.find(b => b.bucket === 'other')?.reasons, { 'no-commits': 1 })
    assert.deepEqual(wide.dag, {
      runs: 2,
      nodes: { ok: 1, failed: 2, 'skipped-upstream-failed': 1 },
    })
    const narrow = summarizeFleetMetrics({ stateDir, sinceHours: 0.5, nowMs: NOW })
    assert.equal(narrow.jobs.total, 0)
    assert.equal(narrow.dag.runs, 0)
  })

  it('survives a missing or empty state dir and reports a malformed meta.json', () => {
    const missing = summarizeFleetMetrics({ stateDir: join(stateDir, 'nope'), nowMs: NOW })
    assert.equal(missing.jobs.total, 0)
    assert.deepEqual(missing.nodes, [])
    assert.ok(formatFleetMetrics(missing).includes('no failed or repaired jobs in window'))
    const empty = mkdtempSync(join(tmpdir(), 'kovo-fleet-metrics-empty-'))
    roots.push(empty)
    mkdirSync(join(empty, 'dag-runs', 'bad'), { recursive: true })
    writeFileSync(join(empty, 'dag-runs', 'bad', 'meta.json'), '{not json')
    const m = summarizeFleetMetrics({ stateDir: empty, nowMs: NOW })
    assert.equal(m.dag.runs, 0)
    assert.equal(m.warnings.length, 1)
    assert.ok(m.warnings[0].includes('meta.json'))
  })

  it('runs end to end as a CLI (--json and table, exit 0; bad flag exit 2)', () => {
    const live = buildState(Date.now())
    const json = spawnSync(
      process.execPath,
      [SCRIPT, '--state-dir', live, '--since-hours', '24', '--json'],
      {
        encoding: 'utf8',
      },
    )
    assert.equal(json.status, 0, json.stderr)
    const m = JSON.parse(json.stdout) as FleetMetrics
    assert.equal(m.jobs.total, 11)
    assert.equal(m.buckets[0].bucket, 'timeout')
    const table = spawnSync(process.execPath, [SCRIPT, '--state-dir', live], { encoding: 'utf8' })
    assert.equal(table.status, 0, table.stderr)
    const lines = table.stdout.trimEnd().split('\n')
    assert.ok(lines.length <= 18, table.stdout)
    assert.ok(lines.some(l => l.startsWith('kovo-worker-1')))
    const bad = spawnSync(process.execPath, [SCRIPT, '--since-hours', 'x'], { encoding: 'utf8' })
    assert.equal(bad.status, 2)
  })
})
