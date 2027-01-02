/**
 * Pre-enqueue `setup_ms` split: the coordinator's measured sub-phases (`place_wait` / `checkout` / `merge` /
 * `guards`) plus the `setup_other` remainder sum to `setup`, the summary line round-trips through the perf digest's
 * reducer, and the real digest CLI prints each phase's p50 / p90.
 *
 * Also the digest's `mergeTrain.conflictHotspots`: a file that keeps causing merge conflicts alerts by name. Messages
 * are the train's own recorded ones (branches renamed); every producer wording round-trips through the one parser.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  conflictHotspotBreaches,
  logConflicts,
  reduceConflictHotspots,
  ticketConflicts,
} from '../scripts/lib/conflict-hotspots.mts'
import {
  batchConflictMessage,
  beyondRegistryReason,
  composeConflictMessage,
  mainConflictMessage,
  parseConflictMessage,
  parseRegenRejectedLine,
  recheckConflictMessage,
  regenRejectedLine,
  resolveStepName,
  unresolvedConflictMessage,
} from '../scripts/lib/merge-conflict-message.mts'
import { dateMergeLogLines, formatMergeLogClockLine } from '../scripts/lib/merge-log-clock.mts'
import type { MergeTrainTicket } from '../scripts/lib/merge-train-queue-store.mts'
import { reducePreEnqueue } from '../scripts/lib/perf-telemetry-layers.mts'
import { formatPreEnqueueLine, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  PRE_ENQUEUE_PHASE_FIELDS,
  SETUP_PHASES,
  setupClock,
  withSetupMs,
} from '../scripts/lib/pre-enqueue-phase-ms.mts'

const node = { plan: 1_000, setup: 0, tsc: 40_000, static: 25_000, tests: 50_000 }

function line(elapsedMs: number, measured: Parameters<typeof withSetupMs>[2]): string {
  const r: PreEnqueueResult = {
    ok: true,
    tsc: 'ok',
    elapsedMs,
    selected: 3,
    deferredBuild: 0,
    selection: 'graph',
    phasesMs: withSetupMs(node, elapsedMs, measured),
  }
  return formatPreEnqueueLine('job=s', r)
}

test('setupClock laps each sub-phase where it ran; an unrun sub-phase is absent, never 0', () => {
  let t = 0
  const clock = setupClock(() => t)
  t += 30
  clock.lap('merge')
  t += 5
  clock.lap('guards')
  t += 2
  clock.lap('merge')
  t += 400 // the node's check: marked, never charged to setup
  clock.mark()
  t += 7
  clock.lap('checkout')
  t += 50
  assert.equal(clock.take(), 50) // measured apart (the remote spawn), charged only via `add`
  clock.add('checkout', 3)
  clock.add('checkout', -9) // clock skew is never a negative charge
  assert.deepEqual(clock.snapshot(), { merge: 32, guards: 5, checkout: 10 })
  assert.equal('place_wait' in clock.snapshot(), false)
})

test('sub-phases + setup_other sum to setup; slop past the remainder raises setup, never goes negative', () => {
  const measured = { place_wait: 9_000, checkout: 6_000, merge: 3_000, guards: 1_500 }
  const s = withSetupMs(node, 120_000, measured)
  assert.equal(s.setup, 29_000)
  assert.equal(s.setupSplit.other, 9_500)
  const sum = Object.values(s.setupSplit.measured).reduce((a, b) => a + b, 0)
  assert.equal(sum + s.setupSplit.other, s.setup)
  const over = withSetupMs(node, 91_000, { merge: 5 })
  assert.deepEqual([over.setup, over.setupSplit.other], [5, 0])
})

test('a formatted line round-trips through the digest reducer: p50 / p90 per phase and sub-phase', () => {
  const full = line(120_000, { place_wait: 9_000, checkout: 6_000, merge: 3_000, guards: 1_500 })
  assert.match(
    full,
    / elapsed_ms=120000 plan_ms=1000 setup_ms=29000 place_wait_ms=9000 checkout_ms=6000 merge_ms=3000 guards_ms=1500 setup_other_ms=9500 tsc_ms=40000 static_ms=25000 tests_ms=50000 /,
  )
  const local = line(100_000, { checkout: 2_000, merge: 1_000, guards: 500 })
  assert.doesNotMatch(local, /place_wait_ms=/)
  const h = reducePreEnqueue([[full, local, full].join('\n')], null, [])
  assert.deepEqual(Object.keys(h.phaseMs), [...PRE_ENQUEUE_PHASE_FIELDS])
  assert.deepEqual(h.phaseMs.place_wait, { n: 2, p50: 9_000, p90: 9_000 })
  assert.deepEqual(h.phaseMs.checkout, { n: 3, p50: 6_000, p90: 6_000 })
  assert.deepEqual(h.phaseMs.setup, { n: 3, p50: 29_000, p90: 29_000 })
  assert.deepEqual(h.phaseMs.setup_other, { n: 3, p50: 9_500, p90: 9_500 })
  assert.deepEqual(h.phaseMs.tsc, { n: 3, p50: 40_000, p90: 40_000 })
  for (const p of SETUP_PHASES) assert.ok(h.phaseMs[p].n > 0, p)
  // A pre-split line (no sub-phases) still counts its phases; its sub-phases are simply not sampled.
  const old = reducePreEnqueue(
    ['PRE_ENQUEUE_CHECK job=s ok=1 selected=1 elapsed_ms=9 setup_ms=4 tsc_ms=2'],
    null,
    [],
  )
  assert.deepEqual(old.phaseMs.setup, { n: 1, p50: 4, p90: 4 })
  assert.deepEqual(old.phaseMs.merge, { n: 0, p50: null, p90: null })
})

test('the digest CLI prints pre-enqueue phase p50 / p90 from a real dispatch log', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-phase-'))
  try {
    mkdirSync(join(dir, 'worker-logs'))
    const log = [
      line(120_000, { place_wait: 9_000, merge: 3_000 }),
      line(80_000, { checkout: 4_000 }),
    ]
    writeFileSync(
      join(dir, 'worker-logs', 'kovo-dispatch-s.log'),
      `[kovo-dispatch] ${log.join('\n[kovo-dispatch] ')}\n`,
    )
    const r = spawnSync(
      process.execPath,
      ['scripts/perf-telemetry-digest.mts', '--state-dir', dir, '--runs-dir', dir, '--repo', dir],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    const digest = JSON.parse(readFileSync(join(dir, 'perf-telemetry-latest.json'), 'utf8'))
    const phaseMs = digest.layers.preEnqueue.value.phaseMs
    assert.deepEqual(phaseMs.place_wait, { n: 1, p50: 9_000, p90: 9_000 })
    assert.deepEqual(phaseMs.checkout, { n: 1, p50: 4_000, p90: 4_000 })
    assert.equal(phaseMs.setup.n, 2)
    assert.match(
      readFileSync(join(dir, 'perf-telemetry-latest.md'), 'utf8'),
      /\| phaseMs \| .*"place_wait":\{"n":1,"p50":9000,"p90":9000\}/,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

const HOUR = 3_600_000
const NOW = Date.parse('2026-12-25T12:00:00Z')
const HOT = 'scripts/hot-baseline.json'
const sha = (n: number) => n.toString(16).padStart(12, 'a')

const rebase = (branch: string, main: string, files: readonly string[]) =>
  `TRAIN_SIBLING_REBASE branch=${branch} outcome=failed from=${'b'.repeat(40)} ` +
  `reason=${mainConflictMessage(main, files)}`
const recheck = (branch: string, main: string, files: readonly string[]) =>
  `merge-queue: QUEUED_RECHECK FAILED branch=${branch} sha=${sha(1)} settled=CONFLICT_DEFERRED ` +
  recheckConflictMessage(main, files)
/** `n` reports of distinct branches, the first `hot` of them naming `file`. */
const reports = (n: number, hot: number, file = HOT) =>
  Array.from({ length: n }, (_, i) =>
    rebase(`agents/s-${i}`, sha(i), i < hot ? [file, `src/f${i}.ts`] : [`src/f${i}.ts`]),
  )

function hotspots(
  lines: readonly string[],
  o: { main?: readonly string[] | null; tickets?: readonly MergeTrainTicket[]; at?: number } = {},
) {
  const text = [formatMergeLogClockLine(o.at ?? NOW - HOUR), ...lines].join('\n')
  const { sightings, undated } = logConflicts(dateMergeLogLines(text, null))
  return reduceConflictHotspots({
    sightings: [...ticketConflicts(o.tickets ?? []), ...sightings],
    undatedLines: undated.length,
    windowSinceMs: NOW - 4 * HOUR,
    weekSinceMs: NOW - 7 * 24 * HOUR,
    mainFiles: o.main === null ? null : new Set(o.main ?? [HOT]),
  })
}
const ticket = (o: Partial<MergeTrainTicket>): MergeTrainTicket => ({
  branch: 'agents/t',
  sha: 'c'.repeat(40),
  state: 'failed',
  ...o,
})

test('a file in 6 of 40 reports alerts with its counts and branches; one in 4 does not', () => {
  const [b, ...more] = conflictHotspotBreaches(hotspots(reports(40, 6)))
  assert.deepEqual(more, [])
  assert.deepEqual(b, {
    metric: 'conflictHotspots',
    value: 6,
    op: '>=',
    threshold: 5,
    file: HOT,
    sharePct: 15,
    totalReports: 40,
    windowReports: 6,
    branches: [0, 1, 2, 3, 4, 5].map(i => `agents/s-${i}`),
  })
  assert.deepEqual(conflictHotspotBreaches(hotspots(reports(40, 4))), [])
})

test('both bounds hold: 5 of 50 alerts, 5 of 51 is under 10%', () => {
  assert.equal(conflictHotspotBreaches(hotspots(reports(50, 5))).length, 1)
  assert.equal(conflictHotspotBreaches(hotspots(reports(51, 5))).length, 0)
})

test('retries of one branch count once, across main shas, producers and the queue ticket', () => {
  const files = [HOT, 'src/a.ts']
  const h = hotspots(
    [
      ...[1, 2, 3, 4, 5, 6].map(i => rebase('agents/t', sha(i), files)),
      recheck('agents/t', sha(7), files),
      regenRejectedLine({
        branch: 'agents/t',
        reason: beyondRegistryReason(files),
        merge: 'conflicted',
        fault: null,
      }),
    ],
    {
      tickets: [
        ticket({
          status: 'CONFLICT_DEFERRED',
          updatedAt: new Date(NOW - HOUR).toISOString(),
          reason: `re-queue budget exhausted after 3 attempt(s): ${batchConflictMessage(
            'main or an earlier batch branch',
            beyondRegistryReason(files),
          )}`,
        }),
      ],
    },
  )
  assert.equal(h.last7d.reports, 1)
  assert.equal(h.last7d.files.find(f => f.file === HOT)?.reports, 1)
  assert.deepEqual(conflictHotspotBreaches(h), [])
})

test('a file deleted from main is still counted but does not alert; an unreadable main hides nothing', () => {
  const deleted = hotspots(reports(40, 6), { main: ['src/other.ts'] })
  assert.equal(deleted.last7d.files[0]?.reports, 6)
  assert.equal(deleted.last7d.files[0]?.onMain, false)
  assert.deepEqual(conflictHotspotBreaches(deleted), [])
  assert.equal(conflictHotspotBreaches(hotspots(reports(40, 6), { main: null })).length, 1)
})

test('a conflict verdict whose message names no file is an unknown report, not dropped', () => {
  const at = new Date(NOW - HOUR).toISOString()
  const h = hotspots(
    [
      `TRAIN_SIBLING_REBASE branch=agents/x outcome=failed from=${sha(1)} reason=reworded text`,
      rebase('agents/y', sha(2), ['src/a.ts']),
    ],
    {
      tickets: [
        ticket({
          status: 'CONFLICT_DEFERRED',
          updatedAt: at,
          reason: composeConflictMessage(sha(3), 'non-manifest conflict'),
        }),
        ticket({ branch: 'agents/u', status: 'CONFLICT_DEFERRED', updatedAt: at, reason: null }),
      ],
    },
  )
  assert.equal(h.last7d.reports, 4)
  assert.equal(h.last7d.unknown, 3)
})

test('lines that are no conflict verdict are not reports', () => {
  const h = hotspots([
    `TRAIN_SIBLING_REBASE branch=agents/a outcome=kept from=${sha(1)} reason=branch checked out at /w/a`,
    `TRAIN_SIBLING_REBASE branch=agents/b outcome=infra_fault from=${sha(1)} reason=` +
      unresolvedConflictMessage(mainConflictMessage(sha(2), [HOT]), 'named no verdict', 'timeout'),
    `QUEUED_RECHECK FAILED branch=agents/c sha=${sha(1)} settled=STATIC_COLLISION typecheck errors in a.ts`,
    `merge-train: ORPHAN_REPAIR_EXHAUSTED branch=agents/d sha=${sha(1)} status=CONFLICT_DEFERRED`,
    regenRejectedLine({
      branch: 'agents/e',
      reason: `${resolveStepName(HOT)}: stale`,
      merge: 'clean',
      fault: null,
    }),
    regenRejectedLine({
      branch: 'agents/f',
      reason: `${resolveStepName(HOT)}: not offloaded`,
      merge: 'conflicted',
      fault: 'unplaced',
    }),
  ])
  assert.deepEqual(h.last7d, { reports: 0, unknown: 0, files: [] })
})

test('reports are windowed by producer time; an undatable line is only counted as undated', () => {
  const old = hotspots(reports(10, 10), { at: NOW - 5 * HOUR })
  assert.deepEqual([old.window.reports, old.last7d.reports], [0, 10])
  assert.equal(hotspots(reports(10, 10), { at: NOW - 8 * 24 * HOUR }).last7d.reports, 0)
  const undated = logConflicts(dateMergeLogLines(reports(3, 3).join('\n'), null))
  assert.deepEqual([undated.sightings.length, undated.undated.length], [0, 3])
})

test('a kept failure record is dated by its conflict re-queue, never by the later settlement', () => {
  const settledAt = new Date(NOW - 9 * 24 * HOUR).toISOString()
  const [s] = ticketConflicts([
    ticket({
      state: 'landed',
      status: 'MERGED',
      updatedAt: new Date(NOW).toISOString(),
      failure: { status: 'CONFLICT_DEFERRED', summary: mainConflictMessage(sha(1), [HOT]) },
      requeues: [
        {
          sha: sha(1),
          at: settledAt,
          prevSha: sha(1),
          prevState: 'in_flight',
          prevStatus: 'CONFLICT_DEFERRED',
          cause: { kind: 'retry' },
          prevClaimedAt: null,
          prevSettledAt: settledAt,
        },
      ],
    }),
  ])
  assert.equal(s?.atMs, Date.parse(settledAt))
  assert.deepEqual(s?.files, [HOT])
})

test('every producer wording parses back to its files', () => {
  const files = ['scripts/a.json', 'src/b.ts']
  const main = mainConflictMessage(sha(1), files)
  const beyond = beyondRegistryReason(files)
  const named = [
    main,
    unresolvedConflictMessage(main, 'failed', `${resolveStepName('scripts/a.json')}: growth`),
    `kernel-lane branch: no regen resolution (${main})`,
    `queued recheck after landing ${sha(1)}: ${recheckConflictMessage(sha(1), files)}`,
    batchConflictMessage(`main ${sha(1)}`, beyond),
    batchConflictMessage('main or an earlier batch branch', beyond),
    batchConflictMessage('an earlier batch branch', beyond), // recorded wording of older tickets
    composeConflictMessage(sha(1), beyond),
  ]
  for (const m of named) assert.deepEqual(parseConflictMessage(m), { kind: 'named', files }, m)
  const step = `${resolveStepName(HOT)}: ratchet-growth: ${HOT}: pre-regen: +files (x.ts)`
  for (const m of [
    batchConflictMessage(`main ${sha(1)}`, step),
    batchConflictMessage('an earlier batch branch', step),
    composeConflictMessage(sha(1), step),
  ])
    assert.deepEqual(parseConflictMessage(m), { kind: 'named', files: [HOT] }, m)
  const line = regenRejectedLine({
    branch: 'agents/t',
    reason: step,
    merge: 'conflicted',
    fault: null,
  })
  assert.deepEqual(parseRegenRejectedLine(line)?.conflict, { kind: 'named', files: [HOT] })
  assert.deepEqual(parseConflictMessage('superseded: conflicts with the landed equivalent'), {
    kind: 'none',
  })
})

test('the digest CLI alerts on a hotspot from a real log, queue file and main tree', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-conflict-hotspots-'))
  try {
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t.invalid', ...args])
    git('init', '-q', '-b', 'main')
    mkdirSync(join(dir, 'scripts'))
    writeFileSync(join(dir, HOT), '{}\n')
    git('add', HOT)
    git('commit', '-q', '-m', 'base')
    mkdirSync(join(dir, 'merge-logs'))
    const at = Date.now() - HOUR
    const lines = [...reports(20, 6), ...reports(6, 6, 'scripts/deleted.json')]
    writeFileSync(
      join(dir, 'merge-logs', 'merge-queue-daemon-standing.log'),
      `${[formatMergeLogClockLine(at), ...lines].join('\n')}\n`,
    )
    const entry = ticket({
      status: 'CONFLICT_DEFERRED',
      updatedAt: new Date(at).toISOString(),
      reason: mainConflictMessage(sha(1), [HOT]),
    })
    writeFileSync(
      join(dir, 'merge-train-queue.json'),
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [entry] }),
    )
    const r = spawnSync(
      process.execPath,
      ['scripts/perf-telemetry-digest.mts', '--state-dir', dir, '--runs-dir', dir, '--repo', dir],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    const digest = JSON.parse(readFileSync(join(dir, 'perf-telemetry-latest.json'), 'utf8'))
    assert.equal(digest.status, 'alert')
    assert.deepEqual(
      digest.breaches.map((b: { file?: string; value: number }) => [b.file, b.value]),
      [[HOT, 7]],
    )
    const md = readFileSync(join(dir, 'perf-telemetry-latest.md'), 'utf8')
    assert.match(md, /BREACH `conflictHotspots` = 7 .*hot-baseline\.json: 7 of 27 .*agents\/s-0/)
    assert.match(md, /scripts\/deleted\.json \(6, deleted\)/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
