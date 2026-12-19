/**
 * perf-telemetry-digest windowing + fail-closed invariants (SYSTEMATIC-PERF-CADENCE a): merge-log lines count by
 * their producer time (lib/merge-log-clock.mts), never by file mtime, and a layer breaking an invariant is `invalid`
 * with its reason and trips no threshold.
 *
 * Landings invariant (from the 2026-12-18 07:35Z digest: 2,453 counted landings vs 63 first-parent `main` commits in a
 * 4h window): distinct landings must stay <= 2x the window's first-parent `main` commits (floor 1).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  dateMergeLogLines,
  formatMergeLogClockLine,
  mergeLogFileName,
  mergeLogFileStartMs,
} from '../scripts/lib/merge-log-clock.mts'
import { formatGateStartLine } from '../scripts/lib/merge-batch-gate-log-lines.mts'
import { GATE_TREE_CACHE_HIT_TAG } from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CLI = join(ROOT, 'scripts', 'perf-telemetry-digest.mts')
const HOUR = 3_600_000
const landing = (sha: string) =>
  `LANDING_TIMING group=1 sha=${sha} total=1.0 phases=claim:1.0 detail=ff:0.0`
const start = (label: string) => formatGateStartLine(label, '', undefined)

test('merge-log clock: file-name start, clock lines override it, a later clock bounds earlier lines', () => {
  const t0 = Date.UTC(2026, 11, 18, 7, 0, 0)
  assert.equal(mergeLogFileStartMs(mergeLogFileName('merge-batch-1-agents_x', t0)), t0)
  assert.equal(mergeLogFileStartMs(`${mergeLogFileName('g', t0)}.shard-3`), t0)
  assert.equal(mergeLogFileStartMs('agents_x-20261218T070000Z-4242-retry.log'), t0)
  assert.equal(mergeLogFileStartMs('merge-queue-daemon-standing.log'), null)
  const text = [
    'old line',
    `merge-queue: ${formatMergeLogClockLine(t0 + 5)}`,
    'new line',
    'MERGE_LOG_CLOCK at=garbage',
    'void line',
  ].join('\n')
  assert.deepEqual(dateMergeLogLines(text, null), [
    { line: 'old line', time: { kind: 'before', ms: t0 + 5 } },
    { line: 'new line', time: { kind: 'at', ms: t0 + 5 } },
    { line: 'void line', time: { kind: 'unknown' } },
  ])
  assert.deepEqual(dateMergeLogLines('a\n', t0), [{ line: 'a', time: { kind: 'at', ms: t0 } }])
})

function fixture(t: { after: (fn: () => void) => void }, commits: number) {
  const root = mkdtempSync(join(tmpdir(), 'perf-telemetry-win-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  const repo = join(root, 'repo')
  for (const d of [join(state, 'merge-logs'), repo]) mkdirSync(d, { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      stdio: 'ignore',
    })
  git('init', '-q', '-b', 'main')
  for (let i = 0; i < commits; i++) git('commit', '-q', '--allow-empty', '-m', `feat: ${i}`)
  const run = () => {
    const r = spawnSync(
      process.execPath,
      [CLI, '--state-dir', state, '--runs-dir', join(root, 'runs'), '--repo', repo, '--json'],
      { encoding: 'utf8', env: { ...process.env, HOME: root } },
    )
    assert.equal(r.status, 0, r.stderr)
    return {
      d: JSON.parse(r.stdout),
      md: readFileSync(join(root, 'runs', 'perf-telemetry-latest.md'), 'utf8'),
    }
  }
  return { logs: join(state, 'merge-logs'), run }
}

test('CLI (real process): an old log touched inside the window counts only its in-window lines', t => {
  const f = fixture(t, 3)
  const now = Date.now()
  // A one-shot gate log from 2 days ago, touched just now (rsync / late append): none of its lines are in window.
  const old = join(f.logs, mergeLogFileName('merge-batch-1-agents_old', now - 48 * HOUR))
  writeFileSync(old, [start('old'), landing('o1'), landing('o2')].join('\n'))
  utimesSync(old, new Date(), new Date())
  // The standing log: pre-clock history (a daemon from before clock lines), a day-old clock and its lines, then a
  // fresh clock and this window's cycle (echoing landing a1).
  writeFileSync(
    join(f.logs, 'merge-queue-daemon-standing.log'),
    [
      landing('pre-clock'),
      `merge-queue: ${formatMergeLogClockLine(now - 24 * HOUR)}`,
      ...Array.from({ length: 50 }, (_, i) => landing(`h${i}`)),
      'merge-train-queue: BATCH_ADAPT outcome=split adaptive=4->2',
      `merge-queue: ${formatMergeLogClockLine(now - HOUR)}`,
      landing('a1'),
      `[merge-batch] ${GATE_TREE_CACHE_HIT_TAG} tree=t lane=scoped`,
      'merge-train-queue: BATCH_ADAPT outcome=passed_first_try adaptive=2->3',
    ].join('\n'),
  )
  writeFileSync(
    join(f.logs, mergeLogFileName('merge-batch-1-agents_new', now - HOUR)),
    [start('new-1'), landing('a1')].join('\n'),
  )
  writeFileSync(
    join(f.logs, mergeLogFileName('merge-batch-2-agents_new', now - HOUR / 2)),
    [start('new-2')].join('\n'),
  )
  const { d } = f.run()
  const m = d.layers.mergeTrain
  assert.equal(m.status, 'ok', m.reason)
  assert.equal(
    m.value.landings,
    1,
    'a1 once: gate log + standing echo; history and the touched old log excluded',
  )
  assert.equal(m.value.gates, 2)
  assert.equal(m.value.gateReuseHits, 1)
  assert.equal(m.value.gateTreeCacheHitPct, 50)
  assert.equal(m.value.batchAdaptOutcomes, 1)
  assert.equal(m.value.unclockedTokenLines, 0)
})

test('CLI (real process): a broken invariant marks the layer invalid, shows why, and emits no breach', t => {
  const f = fixture(t, 1)
  const now = Date.now()
  writeFileSync(
    join(f.logs, 'merge-queue-daemon-standing.log'),
    [
      landing('pre'), // before an in-window clock: maybe in window, so unknown
      `merge-queue: ${formatMergeLogClockLine(now - HOUR)}`,
      // 3 reuse hits over 1 started gate (156%-class), 5 landings over 1 first-parent commit, and gateDeltaReusePct
      // 0 (< 1 threshold) that would otherwise breach.
      ...['t1', 't2', 't3'].map(
        x => `[merge-batch] ${GATE_TREE_CACHE_HIT_TAG} tree=${x} lane=scoped`,
      ),
      start('only'),
      ...['l1', 'l2', 'l3', 'l4', 'l5'].map(landing),
    ].join('\n'),
  )
  // An appended log with no producer clock holding a counted token: its window membership is unknown.
  writeFileSync(join(f.logs, 'docs-lane-agents_x.log'), start('unclocked'))
  const { d, md } = f.run()
  const m = d.layers.mergeTrain
  assert.equal(m.status, 'invalid')
  assert.equal(m.value.gateTreeCacheHitPct, 300)
  for (const why of [
    'gateTreeCacheHitPct=300 outside 0..100',
    'gateReuseHits=3 > gates=1',
    'landings=5 > 2x first-parent main commits=1',
    '2 merge-log token line(s) carry no producer time',
  ])
    assert.ok(m.reason.includes(why), `${why} in ${m.reason}`)
  assert.deepEqual(d.breaches, [])
  assert.equal(d.status, 'ok')
  assert.match(md, /_invalid \(no thresholds evaluated\): .*gateReuseHits=3 > gates=1/)
})
