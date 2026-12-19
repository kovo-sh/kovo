/**
 * Pre-enqueue `setup_ms` split: the coordinator's measured sub-phases (`place_wait` / `checkout` / `merge` /
 * `guards`) plus the `setup_other` remainder sum to `setup`, the summary line round-trips through the perf digest's
 * reducer, and the real digest CLI prints each phase's p50 / p90.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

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
