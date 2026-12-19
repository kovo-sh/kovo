/**
 * GATE-25S-FIX b: pre-enqueue shard threshold, the no-`sharded=0` fanout start, work-scaled merge-gate K, and the
 * PRE_ENQUEUE_CHECK per-phase timing fields.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  canShardPreEnqueue,
  PRE_ENQUEUE_SHARD_THRESHOLD,
} from '../scripts/lib/gate-batch-dispatch.mts'
import { plannedShardCount } from '../scripts/lib/gate-shard-balance.mts'
import { reducePreEnqueue } from '../scripts/lib/perf-telemetry-layers.mts'
import { formatPreEnqueueLine, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { decideFanoutStart } from '../scripts/lib/pre-enqueue-fanout-start.mts'
import {
  formatPhaseFields,
  parsePhaseMs,
  phaseClock,
  withSetupMs,
} from '../scripts/lib/pre-enqueue-phase-ms.mts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-tree-result.mts'

const files = (n: number) => Array.from({ length: n }, (_, i) => `tests/f${i}.test.ts`)

test('(a) a selection of >= 40 test files shards; fewer stays single-node; the opt-out still wins', () => {
  assert.equal(PRE_ENQUEUE_SHARD_THRESHOLD, 40)
  assert.equal(canShardPreEnqueue(files(39), {}), false)
  assert.equal(canShardPreEnqueue(files(40), {}), true)
  assert.equal(canShardPreEnqueue(files(145), {}), true)
  assert.equal(canShardPreEnqueue(files(145), { KOVO_PRE_ENQUEUE_NO_SHARD: '1' }), false)
  assert.equal(canShardPreEnqueue([...files(40), '../escape.test.ts'], {}), false)
})

test('(b) a >200-test fanout with 2 reachable nodes starts sharded, never sharded=0', () => {
  // A peer placed at once: primary + peer start together.
  assert.deepEqual(decideFanoutStart({ picks: [{ capacity: 6 }], unplaced: 0 }, 250), {
    kind: 'stream',
    capacities: [6, 6],
    slots: 0,
  })
  // The only peer is online but busy at the first probe: the primary starts alone, the peer is a late-join slot.
  assert.deepEqual(decideFanoutStart({ picks: [], unplaced: 1 }, 250), {
    kind: 'stream',
    capacities: [1],
    slots: 1,
  })
  // Mixed: placed peers start, busy online ones late-join (bounded by the files left after the held heads).
  assert.deepEqual(
    decideFanoutStart({ picks: [{ capacity: 8 }, { capacity: 4 }], unplaced: 3 }, 250),
    {
      kind: 'stream',
      capacities: [4, 8, 4],
      slots: 3,
    },
  )
  assert.equal(decideFanoutStart({ picks: [], unplaced: 5 }, 3).kind, 'stream')
  // Literally one reachable node: the single-node check.
  assert.deepEqual(decideFanoutStart({ picks: [], unplaced: 0 }, 250), { kind: 'single-node' })
})

test('(c) a large graph gate plans K >= 4 even on a 2-wide pool; small selections keep the pool width', () => {
  const k = (spreadable: number, width: number, held = Math.min(width, 2)) =>
    plannedShardCount({ minNodes: 2, held, width, spreadable })
  assert.ok(k(1927, 2) >= 4, `1,927 files on 2 nodes: K=${k(1927, 2)}`)
  assert.ok(k(1500, 2) >= 4, `1,500 files on 2 nodes: K=${k(1500, 2)}`)
  assert.ok(k(500, 2) >= 4, `500 files on 2 nodes: K=${k(500, 2)}`)
  assert.equal(k(1927, 2), 6)
  assert.equal(k(40, 2), 2)
  assert.equal(k(100, 3), 3)
  // A wider pool keeps its width; K never exceeds the spreadable files nor drops below the held nodes.
  assert.equal(k(1927, 9), 9)
  assert.equal(k(3, 9), 3)
  assert.equal(plannedShardCount({ minNodes: 2, held: 5, width: 5, spreadable: 3 }), 5)
  assert.equal(plannedShardCount({ minNodes: 2, held: 1, width: 1, spreadable: 10 }), 2)
})

test('(d) PRE_ENQUEUE_CHECK carries plan/setup/tsc/static/tests ms; setup is the unmeasured rest', () => {
  const phases = withSetupMs(
    { plan: 1200, setup: 0, tsc: 40_000, static: 25_000, tests: 90_000 },
    150_000,
    {},
  )
  assert.deepEqual(phases, {
    plan: 1200,
    setup: 18_800,
    tsc: 40_000,
    static: 25_000,
    tests: 90_000,
    setupSplit: { measured: {}, other: 18_800 },
  })
  const ok: PreEnqueueResult = {
    ok: true,
    tsc: 'ok',
    ran: files(41),
    elapsedMs: 150_000,
    selected: 41,
    deferredBuild: 0,
    selection: 'graph: 1 changed',
    sharded: 2,
    phasesMs: phases,
  }
  const line = formatPreEnqueueLine('job=s', ok)
  assert.match(
    line,
    / elapsed_ms=150000 plan_ms=1200 setup_ms=18800 setup_other_ms=18800 tsc_ms=40000 static_ms=25000 tests_ms=90000 /,
  )
  assert.match(line, /^PRE_ENQUEUE_CHECK job=s ok=1 selected=41 /)
  const fail = formatPreEnqueueLine('job=s', {
    ok: false,
    reason: 'fast-test',
    detail: 'x',
    failedFiles: ['tests/a.test.ts'],
    firstError: 'boom',
    elapsedMs: 9,
    selected: 41,
    deferredBuild: 0,
    selection: 'graph',
    phasesMs: { plan: 1, setup: 2, tsc: 3, static: 4, tests: 5 },
  })
  assert.match(fail, / plan_ms=1 setup_ms=2 tsc_ms=3 static_ms=4 tests_ms=5/)
  // No recorded phases (a skip / deferral): the line keeps its old shape.
  assert.equal(formatPhaseFields(undefined), '')
  assert.doesNotMatch(formatPreEnqueueLine('job=s', { ...ok, phasesMs: undefined }), /plan_ms=/)
  // The perf digest still reads elapsed_ms beside the phase fields; a fanout no peer joined counts as one node.
  const health = reducePreEnqueue([line, line.replace('sharded=2', 'sharded=1')], null, [])
  assert.equal(health.p50ElapsedMs, 150_000)
  assert.equal(health.shardEligibleChecks, 2)
})

test('phases survive the node receipt round trip; an off-contract phases record is dropped, not trusted', () => {
  const receipt = {
    ok: true,
    tsc: 'ok',
    ran: ['tests/a.test.ts'],
    elapsedMs: 5,
    selected: 1,
    deferredBuild: 0,
    selection: 'x',
    phasesMs: { plan: 1, setup: 0, tsc: 2, static: 3, tests: 4 },
  }
  assert.deepEqual(parseTreeResult(JSON.stringify(receipt))?.phasesMs, receipt.phasesMs)
  const torn = { ...receipt, phasesMs: { plan: 1, tsc: -2 } }
  assert.equal(parseTreeResult(JSON.stringify(torn))?.phasesMs, undefined)
  assert.equal(parsePhaseMs({ plan: 1, setup: 0, tsc: 2, static: 3, tests: Number.NaN }), null)
})

test('phaseClock charges each phase its own wall, a started phase once', () => {
  let t = 0
  const clock = phaseClock(() => t)
  clock.time('tsc', () => void (t += 30))
  const stop = clock.start('static')
  t += 50
  stop()
  stop()
  assert.throws(() => clock.time('tests', () => ((t += 7), assert.fail('boom'))))
  assert.deepEqual(clock.snapshot(), { plan: 0, setup: 0, tsc: 30, static: 50, tests: 7 })
})
