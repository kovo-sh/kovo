/**
 * merge-train-e2l after PRESSURE-FRESH-STATS (a): the landed enqueue-to-land window is `status` telemetry only. It
 * measures normal-priority landings of the last hour (latest requeue counts, bad stamps excluded and counted) and
 * reports their median; an over-target window never parks a run when nothing is queued (the live oldest-queued wait
 * in merge-train-queue-wait.mts decides). Pure measurement checks plus one in-process `admit` against a sandboxed
 * state dir.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { admit, type AdmitRequest } from '../scripts/lib/merge-train-pressure.mts'
import { e2lMedianMin, latestEnqueueMs, measureNormalE2l } from '../scripts/lib/merge-train-e2l.mts'

const MIN = 60_000
const iso = (ms: number) => new Date(ms).toISOString()
type Entry = Record<string, unknown>

/** A ticket that landed `agoMin` minutes ago after `e2lMin` minutes in the queue. */
const landed = (i: number, e2lMin: number, agoMin = 5, extra: Entry = {}): Entry => {
  const land = Date.now() - agoMin * MIN
  return {
    branch: `agents/l${i}`,
    state: 'landed',
    priority: 'normal',
    enqueuedAt: iso(land - e2lMin * MIN),
    updatedAt: iso(land),
    ...extra,
  }
}

function sandbox(t: TestContext, entries: Entry[]) {
  const root = mkdtempSync(join(tmpdir(), 'mtp-e2l-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  mkdirSync(state, { recursive: true })
  mkdirSync(join(root, 'gate'), { recursive: true })
  const queue = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }
  writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify(queue))
  return { HOME: root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: join(root, 'gate') }
}

const REQ: AdmitRequest = {
  stream: 'feat',
  priority: 'normal',
  mode: 'implement',
  criticalReason: null,
  lease: [],
  repair: null,
}

describe('merge-train-e2l landed enqueue-to-land telemetry', { concurrency: true }, () => {
  test('(a) only normal landings of the last hour are samples; the median is nearest-rank', () => {
    const now = Date.now()
    const fastCritical = [0, 1, 2].map(i => landed(10 + i, 1, 5, { priority: 'critical' }))
    const outOfWindow = landed(20, 1, 61) // landed 61 min ago: outside the hour
    const slow = [35, 20, 33].map((m, i) => landed(i, m))
    const e2l = measureNormalE2l([...slow, ...fastCritical, outOfWindow], now)
    assert.deepEqual(
      [...e2l.samplesMin].sort((a, b) => a - b),
      [20, 33, 35],
    )
    assert.equal(e2l.excluded, 0)
    assert.equal(e2lMedianMin(e2l), 33)
    assert.equal(e2lMedianMin({ samplesMin: [], excluded: 0 }), null)
  })

  test('(b) a requeued ticket measures from its latest requeue; bad stamps are excluded and counted', () => {
    const land = Date.now() - 5 * MIN
    const requeues = [{ at: iso(land - 30 * MIN) }, { at: iso(land - 8 * MIN) }]
    const requeued = landed(9, 50, 5, { updatedAt: iso(land), requeues })
    assert.equal(latestEnqueueMs(requeued), land - 8 * MIN)
    assert.deepEqual(measureNormalE2l([requeued], Date.now()), { samplesMin: [8], excluded: 0 })
    const bad = [landed(1, 5, 5, { enqueuedAt: 'x' }), landed(2, -3)]
    assert.ok(Number.isNaN(latestEnqueueMs(bad[0]!)))
    assert.deepEqual(measureNormalE2l(bad, Date.now()), { samplesMin: [], excluded: 2 })
  })

  test('(c) an over-target landed window (p90 75 min) with nothing queued never parks', async t => {
    const env = sandbox(
      t,
      [40, 60, 75].map((m, i) => landed(i, m, 2)),
    )
    const d = await admit(REQ, env, process.pid)
    assert.deepEqual(d.kind === 'admit' && d.why, {
      kind: 'under_target',
      prediction: { kind: 'drained', inFlight: 0 },
      queuedWaitTargetMin: 20,
    })
  })
})
