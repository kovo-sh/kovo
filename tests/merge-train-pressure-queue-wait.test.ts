/**
 * merge-train-pressure PRESSURE-FRESH-STATS (a): admission is decided by the LIVE wait of the oldest non-held queued
 * ticket (20 min target), never by the lagging landed-e2l window: nothing queued always admits, there is no queue-count
 * cap, and the pressure clears the moment the old ticket is claimed or lands. In-process `admit` against a sandboxed
 * state dir (queue file, landing bus, real ledger) plus one real-process `status` run. The landed enqueue-to-land
 * window (merge-train-e2l) is `status` telemetry only: normal-priority landings of the last hour, latest requeue
 * counts, bad stamps excluded and counted.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { noteBranchFailure } from '../scripts/lib/branch-failure-record.mts'
import { admit, type AdmitRequest } from '../scripts/lib/merge-train-pressure.mts'
import { e2lMedianMin, latestEnqueueMs, measureNormalE2l } from '../scripts/lib/merge-train-e2l.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRESSURE = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-pressure.mts')
const MIN = 60_000
const iso = (ms: number) => new Date(ms).toISOString()
type Entry = Record<string, unknown>

/** A normal ticket that landed `agoMin` minutes ago after `e2lMin` minutes in the queue. */
const landed = (i: number, e2lMin: number, agoMin = 2, extra: Entry = {}): Entry => {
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
/** A ticket in `state` enqueued `waitMin` minutes ago. */
const ticket = (branch: string, waitMin: number, state = 'queued', extra: Entry = {}): Entry => ({
  branch,
  state,
  enqueuedAt: iso(Date.now() - waitMin * MIN),
  ...extra,
})

function sandbox(t: TestContext, entries: Entry[], holds: Entry[] = []) {
  const root = mkdtempSync(join(tmpdir(), 'mtp-qwait-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  mkdirSync(state, { recursive: true })
  mkdirSync(join(root, 'gate'), { recursive: true })
  const writeQueue = (es: Entry[]) =>
    writeFileSync(
      join(state, 'merge-train-queue.json'),
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: es, holds }),
    )
  writeQueue(entries)
  const event = {
    schemaVersion: 1,
    sha: '1'.padStart(40, '0'),
    branch: 'agents/last',
    stream: 'last',
    priority: 'normal',
    changedFiles: ['a.txt'],
    touchesKernel: false,
    mergedAt: iso(Date.now() - 30 * MIN),
  }
  appendFileSync(join(state, 'main-landings.jsonl'), `${JSON.stringify(event)}\n`)
  const env = { HOME: root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: join(root, 'gate') }
  return { env, writeQueue }
}

const REQ: AdmitRequest = {
  stream: 'feat',
  priority: 'normal',
  mode: 'implement',
  criticalReason: null,
  lease: [],
  repair: null,
  held: false,
}

describe('merge-train-pressure live oldest-queued-wait admission', { concurrency: true }, () => {
  test('(a) nothing queued admits at once, even right after three 75 min landings and with tickets in flight', async t => {
    const slow = [0, 1, 2].map(i => landed(i, 75))
    const inFlight = [ticket('agents/f0', 90, 'in_flight'), ticket('agents/f1', 40, 'in_flight')]
    const { env } = sandbox(t, [...slow, ...inFlight])
    assert.equal(
      measureNormalE2l(slow, Date.now()).samplesMin.length,
      3,
      'the landings are in the window',
    )
    const d = await admit(REQ, env, process.pid)
    assert.deepEqual(d, {
      kind: 'admit',
      stream: 'feat',
      why: {
        kind: 'under_target',
        prediction: { kind: 'drained', inFlight: 2 },
        queuedWaitTargetMin: 20,
      },
    })
  })

  test('(b) 15 queued tickets all waiting under 20 min admit: no queue-count cap', async t => {
    const queued = Array.from({ length: 15 }, (_, i) => ticket(`agents/q${i}`, i + 1))
    const { env } = sandbox(t, [...queued, ...[0, 1, 2].map(i => landed(i, 75))])
    const d = await admit(REQ, env, process.pid)
    assert.deepEqual(d.kind === 'admit' && d.why, {
      kind: 'under_target',
      prediction: { kind: 'waiting', queued: 15, oldestWaitMin: 15, inFlight: 0 },
      queuedWaitTargetMin: 20,
    })
  })

  test('(c) one non-held queued ticket waiting over 20 min parks; held, own and requeued tickets do not', async t => {
    const { env } = sandbox(t, [ticket('agents/old', 25), ticket('agents/new', 2)])
    const d = await admit(REQ, env, process.pid)
    assert.equal(d.kind, 'park')
    assert.deepEqual(d.kind === 'park' && [d.prediction, d.queuedWaitTargetMin, d.position], [
      { kind: 'waiting', queued: 2, oldestWaitMin: 25, inFlight: 0 },
      20,
      1,
    ])
    // An operator-held ticket waits on purpose: never a parking trigger (its hold target has not landed).
    const hold = {
      branch: 'agents/held',
      untilLanded: 'agents/dep',
      reason: 'r',
      at: iso(Date.now()),
    }
    const held = sandbox(t, [ticket('agents/held', 90), ticket('agents/dep', 3)], [hold])
    const h = await admit(REQ, held.env, process.pid)
    assert.deepEqual(h.kind === 'admit' && h.why.kind === 'under_target' && h.why.prediction, {
      kind: 'waiting',
      queued: 1,
      oldestWaitMin: 3,
      inFlight: 0,
    })
    // The run's own re-dispatched ticket is never waiting ahead of it.
    const own = await admit(REQ, sandbox(t, [ticket('agents/feat', 90)]).env, process.pid)
    assert.equal(
      own.kind === 'admit' && own.why.kind === 'under_target' && own.why.prediction.kind,
      'drained',
    )
    // A requeued ticket waits since its latest requeue.
    const requeued = ticket('agents/rq', 60, 'queued', {
      requeues: [{ at: iso(Date.now() - 4 * MIN) }],
    })
    const rq = await admit(REQ, sandbox(t, [requeued]).env, process.pid)
    assert.equal(rq.kind, 'admit')
    // A queued ticket with no parseable enqueue time is an input failure: fail open, never guessed.
    const bad = await admit(
      REQ,
      sandbox(t, [{ branch: 'agents/x', state: 'queued' }]).env,
      process.pid,
    )
    assert.equal(bad.kind === 'admit' && bad.why.kind, 'fail_open')
  })

  test('(d) the pressure clears with zero lag once the old ticket is claimed, and stays clear after it lands', async t => {
    const s = sandbox(t, [ticket('agents/old', 30), ticket('agents/new', 5)])
    assert.equal((await admit(REQ, s.env, process.pid)).kind, 'park')
    s.writeQueue([ticket('agents/old', 30, 'in_flight'), ticket('agents/new', 5)])
    const claimed = await admit(REQ, s.env, process.pid)
    assert.deepEqual(claimed.kind === 'admit' && claimed.why, {
      kind: 'under_target',
      prediction: { kind: 'waiting', queued: 1, oldestWaitMin: 5, inFlight: 1 },
      queuedWaitTargetMin: 20,
    })
    s.writeQueue([landed(0, 30, 0), ticket('agents/new', 5)])
    const other = await admit({ ...REQ, stream: 'feat-2' }, s.env, process.pid)
    assert.equal(other.kind === 'admit' && other.why.kind, 'under_target')
  })

  test('(e) a ticket whose own check is being run again is not waiting for the train; a dead re-check owner is', async t => {
    const owner = bootIdentity(process.pid)
    const recheck = (by: Entry) =>
      ticket('agents/recheck', 70, 'queued', {
        preEnqueue: {
          ...{ kind: 'recheck_pending', since: iso(Date.now() - MIN), diagnostic: 'unplaced' },
          ...by,
        },
      })
    const live = recheck({ pid: process.pid, owner })
    const s = sandbox(t, [live, ticket('agents/new', 3)])
    const d = await admit(REQ, s.env, process.pid)
    assert.deepEqual(d.kind === 'admit' && d.why, {
      kind: 'under_target',
      prediction: { kind: 'waiting', queued: 1, oldestWaitMin: 3, inFlight: 0 },
      queuedWaitTargetMin: 20,
    })
    // Another ticket that does wait for the train still parks.
    s.writeQueue([live, ticket('agents/old', 25)])
    const over = await admit(REQ, s.env, process.pid)
    assert.equal(over.kind === 'park' && over.prediction.oldestWaitMin, 25)
    // The claim takes these as `unverified`: their wait is the train's. A PID recorded on another boot is a reused one.
    const claimable = [
      recheck({ pid: process.pid, owner: { ...owner, bootId: 'another-boot' } }),
      recheck({ pid: 'malformed', owner: null }),
      ticket('agents/recheck', 70, 'queued', {
        preEnqueue: { kind: 'unverified', diagnostic: 'unplaced' },
      }),
    ]
    for (const e of claimable) {
      const r = await admit(REQ, sandbox(t, [e]).env, process.pid)
      assert.equal(r.kind === 'park' && r.prediction.oldestWaitMin, 70, JSON.stringify(e))
    }
  })

  test('(e2) a ticket the next group cannot take parks nobody: one that gates alone, or a low one', async t => {
    const gateFailed = (sha: string) => ({
      at: iso(Date.now() - 90 * MIN),
      cause: { kind: 'new_head' },
      prevState: 'failed',
      prevStatus: 'GATE_FAILED',
      prevSha: sha,
    })
    const leftOut: Entry[] = [
      { preEnqueue: { kind: 'unverified', diagnostic: 'timeout pre-enqueue fanout: timed out' } },
      { requeues: [gateFailed('a'.repeat(40)), gateFailed('b'.repeat(40))] },
      { priority: 'low' },
    ]
    for (const extra of leftOut) {
      const old = ticket('agents/left-out', 90, 'queued', extra)
      const s = sandbox(t, [old, ticket('agents/new', 3)])
      const d = await admit(REQ, s.env, process.pid)
      assert.deepEqual(
        d.kind === 'admit' && d.why,
        {
          kind: 'under_target',
          prediction: { kind: 'waiting', queued: 1, oldestWaitMin: 3, inFlight: 0 },
          queuedWaitTargetMin: 20,
        },
        JSON.stringify(extra),
      )
      // Another ticket the group could take still parks.
      s.writeQueue([old, ticket('agents/old', 25)])
      const over = await admit(REQ, s.env, process.pid)
      assert.equal(over.kind === 'park' && over.prediction.oldestWaitMin, 25, JSON.stringify(extra))
    }
  })

  test('(e3) a ticket whose branch has a failure on record goes alone, so it parks nobody', async t => {
    const sha = 'a'.repeat(40)
    const old = ticket('agents/failed-once', 90, 'queued', {
      sha,
      preEnqueue: { kind: 'unchecked' },
    })
    const s = sandbox(t, [old, ticket('agents/new', 3)])
    assert.equal((await admit(REQ, s.env, process.pid)).kind, 'park', 'control: without a record')
    noteBranchFailure(s.env.KOVO_STATE_DIR, 'agents/failed-once', { sha, at: iso(Date.now()) })
    const d = await admit({ ...REQ, stream: 'feat-2' }, s.env, process.pid)
    assert.equal(d.kind === 'admit' && d.why.kind, 'under_target')
  })

  test('(f) a held run that writes tests only never parks; one that lands, or writes more, does', async t => {
    const { env } = sandbox(t, [ticket('agents/old', 25)])
    const ask = (stream: string, held: boolean, lease: string[]) =>
      admit({ ...REQ, stream, held, lease }, env, process.pid)
    assert.deepEqual(await ask('review', true, ['tests/review-*']), {
      kind: 'admit',
      stream: 'review',
      why: { kind: 'exempt', reason: 'proof_only' },
    })
    assert.equal((await ask('lands', false, ['tests/lands-*'])).kind, 'park')
    assert.equal((await ask('more', true, ['tests/more-*', 'src/a.ts'])).kind, 'park')
    assert.equal((await ask('no-lease', true, [])).kind, 'park')
  })

  test('status (real process) prints the live queued wait, the target and the landed e2l telemetry', async t => {
    const entries = [
      ticket('agents/q0', 25),
      ticket('agents/f0', 40, 'in_flight'),
      ticket('agents/held', 300),
      ticket('agents/low-old', 117, 'queued', { priority: 'low' }),
      ticket('agents/low-new', 60, 'queued', { priority: 'low' }),
    ]
    const hold = {
      branch: 'agents/held',
      untilLanded: 'agents/q0',
      reason: 'r',
      at: iso(Date.now()),
    }
    const { env } = sandbox(t, [...entries, ...[20, 33, 35].map((m, i) => landed(i, m))], [hold])
    const r = await spawnAsync(t, process.execPath, [PRESSURE, 'status'], {
      cwd: REPO_ROOT,
      env: { ...env, PATH: process.env.PATH ?? '' },
      signal: t.signal,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^queued=1 oldest_queued_wait_min=25 in_flight=1 queued_wait_target_min=20 over_target=true$/m,
    )
    // The oldest one it leaves out is named (one held on purpose is not).
    assert.match(
      r.stdout,
      /^oldest_left_out=agents\/low-old wait_min=117 waits_for=higher_priority$/m,
    )
    assert.match(
      r.stdout,
      /^e2l_median_min=33 e2l_samples=3 excluded_e2l_tickets=0 main_red=false$/m,
    )
  })
})

describe('merge-train-e2l landed enqueue-to-land telemetry', { concurrency: true }, () => {
  test('(a) only normal landings of the last hour are samples; the median is nearest-rank', () => {
    const now = Date.now()
    const fastCritical = [0, 1, 2].map(i => landed(10 + i, 1, 5, { priority: 'critical' }))
    const outOfWindow = landed(20, 1, 61) // landed 61 min ago: outside the hour
    const slow = [35, 20, 33].map((m, i) => landed(i, m, 5))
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
    const bad = [landed(1, 5, 5, { enqueuedAt: 'x' }), landed(2, -3, 5)]
    assert.ok(Number.isNaN(latestEnqueueMs(bad[0]!)))
    assert.deepEqual(measureNormalE2l(bad, Date.now()), { samplesMin: [], excluded: 2 })
  })

  test('(c) an over-target landed window (p90 75 min) with nothing queued never parks', async t => {
    const { env } = sandbox(
      t,
      [40, 60, 75].map((m, i) => landed(i, m, 2)),
    )
    rmSync(join(env.KOVO_STATE_DIR, 'main-landings.jsonl')) // no landing bus at all
    const d = await admit(REQ, env, process.pid)
    assert.deepEqual(d.kind === 'admit' && d.why, {
      kind: 'under_target',
      prediction: { kind: 'drained', inFlight: 0 },
      queuedWaitTargetMin: 20,
    })
  })
})
