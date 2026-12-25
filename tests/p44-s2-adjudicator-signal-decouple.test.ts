/**
 * Rung-1 (<5s, no Docker, no LLM): the Defense-Attorney's live read-only egress answers to Phase 2's review wall, never
 * to Phase 1's run signal.
 *
 * The production path over a real loopback app: `composeRun` session -> `buildV9LiveSeam` -> `createPostWorkerAdjudicator`
 * -> the attorney's `kovo-run` (`liveReadOnlyKovoRun`), under a wall opened by `openReviewWall`.
 *   1. Phase 1's run signal is aborted (a deadline stop): the scan's own transport refuses with `run_aborted`, and the
 *      attorney's GET still answers 200, also once the run row reads `stopped`;
 *   2. aborting the review (operator cancel, kill switch, superseded session), the wall's own expiry, and disposing the
 *      handle each cut a GET that is already on the wire, and no later one is sent;
 *   3. a run that is no longer this session's (stopped before its deadline, paused, resumed) is never read.
 */
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  ADJUDICATOR_CLOSED_EVENT,
  createPostWorkerAdjudicator,
} from '../src/server/engine/coding-swarm/post-worker-adjudicator.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import { Execution } from '../src/server/execution.ts'
import {
  liveReadOnlyKovoRun,
  openReviewWall,
  type ReviewWall,
} from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { transportReasonCodeOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { openLiveTestSession } from './helpers/live-run-graph.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const WALL_MS = 30_000

/** A scan that has ended, its attorney handle open, against an app whose `/slow` never answers. */
async function endedScan(t: TestContext, maxDurationMs = 60_000) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const seen: string[] = []
  let onSlow = (): void => undefined
  let onCut = (): void => undefined
  const slowArrived = new Promise<void>(resolve => (onSlow = resolve))
  const slowCut = new Promise<void>(resolve => (onCut = resolve))
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`)
    if (req.url === '/slow') {
      res.on('close', onCut)
      return onSlow()
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)

  const cleanups: (() => void)[] = []
  const storage = primedEventStore('p44-s2', fn => cleanups.push(fn))
  const broker = new RequestBroker({})
  const execution = new Execution(storage, { broker })
  const { runId } = await setupApprovedRun(storage, { seeds: [origin] })
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const phase1 = new AbortController()
  const session = openLiveTestSession(
    {
      ...{ storage, broker, personaAuth: execution.personaAuth, profiles: [] },
      ...{ canaryBroker: execution.canaryBroker, signal: phase1.signal },
      ...{ maxDurationMs, permitted: () => true },
    },
    storage.run(runId),
  )
  const seam = buildV9LiveSeam(session, { kind: 'disabled_no_llm' })
  const adjudicator = createPostWorkerAdjudicator({
    ...{ seam, runId, allowedOrigins: [origin], personas: [] },
  })
  assert.ok(adjudicator.kind === 'live')
  t.after(async () => {
    adjudicator.dispose()
    await session.dispose()
    await execution.stop()
    await broker.closeTransport()
    for (const fn of cleanups) fn() // the store outlives every close step
  })
  /** The attorney's `kovo-run` of one GET, under `wall` as the pinned-repo reviewer passes it. */
  const get = (path: string, wall: ReviewWall): Promise<string> =>
    liveReadOnlyKovoRun(adjudicator, {
      argv: [],
      stdin: `return (await kovo.http('anonymous', '${path}')).status`,
      ...{ scriptId: 'r1', leadId: 'lead-1' },
      signal: wall.signal,
      passSignal: wall.signal,
      passDeadlineMs: wall.deadlineMs,
      nowMs: session.graph.runtime.wallNow,
    })
  const openWall = (signal: AbortSignal, maxWallMs = WALL_MS): ReviewWall => {
    const wall = openReviewWall(
      { signal: brandPhase2AbortSignal(signal), runtime: session.graph.runtime },
      maxWallMs,
    )
    t.after(wall.end)
    return wall
  }
  const closedCounters = (): Record<string, number> => {
    adjudicator.dispose()
    const closed = storage.eventsAfter(runId, 0).find(e => e.kind === ADJUDICATOR_CLOSED_EVENT)
    return closed?.detail['counters'] as Record<string, number>
  }
  return {
    ...{ origin, seen, slowArrived, slowCut, phase1, seam, adjudicator },
    ...{ storage, runId, session, get, openWall, closedCounters },
  }
}

describe("the attorney's live egress", () => {
  test("outlives the abort of Phase 1's run signal on a deadline stop", async t => {
    const s = await endedScan(t)
    s.phase1.abort(new Error('run deadline'))
    const scanHop = await s.seam.v9Transport!({
      round: { kind: 'no_round', reason: 'test' },
      ...{ hopCustody: 'isolated_prove', origin: s.origin, method: 'GET', path: '/', headers: {} },
    }).catch((err: unknown) => err)
    assert.equal(transportReasonCodeOf(scanHop), 'run_aborted', "the scan's own egress is over")
    assert.deepEqual(s.seen, [])

    const out = await s.get('/api/status', s.openWall(new AbortController().signal))
    assert.match(out, /return: 200/)
    assert.deepEqual(s.seen, ['GET /api/status'])
    const counters = s.closedCounters()
    assert.equal(counters['adjudicator.explore_rounds'], 1)
    assert.equal(counters['coding_prove.explore.failed.run_aborted'] ?? 0, 0)
  })

  test('reads on after its own deadline stopped the run row', async t => {
    const s = await endedScan(t, 1)
    while (s.session.graph.runtime.wallNow() < s.session.deadlineMs) await delay(5)
    s.storage.setStatus(s.storage.run(s.runId), 'stopped')
    s.phase1.abort(new Error('run deadline'))
    const out = await s.get('/api/status', s.openWall(new AbortController().signal))
    assert.match(out, /return: 200/)
  })

  const lost = {
    'an operator stopped before its deadline': ['stopped'],
    'an operator paused': ['paused'],
    'a successor session resumed': ['paused', 'running'],
  } as const
  for (const [name, statuses] of Object.entries(lost))
    test(`never reads a run ${name}`, async t => {
      const s = await endedScan(t)
      for (const status of statuses) s.storage.setStatus(s.storage.run(s.runId), status)
      const out = await s.get('/api/status', s.openWall(new AbortController().signal))
      assert.match(out, /BROKER_DENIED \(out_of_scope\)/)
      assert.deepEqual(s.seen, [])
    })

  const cuts = {
    'the review signal (operator cancel, kill switch, superseded session)': {
      wallMs: WALL_MS,
      cut: (_s, review) => review.abort(new Error('operator cancel')),
    },
    "the wall's own expiry": { wallMs: 400, cut: () => undefined },
    'the handle being disposed': { wallMs: WALL_MS, cut: s => s.adjudicator.dispose() },
  } satisfies Record<
    string,
    {
      readonly wallMs: number
      readonly cut: (s: Awaited<ReturnType<typeof endedScan>>, review: AbortController) => void
    }
  >
  for (const [name, { wallMs, cut }] of Object.entries(cuts))
    test(`is cut mid-request by ${name}`, async t => {
      const s = await endedScan(t)
      s.phase1.abort(new Error('run deadline'))
      const review = new AbortController()
      const wall = s.openWall(review.signal, wallMs)
      const inFlight = s.get('/slow', wall)
      await s.slowArrived
      cut(s, review)
      await s.slowCut // the target saw its connection close: the request itself was aborted
      assert.doesNotMatch(await inFlight, /return: 200/)
      assert.match(await s.get('/api/status', wall), /no request was sent/)
      assert.deepEqual(s.seen, ['GET /slow'])
    })
})
