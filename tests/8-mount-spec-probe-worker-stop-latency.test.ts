/**
 * P1 candidate 8 proof (Rung 1, hermetic, `$0`): an explore round's mount-spec probe walk
 * (`coordinator-engine.ts` `runExploreScript` -> `routeLedger.probeMountSpecs(mountSpecProbePortOf(srt, gate.signal))`)
 * is awaited inline on the round's return path, walks every conventional spec location serially, and only watches the
 * RUN signal. A swarm worker's own stop signal (its `caller.signal`) therefore cannot end the round: against a slow
 * target, a stopped worker stays parked for (prefixes x locations x per-GET latency).
 *
 * The port is composed exactly as line ~334 composes it (`mountSpecProbePortOf(rt, runSignal)`); the worker's stop is
 * the child's own `AbortController` (what `stop_worker` aborts). Correct behavior asserted: once the worker is
 * stopped, its explore round's probe stops sending and settles.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  mountSpecProbePortOf,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { roundCancelOf } from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const TARGET = 'http://127.0.0.1:9'
const AUTH_PATH = '/app-ctx/api/v1/auth/login' // observed mount `/app-ctx/api/v1` (+ ancestors)
const GET_LATENCY_MS = 100 // a slow live target (the scenario's ~1.5 s per GET), well above host timer jitter

function slowBroker() {
  const sent: string[] = []
  let inFlight = 0
  let maxInFlight = 0
  let reachedThird: () => void = () => {}
  /** Resolves on the third GET: the walk is demonstrably mid-plan, whatever the host's timer latency. */
  const thirdSend = new Promise<void>(r => (reachedThird = r))
  const send: MountSpecProbePort['send'] = async (_persona, req) => {
    sent.push(new URL(req.url).pathname)
    if (sent.length === 3) reachedThird()
    inFlight += 1
    maxInFlight = Math.max(maxInFlight, inFlight)
    await new Promise(r => setTimeout(r, GET_LATENCY_MS))
    inFlight -= 1
    return { status: 404, headers: {}, body: 'not found' }
  }
  return { sent, send, thirdSend, maxInFlight: () => maxInFlight }
}

describe('P1-8: explore-round mount-spec probe vs. a stopped worker', () => {
  it('a worker stop ends its explore round probe walk promptly', async t => {
    const ledger = new SwarmRouteLedger({
      target: TARGET,
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: null }],
      onAnomaly: () => {},
    })
    const broker = slowBroker()
    const run = new AbortController() // `gate.signal`
    const worker = new AbortController() // the child's own signal (`caller.signal`), aborted by `stop_worker`
    const plane = mkdtempSync(join(tmpdir(), 'p1-8-plane-'))
    t.after(() => {
      run.abort()
      rmSync(plane, { recursive: true, force: true })
    })
    // Exactly the coordinator's composition at `runExploreScript`: the run signal composed with the worker's own.
    const probeSignal = roundCancelOf(run.signal, {
      kind: 'swarm_worker',
      workerId: 'w1',
      signal: worker.signal,
      sessionEnd: new AbortController().signal,
      refusedWrites: { refusedWrite: () => {} },
    })
    assert.ok(probeSignal !== null)
    const port = mountSpecProbePortOf(
      {
        broker: { send: broker.send, factLogCount: () => 0 },
        personas: [],
        authPaths: [AUTH_PATH],
      },
      probeSignal,
    )
    const started = Date.now()
    let settledAt: number | null = null
    const round = ledger.probeMountSpecs(port, plane).then(() => (settledAt = Date.now()))

    // A walk that settles early ends the wait too, so a too-short plan fails the assertions instead of hanging.
    await Promise.race([broker.thirdSend, round])
    const sentAtStop = broker.sent.length
    worker.abort('stop_worker')
    const stoppedAt = Date.now()
    await new Promise(r => setTimeout(r, GET_LATENCY_MS * 4))
    const sentAfterStop = broker.sent.length - sentAtStop

    run.abort() // let the walk drain so the test always terminates
    await round
    const total = broker.sent.length
    t.diagnostic(
      `walk: ${total} serial GETs (max in flight ${broker.maxInFlight()}), ${sentAfterStop} sent after the worker stop, ` +
        `round settled ${settledAt === null ? '?' : settledAt - started}ms after start`,
    )
    assert.equal(broker.maxInFlight(), 1, 'the walk is serial: one GET in flight at a time')
    assert.ok(total >= 3, `the walk issues many GETs per observed prefix (got ${total})`)
    assert.ok(
      sentAfterStop <= 1,
      `a stopped worker's explore round keeps probing: ${sentAfterStop} GETs sent after stop_worker`,
    )
    assert.ok(
      settledAt !== null && settledAt - stoppedAt < GET_LATENCY_MS * 2,
      'the explore round settles within one GET of the worker stop',
    )
  })
})
