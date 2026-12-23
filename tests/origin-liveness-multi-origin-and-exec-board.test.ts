/**
 * Multi-origin target liveness: each approved origin is `live | lost`; one origin dropping in a 2-origin run never stops
 * the run, and only the loss of EVERY approved origin stops it with `origin_liveness_lost`.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import {
  bindOriginLiveness,
  OriginLivenessLostError,
  OriginLivenessMonitor,
  type OriginLivenessLoss,
  type OriginRecoveryWatch,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { withEnv } from './helpers/with-env.ts'

const A = 'http://app-a.test'
const B = 'http://app-b.test'

const reopen = (runId: string, origin: string, consecutiveOpens: number): BrokerLoadEvent => ({
  kind: 'broker.origin_breaker_open',
  runId,
  origin,
  targetClass: 'local_lab',
  statusClass: 'origin_down',
  consecutiveOpens,
  reason: 'Observed 5 connection resets/timeouts within 30s.',
  timestamp: 0,
})

const rejected = {
  confirmed: false,
  oracle: 'bola',
  round: 1 as const,
  reasonCode: 'transport_error',
}

const neverRecovers: OriginRecoveryWatch = async () => ({
  kind: 'unrecovered',
  lastError: 'fetch failed (ECONNREFUSED)',
  attempts: 2,
})

const tick = () => new Promise(r => setImmediate(r))

async function waitUntil(cond: () => boolean, ms = 3_000): Promise<void> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) assert.fail('condition not reached in time')
    await new Promise(r => setTimeout(r, 10))
  }
}

describe('multi-origin liveness: abort only when every approved origin is lost', () => {
  it('one origin lost in a 2-origin run: no abort, verdicts untouched while the other origin is live', async () => {
    const losses: OriginLivenessLoss[] = []
    const counted: string[] = []
    const m = new OriginLivenessMonitor({
      target: [A, B],
      onLost: l => void losses.push(l),
      awaitRecovery: neverRecovers,
      counter: name => void counted.push(name),
    })
    m.observe(reopen('r', A, 2))
    assert.equal(m.gate.phase(A).kind, 'suspect')
    assert.deepEqual(
      m.classifyProve(rejected),
      rejected,
      'B is live: A probing is not infra for the run',
    )
    await tick()
    assert.equal(m.gate.phase(A).kind, 'lost')
    assert.equal(m.gate.phase(B).kind, 'live')
    assert.equal(losses.length, 0, 'one lost origin never stops a multi-origin run')
    assert.ok(counted.includes('origin.liveness_origin_lost'))
    assert.deepEqual(m.classifyProve(rejected), rejected)
    m.observe(reopen('r', A, 3))
    assert.equal(
      counted.filter(n => n === 'origin.restart_suspected').length,
      1,
      'a lost origin is latched',
    )

    m.observe(reopen('r', B, 2))
    const during = m.classifyProve(rejected)
    assert.equal(
      during.reasonCode,
      'infra_unavailable',
      'no reachable origin left while B is probed',
    )
    assert.match(during.hint!, /^origin_restart_suspected /)
    await tick()
    assert.equal(losses.length, 1, 'the run is lost once every approved origin is lost')
    assert.equal(losses[0]!.origin, B)
    const out = m.classifyProve(rejected)
    assert.equal(out.reasonCode, 'infra_unavailable')
    assert.match(out.hint!, /^origin_liveness_lost: /)
    m.dispose()
  })

  it('a recovered origin stays live: the run keeps going while the other origin is lost', async () => {
    const losses: OriginLivenessLoss[] = []
    const m = new OriginLivenessMonitor({
      target: [A, B],
      onLost: l => void losses.push(l),
      awaitRecovery: async origin =>
        origin === A
          ? { kind: 'recovered', status: 200, attempts: 1 }
          : { kind: 'unrecovered', lastError: 'refused', attempts: 1 },
      counter: () => {},
    })
    m.observe(reopen('r', A, 2))
    m.observe(reopen('r', B, 2))
    await tick()
    assert.equal(m.gate.phase(A).kind, 'live')
    assert.equal(m.gate.phase(B).kind, 'lost')
    assert.deepEqual(losses, [])
    m.dispose()
  })

  it('rejects a malformed approved origin at construction (never watches fewer origins than declared)', () => {
    assert.throws(
      () =>
        new OriginLivenessMonitor({
          target: [A, 'not a url'],
          onLost: () => {},
          awaitRecovery: neverRecovers,
          counter: () => {},
        }),
      /not an http\(s\)\/ws\(s\) target origin/,
    )
    assert.throws(
      () =>
        new OriginLivenessMonitor({
          target: [],
          onLost: () => {},
          awaitRecovery: neverRecovers,
          counter: () => {},
        }),
      /at least one approved target origin/,
    )
  })

  it('bindOriginLiveness stops the run with origin_liveness_lost only after both approved origins are lost', async t => {
    // Two loopback origins nothing listens on (tcpmux port 1): every recovery probe is refused.
    const [a, b] = ['http://127.0.0.1:1', 'http://127.0.0.2:1']
    const runId = 'run-multi-origin-liveness'
    const stops: string[] = []
    const failures: OriginLivenessLostError[] = []
    const counters = new Map<string, number>()
    const binding = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '60' }, () =>
      bindOriginLiveness({
        runId,
        target: [a, b],
        board: new SwarmBoard(() => {}),
        hostId: 'host',
        stop: reason => void stops.push(reason),
        fail: err => void failures.push(err),
        counter: name => void counters.set(name, (counters.get(name) ?? 0) + 1),
      }),
    )
    t.after(() => binding.unbind())
    brokerLoadEventFeed.publish(runId, reopen(runId, a, 2))
    await waitUntil(() => counters.has('origin.liveness_origin_lost'))
    assert.equal(stops.length, 0, 'the second approved origin is still live')
    assert.equal(failures.length, 0)
    brokerLoadEventFeed.publish(runId, reopen(runId, b, 2))
    await waitUntil(() => stops.length > 0)
    assert.deepEqual(stops, ['origin_liveness_lost'])
    assert.equal(failures.length, 1)
    assert.ok(failures[0] instanceof OriginLivenessLostError)
    assert.equal(failures[0]!.loss.origin, b)
    assert.equal(counters.get('origin.liveness_lost'), 1)
  })
})
