/**
 * Target-origin restart grace (<5s, $0, real 127.0.0.1 loopback only):
 *   - a transient container restart (connections reset, then HTTP 302 on the same port) re-opens the broker's origin
 *     breaker twice, makes the origin suspect, and the host's anonymous recovery probe clears it: no
 *     `origin_liveness_lost`, proves settled during the blip read `infra_unavailable`, later ones are untouched, and a
 *     later re-open starts a fresh grace episode;
 *   - a permanently dead origin (reset across the whole grace window) still trips `origin_liveness_lost`, stops the
 *     run, and relabels unconfirmed proves `infra_unavailable`;
 *   - the run's end (`unbind`) cancels an in-flight recovery probe: it never trips afterwards;
 *   - the lab health check is the same probe (non-5xx = up, 5xx / reset until its window ends = timeout);
 *   - multi-path endpoint discovery (1s probe slices) records the cold boot from its first probe, not the last slice.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import {
  awaitOriginRecovery,
  originBootFactsOf,
} from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import {
  bindOriginLiveness,
  OriginLivenessLostError,
  OriginLivenessMonitor,
  type OriginLivenessLoss,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { waitForHealthCheck } from '../src/server/lab-proxy.ts'
import { resolveOriginRestartGraceMs } from '../src/server/run-safety-budgets.ts'
import { discoverLabHttpEndpoint } from '../src/server/runtime/lab/oss-onboarder.ts'
import { withEnv } from './helpers/with-env.ts'

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

async function waitUntil(cond: () => boolean, ms = 3_000): Promise<void> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) assert.fail('condition not reached in time')
    await sleep(10)
  }
}

/**
 * A loopback origin whose container is restarting: its published port accepts and resets every connection until `up()`
 * (the container came back), then answers `status`. The port stays bound for the whole case: releasing it and binding
 * it again later races every concurrent listener and ephemeral client socket for it (EADDRINUSE under gate load).
 */
async function restartingOrigin(status: number) {
  let live = false
  const server = createServer((_req, res) => {
    res.writeHead(status, { location: '/login' })
    res.end()
  })
  server.on('connection', socket => {
    if (!live) socket.resetAndDestroy()
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    up: async () => {
      live = true
    },
    close: () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  }
}

const reopen = (runId: string, origin: string, consecutiveOpens: number): BrokerLoadEvent => ({
  kind: 'broker.origin_breaker_open',
  runId,
  origin,
  from: 'live_target',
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

function boundRun(runId: string, target: string) {
  const counters = new Map<string, number>()
  const stops: string[] = []
  const failures: OriginLivenessLostError[] = []
  const binding = bindOriginLiveness({
    runId,
    target,
    board: new SwarmBoard(),
    hostId: 'host',
    stop: reason => void stops.push(reason),
    fail: err => void failures.push(err),
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { binding, counters, stops, failures }
}

// Every case owns its run id, loopback port, and origin, and no env override spans an await (withEnv wraps only the
// synchronous bind), so the fixed real-time waits overlap instead of running in series.
describe('origin restart grace', { concurrency: true }, () => {
  describe(
    'origin liveness rides out a transient target container restart',
    { concurrency: true },
    () => {
      it('reset, then HTTP 302 on the same port: the recovery probe clears the suspect origin', async t => {
        const o = await restartingOrigin(302)
        t.after(() => o.close())
        const runId = 'run-restart-grace-blip'
        const run = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '3000' }, () =>
          boundRun(runId, o.origin),
        )
        t.after(() => run.binding.unbind())
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 1))
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 2))
        assert.equal(run.counters.get('origin.restart_suspected'), 1)
        assert.equal(
          run.binding.monitor.classifyProve(rejected).reasonCode,
          'infra_unavailable',
          'blip prove is infra',
        )
        await sleep(400) // the container restarts: every probe so far is reset
        assert.equal(run.counters.get('origin.liveness_recovered'), undefined)
        await o.up()
        await waitUntil(() => run.counters.has('origin.liveness_recovered'))
        assert.equal(run.counters.get('origin.liveness_lost'), undefined)
        assert.deepEqual(run.stops, [])
        assert.deepEqual(run.failures, [])
        assert.deepEqual(
          run.binding.monitor.classifyProve(rejected),
          rejected,
          'live again: verdicts untouched',
        )
        // A later re-open (the breaker's own sequence) is a fresh suspect episode, probed again and cleared again.
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 3))
        assert.equal(run.counters.get('origin.restart_suspected'), 2)
        await waitUntil(() => run.counters.get('origin.liveness_recovered') === 2)
        assert.equal(run.counters.get('origin.liveness_lost'), undefined)
      })

      it('reset across the whole grace window: origin_liveness_lost stops the run and relabels proves', async t => {
        const o = await restartingOrigin(302) // never comes up
        t.after(() => o.close())
        const runId = 'run-restart-grace-dead'
        const run = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '500' }, () =>
          boundRun(runId, o.origin),
        )
        t.after(() => run.binding.unbind())
        const started = Date.now()
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 1))
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 2))
        await waitUntil(() => run.failures.length > 0)
        assert.ok(Date.now() - started >= 450, 'the full grace window elapsed before the loss')
        assert.deepEqual(run.stops, ['origin_liveness_lost'])
        assert.equal(run.counters.get('origin.liveness_lost'), 1)
        assert.equal(run.counters.get('origin.liveness_recovered'), undefined)
        const loss = run.failures[0]!.loss
        assert.equal(loss.consecutiveOpens, 2)
        assert.equal(loss.status, null)
        assert.match(loss.reason, /no answer within the restart grace \(\d+ probes, .*ECONNRESET/)
        const out = run.binding.monitor.classifyProve(rejected)
        assert.equal(out.reasonCode, 'infra_unavailable')
        assert.match(out.hint!, /^origin_liveness_lost: /)
      })

      it('unbind at run end cancels the in-flight recovery probe: no loss afterwards', async t => {
        const o = await restartingOrigin(302)
        t.after(() => o.close())
        const runId = 'run-restart-grace-unbind'
        const run = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '300' }, () =>
          boundRun(runId, o.origin),
        )
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 2))
        assert.equal(run.counters.get('origin.restart_suspected'), 1)
        run.binding.unbind()
        await sleep(500)
        assert.equal(run.counters.get('origin.liveness_lost'), undefined)
        assert.deepEqual(run.failures, [])
        brokerLoadEventFeed.publish(runId, reopen(runId, o.origin, 3))
        assert.equal(run.counters.get('origin.restart_suspected'), 1, 'unsubscribed')
      })

      it('a rejected recovery watch fails closed as an unanswered grace (never a silent live)', async () => {
        const losses: OriginLivenessLoss[] = []
        const m = new OriginLivenessMonitor({
          target: 'http://app.test',
          onLost: l => void losses.push(l),
          awaitRecovery: async () => {
            throw new Error('probe crashed')
          },
          counter: () => {},
        })
        m.observe(reopen('r', 'http://app.test', 2))
        await sleep(0)
        assert.equal(losses.length, 1)
        assert.match(losses[0]!.reason, /probe crashed/)
      })
    },
  )

  describe(
    'the anonymous recovery probe is the lab health check primitive',
    { concurrency: true },
    () => {
      it('non-5xx is up; a 5xx edge answer or reset is not; the window and abort bound it', async t => {
        const o = await restartingOrigin(404)
        t.after(() => o.close())
        const down = await awaitOriginRecovery(`${o.origin}/`, 300)
        assert.equal(down.kind, 'unrecovered')
        assert.ok(down.kind === 'unrecovered' && down.attempts >= 1)
        await assert.rejects(
          waitForHealthCheck(o.origin, 'health', 200, { kind: 'target', startedAtMs: Date.now() }),
          /health check timed out after 200ms/,
        )
        await o.up()
        const up = await awaitOriginRecovery(`${o.origin}/`, 1_000)
        assert.equal(up.kind, 'recovered', 'the 404 of this origin is an answer')
        await waitForHealthCheck(o.origin, '/health', 1_000, {
          kind: 'target',
          startedAtMs: Date.now(),
        })
        const edge = await restartingOrigin(502)
        t.after(() => edge.close())
        await edge.up()
        // The 502 answers at once, so the wider window only costs time when broken; it leaves the first attempt slack.
        const gateway = await awaitOriginRecovery(`${edge.origin}/`, 600)
        assert.deepEqual(gateway.kind === 'unrecovered' && gateway.lastError, 'HTTP 502')
        const odd = await restartingOrigin(999)
        t.after(() => odd.close())
        await odd.up()
        const unusable = await awaitOriginRecovery(`${odd.origin}/`, 600)
        assert.match(unusable.kind === 'unrecovered' ? unusable.lastError : '', /has status 999/)
        const aborted = await awaitOriginRecovery(
          `${edge.origin}/`,
          2_000,
          AbortSignal.timeout(100),
        )
        assert.equal(aborted.kind, 'aborted')
      })

      it('an answer whose body never ends is an answer', async t => {
        const events = createServer((_req, res) => void res.writeHead(200).write('data: 1'))
        await new Promise<void>(r => events.listen(0, '127.0.0.1', r))
        t.after(() => {
          events.closeAllConnections()
          events.close()
        })
        const { port } = events.address() as AddressInfo
        const { kind } = await awaitOriginRecovery(`http://127.0.0.1:${port}/`, 2_000)
        assert.equal(kind, 'recovered')
      })

      it('a later attempt cut short by the window keeps the earlier 502, not its own abort', async t => {
        let requests = 0
        const held = createServer((_req, res) => {
          requests += 1
          if (requests > 1) return // the edge stops answering: only the window ends this attempt
          res.writeHead(502)
          res.end()
        })
        await new Promise<void>(r => held.listen(0, '127.0.0.1', r))
        t.after(() => {
          held.closeAllConnections()
          held.close()
        })
        const origin = `http://127.0.0.1:${(held.address() as AddressInfo).port}/`
        // The window stays under the 2.5s per-attempt timeout (so the second attempt is window-truncated) but leaves it
        // ~1.2s after the 250ms poll pause to reach the server: a 400ms window left ~120ms, which a cold first fetch plus
        // event-loop lag under gate load ate (the second request never arrived).
        const out = await awaitOriginRecovery(origin, 1_500)
        assert.equal(requests, 2, 'the second attempt was window-truncated')
        assert.deepEqual(out.kind === 'unrecovered' && out.lastError, 'HTTP 502')
      })

      it('the grace is the registered budget: env override clamped to its hard ceiling', () => {
        assert.equal(resolveOriginRestartGraceMs({}), 60_000)
        assert.equal(resolveOriginRestartGraceMs({ KOVO_ORIGIN_RESTART_GRACE_MS: '5000' }), 5_000)
        assert.equal(
          resolveOriginRestartGraceMs({ KOVO_ORIGIN_RESTART_GRACE_MS: '999999' }),
          120_000,
        )
        assert.equal(resolveOriginRestartGraceMs({ KOVO_ORIGIN_RESTART_GRACE_MS: '0' }), 60_000)
      })

      it('sliced multi-port discovery measures the cold boot from its first probe, not the last slice', async t => {
        const o = await restartingOrigin(200)
        t.after(() => o.close())
        const boot = setTimeout(() => void o.up(), 1_500)
        t.after(() => clearTimeout(boot))
        const endpoint = await discoverLabHttpEndpoint({
          ports: [80, 81],
          healthPath: '/',
          retarget: () => {},
          probe: (path, timeoutMs, startedAtMs) =>
            waitForHealthCheck(o.origin, path, timeoutMs, { kind: 'target', startedAtMs }),
          timeoutMs: 4_000,
        })
        assert.ok(endpoint.attempts >= 2, 'the boot outlasted the first 1s probe slice')
        const facts = originBootFactsOf(o.origin)
        assert.ok(facts !== null)
        assert.ok(
          facts.observedColdBootMs >= 1_400,
          `cold boot ${facts.observedColdBootMs}ms spans every slice`,
        )
      })
    },
  )
})
