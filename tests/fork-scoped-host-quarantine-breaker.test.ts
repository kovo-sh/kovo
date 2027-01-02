/**
 * The timeout (tarpit) breaker is per fork: a lab fork is its own process, so one hung fork quarantines itself and never
 * a sibling fork or the live target. Hung live-target traffic still quarantines the live target.
 *
 * Unmocked at both seams: the live egress transports (`sendThroughHostBreaker`) and the request broker
 * (`acquireOriginWirePermit` / `recordOriginWireFailure`) dial real loopback copies of one app, whose `/hang` never answers.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { BrokerCircuitOpen, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import {
  type BreakerScope,
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
  resolveRunOriginBudgetBreaker,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  type RuntimeForkDial,
  RUN_SESSION_CALLER,
} from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  createV9BrokerTransport,
  createV9BrokerWebSocketTransport,
} from '../src/server/engine/live-egress.ts'
import { bindOriginLiveness } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering, failureOf } from './helpers/result-arms.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** The breaker trips on this many timeouts in a row; each waits the broker's 1s minimum deadline, all at once. */
const STREAK = 4
const TIMEOUT_MS = 1_000

/** One copy of the app: `/hang` never answers, anything else is 200. */
async function startCopy(t: TestContext) {
  const hits: string[] = []
  const { origin, server } = await listenDisposable(t, (req, res) => {
    hits.push(req.url ?? '')
    req.resume()
    if (req.url !== '/hang') res.end('{}')
  })
  server.on('upgrade', (req, socket) => {
    hits.push(req.url ?? '')
    acceptWsUpgrade(req, socket, null)
    t.after(() => socket.destroy())
  })
  return { origin, hits }
}

async function copies(t: TestContext) {
  const [live, a, b] = await Promise.all([startCopy(t), startCopy(t), startCopy(t)])
  const dialOf = (forkId: string, copy: { readonly origin: string }): RuntimeForkDial => ({
    ...{ forkId, loopbackOrigin: copy.origin, canonicalOrigin: live.origin },
    ...{ s0Epoch: null, templateId: null },
  })
  return { live, a, b, dialOf, forkA: dialOf('fork-a', a), forkB: dialOf('fork-b', b) }
}

/** Sends the streak of hung requests at once; none of them may be refused before the wire. */
async function hangStreak(send: () => Promise<unknown>): Promise<void> {
  const out = await Promise.allSettled(Array.from({ length: STREAK }, send))
  for (const r of out) {
    assert.equal(r.status, 'rejected')
    assert.ok(!(r.reason instanceof BrokerCircuitOpen), String(r.reason))
    assert.doesNotMatch(String(r.reason), /not asked|quarantined/i)
  }
}

describe('live egress (`sendThroughHostBreaker`): host.quarantined is per fork', () => {
  async function harness(t: TestContext) {
    const c = await copies(t)
    const { origin } = c.live
    const of = realGrant(t, { origins: [origin], maxRpsPerOrigin: 200 })
    const breaker = new OriginBudgetBreaker(
      resolveHostTimeoutConfig({ requestTimeoutMs: TIMEOUT_MS, maxConsecutiveTimeouts: STREAK }),
    )
    const egress = { ...realEgressContext(of), breaker }
    const http = createV9BrokerTransport(egress)
    const ws = createV9BrokerWebSocketTransport(egress)
    const send = (path: string, forkDial: RuntimeForkDial | null) =>
      http({
        ...{ origin, method: 'GET', path, headers: {}, hopCustody: 'isolated_prove' },
        round: { kind: 'no_round', reason: 'test' },
        ...(forkDial ? { forkDial } : {}),
      })
    const get = async (path: string, forkDial: RuntimeForkDial | null) =>
      (await answering(send)(path, forkDial)).status
    const refusedGet = async (forkDial: RuntimeForkDial | null) =>
      failureOf(await send('/ok', forkDial)).kind
    const upgrade = async (forkDial: RuntimeForkDial | null) => {
      const res = await ws(
        null,
        { origin, pathAndQuery: '/socket', originHeader: origin, timeoutMs: 300 },
        ...([{ kind: 'hop_lease' }, randomUUID(), 'explore:1', forkDial] as const),
        RUN_SESSION_CALLER,
      )
      return res.upgradeStatus
    }
    const quarantines = (): Record<string, unknown>[] => {
      of.stored.store.flushNow()
      return of.stored.store
        .eventsAfter(of.run.id, 0)
        .filter(e => e.kind === 'host.quarantined')
        .map(({ message, detail }) => ({ message, ...detail }))
    }
    return { ...c, origin, breaker, get, refusedGet, upgrade, quarantines }
  }

  it('a hung fork quarantines itself; its sibling and the live target keep answering', async t => {
    const h = await harness(t)
    await hangStreak(() => h.get('/hang', h.forkA))
    const [event, ...more] = h.quarantines()
    assert.equal(more.length, 0)
    assert.equal(event?.origin, h.origin)
    assert.equal(event?.forkLane, h.a.origin)
    assert.match(String(event?.message), /^Quarantined fork lane /)

    const dialed = h.a.hits.length
    assert.equal(await h.refusedGet(h.forkA), 'quarantined')
    await assert.rejects(h.upgrade(h.forkA), { code: 'HOST_QUARANTINED' })
    assert.equal(h.a.hits.length, dialed, 'a quarantined fork is never dialed')

    for (const dial of [h.forkB, null]) {
      assert.equal(await h.get('/ok', dial), 200)
      assert.equal(await h.upgrade(dial), 101)
    }
    assert.equal(h.breaker.isQuarantined(h.origin), false)
    assert.equal(h.quarantines().length, 1)

    // The port of the hung fork now serves a new one: it starts clean.
    assert.equal(await h.get('/ok', h.dialOf('fork-c', h.a)), 200)
  })

  it('a hung live target is still quarantined, and its forks keep answering', async t => {
    const h = await harness(t)
    await hangStreak(() => h.get('/hang', null))
    const [event, ...more] = h.quarantines()
    assert.equal(more.length, 0)
    assert.equal(event?.origin, h.origin)
    assert.equal(event !== undefined && 'forkLane' in event, false)
    assert.equal(h.breaker.isQuarantined(h.origin), true)
    assert.equal(await h.refusedGet(null), 'quarantined')
    await assert.rejects(h.upgrade(null), { code: 'HOST_QUARANTINED' })
    assert.equal(await h.get('/ok', h.forkA), 200)
    assert.equal(await h.upgrade(h.forkB), 101)
    assert.equal(
      h.breaker.isQuarantined(h.origin),
      true,
      'a fork answer never clears the live target',
    )
  })
})

describe('request broker (wire permits): broker.origin_quarantined is per fork', () => {
  async function harness(t: TestContext) {
    const c = await copies(t)
    const { origin } = c.live
    const events: BrokerLoadEvent[] = []
    const broker = new SealedRunBroker({
      circuit5xxThreshold: 1_000, // the tarpit quarantine alone, not the reset / 5xx circuit
      originBudgetBreaker: { tarpitConsecutiveTimeouts: STREAK },
      onLoadEvent: e => void events.push(e),
    })
    t.after(() => broker.closeTransport())
    const grant: Grant = {
      ...{ origin, tier: 2, maxRpsPerOrigin: 200, allowLocalLab: true },
      canRead: o => o === origin,
      audit: () => undefined,
    }
    const runId = `fork-tarpit-${randomUUID()}`
    const get = async (pathAndQuery: string, forkDial: RuntimeForkDial | null) => {
      const { status } = await broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin, method: 'GET', pathAndQuery, runId, timeoutMs: TIMEOUT_MS },
          ...(forkDial ? { forkDial } : {}),
        },
        grant,
        AbortSignal.timeout(4_000),
      )
      return status
    }
    const quarantines = () => events.filter(e => e.kind === 'broker.origin_quarantined')
    const refused = (send: Promise<unknown>) =>
      assert.rejects(send, err => {
        assert.ok(err instanceof BrokerCircuitOpen, String(err))
        assert.match(err.reason, /origin_quarantined/)
        return true
      })
    return { ...c, origin, runId, get, quarantines, refused }
  }

  it('a hung fork is refused before its dial; its sibling and the live target keep answering', async t => {
    const h = await harness(t)
    await hangStreak(() => h.get('/hang', h.forkA))
    assert.deepEqual(
      h.quarantines().map(e => [e.origin, e.from]),
      [[h.origin, { forkLane: h.a.origin }]],
    )
    await h.refused(h.get('/ok', h.forkA))
    assert.equal(h.a.hits.length, STREAK)
    assert.equal(await h.get('/ok', h.forkB), 200)
    assert.equal(await h.get('/ok', null), 200)
    assert.equal(resolveRunOriginBudgetBreaker(h.runId)?.isQuarantined(h.origin), false)
    assert.equal(
      await h.get('/ok', h.dialOf('fork-c', h.a)),
      200,
      'a new fork on the port is clean',
    )
  })

  it('a hung live target is still refused before its dial, and its forks keep answering', async t => {
    const h = await harness(t)
    await hangStreak(() => h.get('/hang', null))
    assert.deepEqual(
      h.quarantines().map(e => [e.origin, e.from]),
      [[h.origin, 'live_target']],
    )
    await h.refused(h.get('/ok', null))
    assert.equal(h.live.hits.length, STREAK)
    assert.equal(await h.get('/ok', h.forkA), 200)
    assert.equal(resolveRunOriginBudgetBreaker(h.runId)?.isQuarantined(h.origin), true)
  })
})

describe('origin circuit: an outage is of the live target or of one copy', () => {
  /** Re-opens the circuit (five refused connects, then the failed half-open probe) and returns what liveness counted. */
  async function outage(t: TestContext, live: string, forkDial: RuntimeForkDial | null) {
    const runId = `outage-${randomUUID()}`
    const counted: string[] = []
    const { unbind } = bindOriginLiveness({
      ...{ runId, target: live, board: new SwarmBoard(), hostId: 'host' },
      ...{ stop: () => {}, fail: () => {}, counter: name => void counted.push(name) },
    })
    t.after(unbind)
    const events: BrokerLoadEvent[] = []
    const broker = new SealedRunBroker({
      ...{ circuitBackoffBaseMs: 20, originBudgetBreaker: {} },
      onLoadEvent: e => void events.push(e),
    })
    t.after(() => broker.closeTransport())
    const grant: Grant = {
      ...{ origin: live, tier: 2, maxRpsPerOrigin: 200, allowLocalLab: true },
      ...{ canRead: o => o === live, audit: () => undefined },
    }
    const send = () =>
      broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin: live, method: 'GET', pathAndQuery: '/', runId },
          ...(forkDial ? { forkDial } : {}),
        },
        grant,
        AbortSignal.timeout(4_000),
      )
    for (let i = 0; i < 5; i += 1) await assert.rejects(send())
    await new Promise(r => setTimeout(r, 60))
    await assert.rejects(send())
    const opens = events.filter(e => e.kind === 'broker.origin_breaker_open')
    assert.deepEqual(
      opens.map(e => [e.origin, e.consecutiveOpens]),
      [
        [live, 1],
        [live, 2],
      ],
    )
    return { counted, from: opens.map(e => e.from) }
  }
  const DEAD = 'http://127.0.0.1:1'

  it('a dead copy never makes the live target suspect', async t => {
    const live = await startCopy(t)
    const dead: RuntimeForkDial = {
      ...{ forkId: 'dead', loopbackOrigin: DEAD, canonicalOrigin: live.origin },
      ...{ s0Epoch: null, templateId: null },
    }
    const { counted, from } = await outage(t, live.origin, dead)
    assert.deepEqual(counted, [])
    assert.deepEqual(from, [{ forkLane: DEAD }, { forkLane: DEAD }])
  })

  it('a dead live target is still suspected', async t => {
    const { counted, from } = await outage(t, DEAD, null)
    assert.deepEqual(counted, ['origin.restart_suspected'])
    assert.deepEqual(from, ['live_target', 'live_target'])
  })
})

describe('origin coverage adds up fork traffic, and keeps the live verdict apart', () => {
  it('counts a fork answer and timeout for its origin, and reports only a live quarantine', () => {
    const origin = requireCanonicalOrigin('http://app-a.test')
    const fork: BreakerScope = { origin, lane: 'http://127.0.0.1:4101' }
    const breaker = new OriginBudgetBreaker({ tarpitConsecutiveTimeouts: 1 })
    breaker.recordSuccess(fork)
    assert.equal(breaker.recordTimeout(fork).newlyQuarantined, true)
    const [row, ...more] = breaker.originStats()
    assert.equal(more.length, 0)
    assert.deepEqual(
      [row?.origin, row?.responses, row?.timeouts, row?.quarantined],
      [origin, 1, 1, false],
    )
    assert.deepEqual([breaker.hasAnswered(fork), breaker.hasAnswered(origin)], [true, false])
    assert.deepEqual(breaker.quarantinedOrigins(), [])
    assert.deepEqual(
      breaker.snapshot().map(s => [s.origin, s.forkLane, s.quarantined]),
      [[origin, 'http://127.0.0.1:4101', true]],
    )
    breaker.recordTimeout(origin)
    assert.equal(breaker.originStats()[0]?.quarantined, true)
  })
})
