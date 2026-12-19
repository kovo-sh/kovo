/**
 * Reflex #19 origin recovery gate chaos suite (<5s, $0): real 127.0.0.1 sockets, a discrete-event fake clock.
 *
 *   1. a slow (cold-boot-measured) restart recovers inside the evidence-scaled grace; waiting sends complete;
 *   2. a dead origin still fails fast at the default grace: `origin_liveness_lost` exactly once, waiters fail closed;
 *   3. the expired origin breaker admits ONE half-open probe; siblings are refused `unsent` and wait (no storm);
 *   4. wire truth: a connect-refusal trip is `unsent` (re-admissible), a 5xx / mid-flight reset trip stays `sent`;
 *   5. the monitor's recovery closes the open breaker at once (inside its 16s cooldown): waiting hops resend, 2xx;
 *   6. recovery-probe attempts and liveness counters do not depend on the number of waiting workers;
 *   7. `origin_liveness_lost` keeps every confirmed finding and never rewrites the committed board history (Law 1).
 *
 * The clock only advances when every actor (a waiting send, the monitor's recovery probe) is idle: sleeping on the
 * fake clock, parked on the recovery gate, or done. Real socket I/O always completes before fake time moves.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import type { BrokerLoadEvent, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerCircuitOpen, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  awaitOriginRecovery,
  type OriginProbeClock,
} from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  brokerLoadEventFeed,
  originRecoveryGates,
  type OriginRecoveryPhase,
} from '../src/server/boundary/transport/run-keyed-feed.ts'
import { socketLossOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  bindOriginLiveness,
  OriginLivenessLostError,
  OriginLivenessMonitor,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import {
  isTransientOriginOpen,
  type OriginRecoveryPolicy,
  type ResendScope,
  sendThroughOriginRecovery,
} from '../src/server/engine/coding-swarm/seam-circuit-recovery.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { resolveOriginRestartGraceMs } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-origin-gate-'))
after(() => rmSync(dataDir, { recursive: true, force: true }))

interface Actor {
  busy(): void
  idle(): void
  /** `true` once `ms` of fake time elapsed, `false` when `signal` aborted first. */
  sleep(ms: number, signal: AbortSignal | undefined): Promise<boolean>
}

/** Discrete-event fake clock: advances to the earliest timer only once no actor is busy (real I/O settled). */
class Sim {
  t = 0
  private seq = 0
  private readonly timers: Array<{ at: number; seq: number; wake: () => void }> = []
  private readonly busy = new Set<symbol>()
  readonly now = (): number => this.t

  actor(): Actor {
    const id = Symbol('actor')
    this.busy.add(id)
    return {
      busy: () => void this.busy.add(id),
      idle: () => void this.busy.delete(id),
      sleep: (ms, signal) =>
        new Promise<boolean>(resolve => {
          this.busy.delete(id)
          const settle = (elapsed: boolean) => {
            const i = this.timers.indexOf(timer)
            if (i >= 0) this.timers.splice(i, 1)
            signal?.removeEventListener('abort', onAbort)
            this.busy.add(id)
            resolve(elapsed)
          }
          const timer = { at: this.t + ms, seq: this.seq++, wake: () => settle(true) }
          const onAbort = () => settle(false)
          this.timers.push(timer)
          if (signal?.aborted) onAbort()
          else signal?.addEventListener('abort', onAbort, { once: true })
        }),
    }
  }

  probeClock(a: Actor): OriginProbeClock {
    return { now: this.now, sleep: async (ms, signal) => void (await a.sleep(ms, signal)) }
  }

  /** Run until `done()` holds at a quiescent point; `beforeAdvance(to)` may change the world first. */
  async run(done: () => boolean, beforeAdvance: (to: number) => Promise<void> = async () => {}) {
    const realDeadline = Date.now() + 4_000
    for (;;) {
      do {
        if (Date.now() > realDeadline) throw new Error(`sim stalled at t=${this.t}`)
        await new Promise(r => setImmediate(r))
      } while (this.busy.size > 0)
      if (done()) return
      this.timers.sort((a, b) => a.at - b.at || a.seq - b.seq)
      const at = this.timers[0]?.at
      if (at === undefined) throw new Error(`sim deadlock at t=${this.t}: nothing scheduled`)
      await beforeAdvance(at)
      this.t = Math.max(this.t, at)
      for (const timer of this.timers.filter(x => x.at === at)) timer.wake()
    }
  }
}

/** A loopback origin that refuses connections until `up()` (then answers 200 on the same port). */
async function restartingOrigin(t: TestContext) {
  const reserve = createServer()
  await new Promise<void>(r => reserve.listen(0, '127.0.0.1', r))
  const port = (reserve.address() as AddressInfo).port
  reserve.closeAllConnections()
  await new Promise<void>(r => reserve.close(() => r()))
  let server: Server | null = null
  t.after(() => stopServer(server))
  return {
    origin: `http://127.0.0.1:${port}`,
    isUp: () => server !== null,
    up: () =>
      new Promise<void>(r => {
        server = createServer((_req, res) => void res.writeHead(200).end('ok'))
        server.listen(port, '127.0.0.1', r)
      }),
  }
}

function stopServer(server: Server | null): Promise<void> {
  if (server === null) return Promise.resolve()
  return new Promise<void>(r => {
    server.closeAllConnections()
    server.close(() => r())
  })
}

const reopen = (origin: string, consecutiveOpens: number): BrokerLoadEvent => ({
  kind: 'broker.origin_breaker_open',
  runId: null,
  origin,
  targetClass: 'local_lab',
  statusClass: 'origin_down',
  consecutiveOpens,
  reason: 'Observed 5 connection resets/timeouts within 30s.',
  timestamp: 0,
})

/** The run's origin-liveness monitor on the fake clock, its gate registered under `runId` (as `bindOriginLiveness`). */
function liveness(
  t: TestContext,
  sim: Sim,
  o: { origin: string; runId: string; coldBootMs: number | null },
) {
  const graceMs = resolveOriginRestartGraceMs({}, { observedColdBootMs: o.coldBootMs })
  const counters = new Map<string, number>()
  const losses: OriginLivenessLostError[] = []
  let probeAttempts = 0
  const monitor = new OriginLivenessMonitor({
    target: o.origin,
    onLost: loss => void losses.push(new OriginLivenessLostError(loss)),
    counter: name => void counters.set(name, (counters.get(name) ?? 0) + 1),
    awaitRecovery: (origin, signal) => {
      const a = sim.actor()
      return awaitOriginRecovery(`${origin}/health`, graceMs, signal, sim.probeClock(a))
        .then(out => ((probeAttempts += out.attempts), out))
        .finally(() => a.idle())
    },
  })
  const unsubscribe = brokerLoadEventFeed.subscribe(o.runId, e => monitor.observe(e))
  const unregister = originRecoveryGates.register(o.runId, monitor.gate)
  t.after(() => (unsubscribe(), unregister(), monitor.dispose()))
  return { monitor, graceMs, counters, losses, probeAttempts: () => probeAttempts }
}

/** A real broker on the fake clock (1s breaker base backoff); `wireAt` records the fake time of every dispatch. */
function realBroker(t: TestContext, sim: Sim, origin: string, runId: string) {
  const broker = new RequestBroker({
    admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }),
    circuit5xxThreshold: 5,
    circuitBackoffBaseMs: 1_000,
    now: sim.now,
  })
  t.after(() => broker.closeTransport())
  const wireAt: number[] = []
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 50,
    canRead: candidate => candidate === origin,
    audit: kind => void (kind === 'allowed' && wireAt.push(sim.t)),
  }
  const opens: Array<{ at: number; consecutiveOpens: number }> = []
  t.after(
    brokerLoadEventFeed.subscribe(runId, e => {
      if (e.kind === 'broker.origin_breaker_open')
        opens.push({ at: sim.t, consecutiveOpens: e.consecutiveOpens ?? 0 })
    }),
  )
  const send = async () => {
    const req = { origin, method: 'GET' as const, pathAndQuery: '/health', runId }
    return (await broker.executeHttp(req, grant, AbortSignal.timeout(10_000))).status
  }
  return { broker, send, wireAt, opens }
}

type Settled = { readonly at: number } & (
  | { readonly ok: true; readonly value: number }
  | { readonly ok: false; readonly err: unknown }
)

/** One waiting send (a worker's prove hop) through `sendThroughOriginRecovery` on the fake clock. */
function waitingSend(
  sim: Sim,
  send: () => Promise<number>,
  o: { graceMs: number; phase?: () => OriginRecoveryPhase; scope?: ResendScope },
) {
  const a = sim.actor()
  const waits: unknown[] = []
  let result: Settled | null = null
  const phase = o.phase
  const policy: OriginRecoveryPolicy = {
    graceMs: o.graceMs,
    pollMs: 1_000,
    now: sim.now,
    sleep: async (ms, signal) => {
      if (!(await a.sleep(ms, signal))) throw signal.reason
    },
    ...(phase === undefined
      ? {}
      : {
          phase: () => {
            const p = phase()
            if (p.kind === 'suspect') a.idle() // parked on the gate until it settles
            return p
          },
        }),
  }
  const run = () => (a.busy(), send())
  sendThroughOriginRecovery(
    run,
    o.scope ?? 'unconnected',
    AbortSignal.timeout(10_000),
    policy,
    err => waits.push(err),
  ).then(
    value => ((result = { at: sim.t, ok: true, value }), a.idle()),
    (err: unknown) => ((result = { at: sim.t, ok: false, err }), a.idle()),
  )
  return { waits, result: () => result, done: () => result !== null }
}

const directGet = (origin: string) => async () => (await fetch(`${origin}/health`)).status

describe('1-2. restart grace: a slow measured restart recovers, a dead origin still fails fast', () => {
  it('refused for 90s with a 45s measured cold boot: suspect -> recovered, no loss, waiting sends complete', async t => {
    const sim = new Sim()
    const target = await restartingOrigin(t)
    const live = liveness(t, sim, {
      origin: target.origin,
      runId: 'run-gate-slow',
      coldBootMs: 45_000,
    })
    assert.equal(live.graceMs, 112_500, '2.5x the measured cold boot')
    assert.ok(
      resolveOriginRestartGraceMs({}) < 90_000,
      'the fixed default would have declared it lost',
    )
    live.monitor.observe(reopen(target.origin, 1))
    live.monitor.observe(reopen(target.origin, 2))
    const phase = () => live.monitor.gate.phase(target.origin)
    const sends = [0, 1, 2].map(() =>
      waitingSend(sim, directGet(target.origin), { graceMs: 30_000, phase }),
    )
    await sim.run(
      () => sends.every(s => s.done()),
      async to => void (to >= 90_000 && !target.isUp() && (await target.up())),
    )
    assert.equal(live.counters.get('origin.restart_suspected'), 1)
    assert.equal(live.counters.get('origin.liveness_recovered'), 1)
    assert.equal(live.losses.length, 0, 'liveness_lost never emitted')
    for (const s of sends) {
      const r = s.result()!
      assert.ok(r.ok && r.value === 200, `the waiting send completed: ${JSON.stringify(r)}`)
      assert.ok(r.at >= 90_000 && r.at < 90_500, `resent right after recovery (t=${r.at})`)
      assert.equal(s.waits.length, 1, 'one gate wait, never a per-hop poll storm')
    }
  })

  it('refused forever, no cold-boot measurement: lost at the 60s default grace, exactly once', async t => {
    const sim = new Sim()
    const target = await restartingOrigin(t)
    const live = liveness(t, sim, {
      origin: target.origin,
      runId: 'run-gate-dead',
      coldBootMs: null,
    })
    assert.equal(live.graceMs, 60_000)
    live.monitor.observe(reopen(target.origin, 1))
    live.monitor.observe(reopen(target.origin, 2))
    const phase = () => live.monitor.gate.phase(target.origin)
    const send = waitingSend(sim, directGet(target.origin), { graceMs: 120_000, phase })
    await sim.run(() => send.done() && live.losses.length > 0)
    assert.equal(live.losses.length, 1)
    assert.match(live.losses[0]!.message, /^origin_liveness_lost: /)
    assert.ok(sim.t >= 60_000 && sim.t < 60_500, `lost at the default grace (t=${sim.t})`)
    const r = send.result()!
    assert.ok(
      !r.ok && socketLossOf(r.err) === 'unconnected',
      'the waiter fails closed with its refusal',
    )
    assert.equal(r.at, sim.t, 'failed the moment the origin was lost, not at its own 120s window')
    assert.equal(phase().kind, 'lost')
    // A send that meets the outage after the loss fails fast (no wait at all).
    const late = waitingSend(sim, directGet(target.origin), { graceMs: 120_000, phase })
    await sim.run(() => late.done())
    assert.equal(late.waits.length, 0)
    assert.equal(late.result()!.at, sim.t)
  })
})

describe('3. single-flight half-open: one probe per breaker expiry, never a retry storm', () => {
  it('8 concurrent waiting sends on a refusing port: ONE wire probe per expiry, siblings refused unsent', async t => {
    const sim = new Sim()
    const target = await restartingOrigin(t)
    const runId = 'run-gate-single-flight'
    const b = realBroker(t, sim, target.origin, runId)
    const sends = Array.from({ length: 8 }, () => waitingSend(sim, b.send, { graceMs: 30_000 }))
    await sim.run(() => sends.every(s => s.done()))

    assert.deepEqual(
      b.opens,
      [0, 1_000, 3_000, 7_000, 15_000].map((at, i) => ({ at, consecutiveOpens: i + 1 })),
      'consecutiveOpens +1 per expiry (no echo re-open)',
    )
    const initial = b.wireAt.filter(at => at === 0).length
    assert.ok(
      initial >= 5 && initial <= 8,
      `the first burst trips the breaker (${initial} dispatched)`,
    )
    assert.deepEqual(
      b.wireAt.slice(initial),
      [1_000, 3_000, 7_000, 15_000],
      'exactly ONE probe per expiry',
    )
    const siblingUnsent = sends
      .flatMap(s => s.waits)
      .filter(e => e instanceof BrokerCircuitOpen && e.wire === 'unsent')
    assert.ok(
      siblingUnsent.length >= 7 * 4,
      `siblings refused unsent while the probe flew (${siblingUnsent.length})`,
    )
    for (const s of sends) {
      const r = s.result()!
      assert.ok(!r.ok && r.err instanceof BrokerCircuitOpen)
      assert.equal(r.at, 30_000, 'no BROKER_CIRCUIT_OPEN leaks inside the grace window')
    }
  })
})

/** Exposes the broker's transport-failure accounting (the exchange wire-error hook) to the test. */
class WireProbeBroker extends RequestBroker {
  fail(origin: string, err: unknown): void {
    this.recordTransportFailure(origin, () => {}, { runId: null, err })
  }
}

const transportError = (code: string) => Object.assign(new Error(`socket ${code}`), { code })

function tripOpen(broker: WireProbeBroker, origin: string, err: unknown): BrokerCircuitOpen {
  for (let i = 0; i < 4; i++) broker.fail(origin, err)
  try {
    broker.fail(origin, err)
  } catch (open) {
    assert.ok(open instanceof BrokerCircuitOpen)
    return open
  }
  assert.fail('the 5th failure trips the origin breaker')
}

describe('4. wire truth: a connect refusal trips unsent; a 5xx / post-write reset trip stays sent', () => {
  const ORIGIN = 'http://127.0.0.1:4421'
  it('5th ECONNREFUSED: unsent + transient; ECONNRESET / EPIPE / timeout: sent, never re-admitted', () => {
    const refused = new WireProbeBroker({ circuit5xxThreshold: 5 })
    const open = tripOpen(refused, ORIGIN, transportError('ECONNREFUSED'))
    assert.equal(open.wire, 'unsent')
    assert.equal(isTransientOriginOpen(open), true)
    assert.equal(socketLossOf(open), 'unconnected', 'the refusal rides as its cause')
    assert.throws(
      () => refused.fail(ORIGIN, transportError('ECONNRESET')),
      e => e instanceof BrokerCircuitOpen && e.wire === 'sent',
      'a mid-flight echo stays sent',
    )
    for (const err of [
      transportError('ECONNRESET'),
      transportError('EPIPE'),
      Object.assign(new Error('t'), { name: 'TimeoutError' }),
    ]) {
      const sent = tripOpen(new WireProbeBroker({ circuit5xxThreshold: 5 }), ORIGIN, err)
      assert.equal(sent.wire, 'sent')
      assert.equal(isTransientOriginOpen(sent), false)
    }
  })

  it('real exchanges: a 502 trip and a mid-flight reset are never auto-resent; a refusal trip re-admits single-hop only', async t => {
    let hits = 0
    let mode: 'reset' | 'gateway' = 'gateway'
    const server = createServer((req, res) => {
      hits += 1
      if (mode === 'reset') return void req.socket.destroy()
      res.writeHead(502).end('bad gateway')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    t.after(() => stopServer(server))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const sim = new Sim()
    const policy = { graceMs: 60_000, pollMs: 1, now: Date.now }
    const signal = AbortSignal.timeout(4_000)
    for (const m of ['gateway', 'reset'] as const) {
      mode = m
      const b = realBroker(t, sim, origin, `run-gate-wire-${m}`)
      const outcomes: unknown[] = []
      for (let i = 0; i < 5; i++) {
        const before = hits
        outcomes.push(
          await sendThroughOriginRecovery(b.send, 'unconnected', signal, policy, () => {}).catch(
            e => e,
          ),
        )
        assert.equal(hits - before, 1, `${m} #${i + 1}: written once, never resent`)
      }
      const open = outcomes[4]
      assert.ok(
        open instanceof BrokerCircuitOpen && open.wire === 'sent',
        `${m}: the trip stays sent`,
      )
      assert.equal(isTransientOriginOpen(open), false)
    }
    const target = await restartingOrigin(t)
    const b = realBroker(t, sim, target.origin, 'run-gate-wire-refused')
    let open: unknown = null
    for (let i = 0; i < 5; i++) open = await b.send().catch(e => e)
    assert.ok(open instanceof BrokerCircuitOpen)
    assert.equal(socketLossOf(open), 'unconnected', 'the exchange keeps the refusal as the cause')
    const once = <T>(err: unknown, value: T) => {
      let thrown = false
      return async () => (thrown ? value : ((thrown = true), Promise.reject(err)))
    }
    assert.equal(
      await sendThroughOriginRecovery(once(open, 'ok'), 'unconnected', signal, policy, () => {}),
      'ok',
    )
    await assert.rejects(
      sendThroughOriginRecovery(once(open, 'ok'), 'unsent', signal, policy, () => {}),
      e => e === open,
      'a redirect-following exchange is never re-sent on it',
    )
  })
})

describe('5-6. the shared recovery gate: breaker reset on recovery, probe count independent of workers', () => {
  it('recovery at T0+25s inside the 16s cooldown closes the breaker at once; waiting hops resend 2xx', async t => {
    const sim = new Sim()
    const target = await restartingOrigin(t)
    const runId = 'run-gate-reset'
    const live = liveness(t, sim, { origin: target.origin, runId, coldBootMs: 45_000 })
    const b = realBroker(t, sim, target.origin, runId)
    let atRecovery: ReturnType<RequestBroker['getCircuitState']> | null = null
    const phase = () => live.monitor.gate.phase(target.origin)
    const gated = Array.from({ length: 4 }, () =>
      waitingSend(sim, b.send, { graceMs: 30_000, phase }),
    )
    // An ungated worker keeps polling: it drives the breaker deep into its backoff (16s cooldown from t=15s).
    const poller = waitingSend(sim, b.send, { graceMs: 60_000 })
    // Sampled after every recovery listener ran (the broker subscribed at its first open, after this one).
    const sample = () => void (atRecovery = b.broker.getCircuitState(target.origin))
    t.after(live.monitor.gate.onRecovered(() => queueMicrotask(sample)))
    await sim.run(
      () => [...gated, poller].every(s => s.done()),
      async to => void (to >= 25_000 && !target.isUp() && (await target.up())),
    )
    assert.deepEqual(
      b.opens.map(o => o.consecutiveOpens),
      [1, 2, 3, 4, 5],
    )
    assert.equal(b.opens[4]!.at, 15_000, 'the breaker sat in its 16s cooldown (until t=31s)')
    assert.equal(live.counters.get('origin.liveness_recovered'), 1)
    assert.ok(atRecovery !== null)
    const reset = atRecovery as ReturnType<RequestBroker['getCircuitState']>
    assert.equal(reset.open, false, 'closed by the recovery, not by the cooldown')
    assert.equal(reset.consecutiveOpens, 0)
    for (const s of gated) {
      const r = s.result()!
      assert.ok(r.ok && r.value === 200, `gated hop resent: ${JSON.stringify(r)}`)
      assert.ok(r.at >= 25_000 && r.at < 25_500, `at recovery (t=${r.at})`)
    }
    const p = poller.result()!
    assert.ok(p.ok && p.value === 200 && p.at < 31_000, `no leftover cooldown (t=${p.at})`)
    assert.equal(live.losses.length, 0)
  })

  it('1 vs 6 waiting workers on the same outage: identical probes, restart_suspected and liveness_lost', async t => {
    const outage = async (workers: number) => {
      const sim = new Sim()
      const target = await restartingOrigin(t)
      const runId = `run-gate-workers-${workers}`
      const live = liveness(t, sim, { origin: target.origin, runId, coldBootMs: null })
      const b = realBroker(t, sim, target.origin, runId)
      const phase = () => live.monitor.gate.phase(target.origin)
      const sends = Array.from({ length: workers }, () =>
        waitingSend(sim, b.send, { graceMs: 120_000, phase }),
      )
      await sim.run(() => sends.every(s => s.done()))
      assert.ok(
        sends.every(s => s.result()!.ok === false),
        'every waiter fails closed on the loss',
      )
      return {
        probes: live.probeAttempts(),
        suspected: live.counters.get('origin.restart_suspected'),
        lost: live.losses.length,
        opens: b.opens.map(o => o.consecutiveOpens),
      }
    }
    const one = await outage(1)
    const six = await outage(6)
    assert.deepEqual(six, one)
    assert.deepEqual(one.opens, [1, 2], 'workers park on the gate: no further breaker probes')
    assert.equal(one.suspected, 1)
    assert.equal(one.lost, 1)
    assert.ok(one.probes > 1)
  })
})

const ORIGIN = 'http://127.0.0.1:4422'
function confirmed(path: string): ConfirmedOutcome {
  const target = { origin: ORIGIN, method: 'GET', pathAndQuery: path }
  return {
    kind: 'kernel',
    origin: ORIGIN,
    method: 'GET',
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt: {
      receipt: {
        vulnClass: 'bola',
        target,
        exchangeIds: [`ex_${path}`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: '200',
      },
      verification: {
        confirmed: true,
        vulnClass: 'bola',
        rule: 'tenancy_canary',
        reason: 'confirmed',
        observed: '200',
        expected: '404',
      },
    } as unknown as ConfirmedOutcome['receipt'],
    artifact: { title: `kernel · GET ${path}`, payload: { path } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      steps: [{ id: 'p', role: 'probe', request: target }],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: `Cross-tenant read on GET ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: [`ex_${path}`],
    },
  }
}

describe('7. origin_liveness_lost preserves findings and the committed history', () => {
  it('2 confirmed findings, then the origin dies: both persist, board keeps 2, prefix hash byte-identical', async t => {
    const store = new Store(mkdtempSync(join(dataDir, 'store-')))
    t.after(() => store.close())
    const { run } = await setupApprovedRun(store, { seeds: [ORIGIN] })
    const assignment = store.makeWorker(run, 'investigation', run.candidates[0]!, 'esa', 'test')
    const recorder = createRecordingFindingSink({ storage: store, run, assignment })
    const board = new SwarmBoard(() => {})
    const target = await restartingOrigin(t)
    const runId = 'run-gate-findings'
    const failures: unknown[] = []
    const stops: string[] = []
    const counters = new Map<string, number>()
    const binding = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '60' }, () =>
      bindOriginLiveness({
        runId,
        target: target.origin,
        board,
        hostId: 'host',
        stop: reason => void stops.push(reason),
        fail: err => void failures.push(err),
        counter: name => void counters.set(name, (counters.get(name) ?? 0) + 1),
      }),
    )
    t.after(() => binding.unbind())
    for (const [i, path] of ['/api/orders/1', '/api/invoices/1'].entries()) {
      recorder.sink.confirm(confirmed(path))
      board.markConfirmed({
        kind: 'floor',
        workerId: 'w1',
        oracle: 'bola',
        receiptId: `${runId}:rcpt-${i}`,
        operationKey: path,
      })
    }
    board.postNote('w1', 'committed transcript turn')
    const committed = board.readDeltaSince(0).events
    const hash = (events: readonly unknown[]) =>
      createHash('sha256').update(JSON.stringify(events)).digest('hex')
    const before = hash(committed)

    brokerLoadEventFeed.publish(runId, reopen(target.origin, 1))
    brokerLoadEventFeed.publish(runId, reopen(target.origin, 2))
    const deadline = Date.now() + 3_000
    while (failures.length === 0 && Date.now() < deadline) await new Promise(r => setTimeout(r, 5))

    assert.equal(failures.length, 1)
    assert.ok(failures[0] instanceof OriginLivenessLostError)
    assert.deepEqual(stops, ['origin_liveness_lost'])
    assert.equal(counters.get('origin.liveness_lost'), 1)
    assert.equal(originRecoveryGates.get(runId)?.phase(target.origin).kind, 'lost')
    assert.equal(
      recorder.sink.confirmedPersisted,
      2,
      'both confirmed findings persist through the loss',
    )
    assert.equal(recorder.refs.length, 2)
    assert.equal(board.confirmedCount, 2)
    const afterEvents = board.readDeltaSince(0).events
    assert.equal(
      hash(afterEvents.slice(0, committed.length)),
      before,
      'committed prefix byte-identical (Law 1)',
    )
    assert.equal(afterEvents.length, committed.length + 1, 'the loss only appends one host alert')
  })
})
