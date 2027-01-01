/**
 * Reflex #19 (< 5s, $0): a seam prove hop that meets the origin breaker OPEN (a transient target restart) waits out the
 * recovery window and re-admits, inside ONE registered restart-grace window and the round's abort signal; a
 * route-scoped open and a throttle are never waited here, and past the window the typed refusal propagates.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  HostQuarantinedError,
  OriginBudgetBreaker,
  sendThroughHostBreaker,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  isTransientOriginOpen,
  sendThroughOriginRecovery,
  type OriginRecoveryPolicy,
} from '../src/server/boundary/transport/origin-outage-recovery.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { sendPageHop } from '../src/server/boundary/browser/wire-tap-hop-recovery.ts'
import {
  OriginRecoveryGate,
  originRecoveryGates,
} from '../src/server/boundary/transport/run-keyed-feed.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { withEnv } from './helpers/with-env.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ORIGIN = 'http://127.0.0.1:9'
const policy = (graceMs: number): OriginRecoveryPolicy => ({ graceMs, pollMs: 5, now: Date.now })
const originOpen = () =>
  new BrokerCircuitOpen(ORIGIN, 'Observed 5 HTTP 502 responses within 30s.', 'unsent')

/** `send` failing with `errs` in order, then answering `ok`. */
function scripted(errs: readonly Error[]) {
  let calls = 0
  const send = async (): Promise<string> => {
    const err = errs[calls]
    calls += 1
    if (err !== undefined) throw err
    return 'ok'
  }
  return { send, calls: () => calls }
}

describe('sendThroughOriginRecovery', () => {
  it('re-admits through origin opens and quarantines until the origin answers', async () => {
    const s = scripted([
      originOpen(),
      new HostQuarantinedError(ORIGIN, 'timeouts', true),
      originOpen(),
    ])
    let waits = 0
    const out = await sendThroughOriginRecovery(
      s.send,
      'unconnected',
      AbortSignal.timeout(2_000),
      policy(1_000),
      () => {
        waits += 1
      },
    )
    assert.equal(out, 'ok')
    assert.equal(s.calls(), 4)
    assert.equal(waits, 3)
  })

  it('never waits on a route-scoped open, a throttle, or any other failure', async () => {
    const route = new BrokerCircuitOpen(ORIGIN, 'route 5xx', 'unsent', 'route', '/api/x')
    const throttle = new BrokerThrottled(ORIGIN, 10, 'cooldown')
    for (const err of [route, throttle, new Error('ECONNRESET')]) {
      assert.equal(isTransientOriginOpen(err), false)
      const s = scripted([err])
      await assert.rejects(
        sendThroughOriginRecovery(
          s.send,
          'unconnected',
          AbortSignal.timeout(2_000),
          policy(1_000),
          () => {
            assert.fail('no wait')
          },
        ),
        e => e === err,
      )
      assert.equal(s.calls(), 1)
    }
  })

  it('never waits on the quarantine of an origin that never answered (dead host, not a restart)', async () => {
    const dead = new HostQuarantinedError(ORIGIN, 'inherited dead-host timeouts', false)
    assert.equal(isTransientOriginOpen(dead), false)
    const s = scripted([dead])
    await assert.rejects(
      sendThroughOriginRecovery(
        s.send,
        'unconnected',
        AbortSignal.timeout(2_000),
        policy(60_000),
        () => {
          assert.fail('no wait on a never-answered origin')
        },
      ),
      e => e === dead,
    )
    assert.equal(s.calls(), 1, 'zero re-dials: the quarantine fails fast')
  })

  it('a breaker quarantine records whether the origin ever answered this run', async () => {
    const breaker = new OriginBudgetBreaker({ tarpitConsecutiveTimeouts: 1 })
    const hooks = { aborted: () => false, emitQuarantined: () => {} }
    const timeout = () =>
      Promise.reject(Object.assign(new Error('timed out'), { name: 'TimeoutError' }))
    const quarantineOf = async (origin: string): Promise<HostQuarantinedError> => {
      await assert.rejects(
        sendThroughHostBreaker(breaker, requireCanonicalOrigin(origin), hooks, timeout),
      )
      let caught: unknown
      await sendThroughHostBreaker(
        breaker,
        requireCanonicalOrigin(origin),
        hooks,
        async () => 'unreached',
      ).catch(err => (caught = err))
      assert.ok(caught instanceof HostQuarantinedError)
      return caught
    }
    assert.equal((await quarantineOf('http://127.0.0.1:7')).provenLive, false)
    const live = requireCanonicalOrigin('http://127.0.0.1:8')
    assert.equal(
      await sendThroughHostBreaker(breaker, live, hooks, async () => 'answered'),
      'answered',
    )
    assert.equal((await quarantineOf(live)).provenLive, true)
  })

  it('past the shared grace window the last refusal propagates (fail closed)', async () => {
    const errs = Array.from({ length: 1_000 }, originOpen)
    const s = scripted(errs)
    const started = Date.now()
    await assert.rejects(
      sendThroughOriginRecovery(s.send, 'unsent', AbortSignal.timeout(2_000), policy(30), () => {}),
      e => e instanceof BrokerCircuitOpen,
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'past-the-shared-grace-window-the',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.ok(s.calls() >= 2 && s.calls() < 50, `${s.calls()} attempts within a 30ms window`)
  })

  it('the round abort signal ends a wait at once with the refusal', async () => {
    const s = scripted(Array.from({ length: 10 }, originOpen))
    const ac = new AbortController()
    const pending = sendThroughOriginRecovery(
      s.send,
      'unsent',
      ac.signal,
      { graceMs: 60_000, pollMs: 60_000, now: Date.now },
      () => ac.abort(),
    )
    await assert.rejects(pending, e => e instanceof BrokerCircuitOpen)
    assert.equal(s.calls(), 1)
  })
})

describe('createSeamSend: the prove hop waits, the explore send stays immediate', () => {
  function seamState(transport: () => Promise<never>): SeamBridgeState {
    const counters = new Map<string, number>()
    return {
      runId: 'run-r19',
      seam: {
        hostRuntime: liveHostRuntime,
        v9Transport: transport,
      } as unknown as V9Option7ExecutionSeam,
      counters,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }
  }

  it('a prove hop re-admits within KOVO_ORIGIN_RESTART_GRACE_MS, then refuses typed', async () => {
    let calls = 0
    const st = seamState(async () => {
      calls += 1
      throw originOpen()
    })
    const restore = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '20' })
    let sends: ReturnType<typeof createSeamSend>
    try {
      sends = createSeamSend(st, new Set(), () => {}, st.seam.v9Transport!)
    } finally {
      restore[Symbol.dispose]()
    }
    const req = {
      method: 'GET',
      url: `${ORIGIN}/x`,
      hopCustody: 'isolated_prove' as const,
      round: { kind: 'no_round', reason: 'test' } as const,
    }
    await assert.rejects(
      sends.proveSend('anonymous', req, AbortSignal.timeout(2_000)),
      e => e instanceof SeamBrokerRefusal && e.error === 'BROKER_CIRCUIT_OPEN',
    )
    // The 20ms grace polls at the breaker's 1s backoff: one capped wait (timer jitter may split it in two).
    assert.ok(
      calls >= 2 && calls <= 3,
      `${calls} admissions inside the 20ms grace, then the refusal`,
    )
    assert.equal(
      st.counters.get('broker.circuit_open_wait'),
      calls - 1,
      'one wait per re-admission',
    )
    calls = 0
    await assert.rejects(
      sends.send('anonymous', req),
      e => e instanceof SeamBrokerRefusal && e.error === 'BROKER_CIRCUIT_OPEN',
    )
    assert.equal(calls, 1, 'an explore send carries no round signal: never waited')
  })

  it('while the live target is down, a send to a lab copy waits for the copy alone', async t => {
    const gate = new OriginRecoveryGate()
    gate.suspect(ORIGIN)
    t.after(originRecoveryGates.register('run-r19', gate))
    t.after(() => gate.dispose())
    const copy = {
      ...{ forkId: 'fork-a', loopbackOrigin: 'http://127.0.0.1:1', canonicalOrigin: ORIGIN },
      ...{ s0Epoch: null, templateId: null },
    }
    const refused = async (): Promise<never> => {
      throw originOpen()
    }
    const round = { kind: 'no_round', reason: 'test' } as const
    const seamHop = (forkDial: typeof copy | null, signal: AbortSignal) => {
      const st = seamState(refused)
      const sends = createSeamSend(st, new Set(), () => {}, refused)
      const req = {
        method: 'GET',
        url: `${ORIGIN}/x`,
        hopCustody: 'isolated_prove' as const,
        round,
      }
      return sends.proveSend('anonymous', { ...req, ...(forkDial ? { forkDial } : {}) }, signal)
    }
    const pageHop = (forkDial: typeof copy | null, signal: AbortSignal) =>
      sendPageHop(
        {
          ...{ runtime: () => liveHostRuntime, runId: 'run-r19', origin: ORIGIN, forkDial, signal },
          ...{ pageOrigin: ORIGIN, navigation: { kind: 'top_level_document' } as never },
          ...{ hasOriginAnswered: () => true, method: 'GET', onWait: () => {} },
          admission: {
            hopCustody: 'isolated_prove',
            round: { kind: 'round', session: 'r' } as never,
          },
        },
        refused,
      )
    for (const [plane, hop] of Object.entries({ seamHop, pageHop })) {
      for (const [dialed, forkDial] of [
        ['copy', copy],
        ['live target', null],
      ] as const) {
        const signal = AbortSignal.timeout(500)
        const sent = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '20' }, () => hop(forkDial, signal))
        await assert.rejects(sent)
        // The gate never settles here: only the round's own signal ends a wait on it.
        assert.equal(signal.aborted, forkDial === null, `${plane} to the ${dialed}`)
      }
    }
  })
})
