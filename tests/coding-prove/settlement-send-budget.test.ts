/**
 * Rung 1 (`$0`, 127.0.0.1): a settlement send is budgeted by the settlement phase, never by what the ended script phase
 * left. A script that spent all but 1 ms of its round still gets its throttled hop paced; during the script phase the hop
 * stays bounded by the round clock.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { BrokerThrottled } from '../../src/server/boundary/transport/broker-types.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../../src/server/verify/coding-prove/prove-explore.ts'
import { sendThroughThrottle } from '../../src/server/verify/coding-prove/prove-hop-throttle.ts'
import { buildProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  effectiveRoundSignal,
  runHostSettlementPhase,
} from '../../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { armSettlementClock } from '../../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { proveHostTestPorts } from '../helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'
import { virtualHostRuntime } from '../helpers/virtual-host-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TIMEOUT_MS = 5_000
const MEMBER: LoopbackPersona = {
  handle: 'member',
  tenant: 'tenant-a',
  role: 'member',
  token: 'sess-member-7be2d9410c',
}

/** A round whose script spent all but 1 ms of its budget outside any credited wait. */
async function spentRound(t: TestContext) {
  const { origin } = await listenDisposable(t, (_req, res) => {
    void delay(50).then(() => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"id":7}')
    })
  })
  const runtime = virtualHostRuntime()
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, [MEMBER], log))
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runtime,
    runId: 'run-settlement-send-budget',
    targetOrigin: origin,
    personas: loopbackPersonaInfos([MEMBER]),
    send: recording.send,
  })
  const input = { args: {} }
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    input,
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.clock.arm(TIMEOUT_MS, () => assert.fail('the script phase must not expire'))
  await runtime.advance(TIMEOUT_MS - 1)
  const settle = <T>(run: () => Promise<T>): Promise<T> => {
    state.clock.end()
    const clock = armSettlementClock({
      runtime,
      timeoutMs: TIMEOUT_MS,
      holds: [],
      cancel: null,
      onCounter: undefined,
    })
    return runHostSettlementPhase(clock, run)
  }
  /** One hop the broker defers once for `retryAfterMs`, while `elapsedMs` pass. */
  const throttledHop = async (retryAfterMs: number, elapsedMs: number) => {
    let sends = 0
    const answered = sendThroughThrottle(
      core,
      state.clock,
      effectiveRoundSignal(state.signal),
      'GET',
      async () => {
        if (++sends === 1) throw new BrokerThrottled(origin, retryAfterMs, 'test cooldown')
        return 'answered'
      },
      wait => wait(),
    ).catch((err: unknown) => (err instanceof BrokerThrottled ? 'deferred' : Promise.reject(err)))
    await runtime.advance(elapsedMs)
    return answered
  }
  return { state, settle, throttledHop }
}

describe('settlement sends spend the settlement phase budget', () => {
  it('a throttle is waited out only when the running phase covers it', async t => {
    const round = await spentRound(t)
    assert.equal(await round.throttledHop(2_000, 0), 'deferred')
    round.state.clock.end()
    const settling = await spentRound(t)
    await settling.settle(async () => {
      assert.equal(await settling.throttledHop(2_000, 2_000), 'answered')
      assert.equal(await settling.throttledHop(3_000, 0), 'deferred')
    })
  })
})
