/**
 * Rung-1 loopback (< 5s): unified host OOB custody assembly over one drain window, anchored on the broker clock.
 *
 *   - `openOobDrainWindow` is the one drain window every OOB settlement opens: a single deadline anchor, one signal
 *     raced with the round's effective signal.
 *   - A real loopback canary broker bound through `bindBrokerOobCustody`: the drain returns as soon as the carried
 *     token calls back, a cancelled round never waits out the drain, and the collector closes each carrier watch on
 *     the broker's own receipt clock (the clock that stamps its hits).
 *   - The assembled `oob_custody` kernel input survives the KIS tagged codec (`recordKernelCall` -> JSON ->
 *     `replayKernelRecord`) losslessly (byte-valued host key included), and the replayed input settles to the
 *     identical kernel verdict.
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import {
  openOobDrainWindow,
  PROVE_OOB_DRAIN_MS,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { causalOobVerdict } from './helpers/oob-boundary-causal-replay.ts'
import {
  recordKernelCall,
  replayKernelRecord,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { valueOf } from './helpers/result-arms.ts'

const TARGET = 'http://127.0.0.1:4999'
const DRAIN_MS = 1_500
/** The broker's receipt clock: real time shifted by a fixed skew, so a host-clock watch close is distinguishable. */
const BROKER_SKEW_MS = 7_000_000
const brokerNow = (): number => Date.now() + BROKER_SKEW_MS

let broker: CanaryBroker
let narrowed: Disposable

before(async () => {
  narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(DRAIN_MS)
  broker = new CanaryBroker({ now: brokerNow })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})

after(async () => {
  await broker.stopListener()
  broker.closeOob()
  narrowed[Symbol.dispose]()
})

function trace(runId: string, controlUrl: string, probeUrl: string): HostFactLog {
  const log = new HostFactLog({ runId })
  const t0 = brokerNow()
  const send = (exchangeId: string, seq: number, url: string, startedAt: number) =>
    log.recordExchange({
      exchangeId,
      seq,
      origin: TARGET,
      method: 'POST',
      pathAndQuery: '/api/preview',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"ok":true}',
      startedAt,
      durationMs: 10,
    })
  send('ex-control', 1, controlUrl, t0 - 200)
  send('ex-probe', 2, probeUrl, t0 - 100)
  return log
}

describe('one OOB drain window per settling round', () => {
  it('anchors one deadline and races the registered window with the round signal', () => {
    const round = new AbortController()
    const before = Date.now()
    const drain = openOobDrainWindow(round.signal)
    assert.ok(drain.bound.deadlineMs >= before + DRAIN_MS)
    assert.ok(drain.bound.deadlineMs <= Date.now() + DRAIN_MS)
    assert.ok(DRAIN_MS <= PROVE_OOB_DRAIN_MS)
    // The control watch keeps the registered window: the narrowed callback await never cuts it.
    const controlRemainingMs = drain.controlWatch.remainingMs()
    assert.ok(controlRemainingMs <= PROVE_OOB_DRAIN_MS && controlRemainingMs > DRAIN_MS)
    assert.equal(drain.bound.signal.aborted, false)
    round.abort(new Error('round cancelled'))
    assert.equal(drain.bound.signal.aborted, true)
    assert.equal(drain.controlWatch.signal.aborted, true)
  })
})

describe('bound broker custody: drain, abort and broker-clock watch close', () => {
  it('returns as soon as the carried live token calls back, with the broker-stamped hit', async () => {
    const runId = 'custody-drain-hit'
    const port = bindBrokerOobCustody(broker, runId, TARGET, OOB_DIRECT_TARGET, brokerNow)
    assert.equal(port.kind, 'bound')
    if (port.kind !== 'bound') return
    const live = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    assert.equal((await fetch(live.value)).status, 200)
    const started = Date.now()
    const drainWindow = openOobDrainWindow(new AbortController().signal)
    const callbacks = await port.drainOobEvents([live.token], drainWindow.bound)
    assert.ok(
      Date.now() < drainWindow.bound.deadlineMs,
      'an already-called-back token never waits out the drain',
    )
    assert.equal(callbacks.length, 1)
    assert.equal(callbacks[0]?.token, live.token)
    assert.ok((callbacks[0]?.receivedAtMs ?? 0) >= started + BROKER_SKEW_MS - 1_000)
  })

  it('a cancelled round ends the drain at once and still reads what the broker observed', async () => {
    const runId = 'custody-drain-cancelled'
    const port = bindBrokerOobCustody(broker, runId, TARGET, OOB_DIRECT_TARGET, brokerNow)
    if (port.kind !== 'bound') assert.fail('expected a bound port')
    const silent = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const round = new AbortController()
    round.abort(new Error('round cancelled'))
    const drain = openOobDrainWindow(round.signal)
    const started = Date.now()
    assert.deepEqual(await port.drainOobEvents([silent.token], drain.bound), [])
    // kovo-cap: timer-contract:OOB_DRAIN_CANCELLED_ROUND (never waits out the window under test)
    assert.ok(Date.now() - started < DRAIN_MS / 2)
  })

  it('one snapshot reads every round token at one instant; a later callback only shows in the next one', async () => {
    const runId = 'custody-atomic-snapshot'
    const port = bindBrokerOobCustody(broker, runId, TARGET, OOB_DIRECT_TARGET, brokerNow)
    if (port.kind !== 'bound') assert.fail('expected a bound port')
    const inert = valueOf(port.mintOobCallback('inert', SECRET_READBACK_REPLY))
    const live = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const unsent = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const facts = trace(runId, inert.value, live.value).orderedExchanges()
    const tokens = [inert.token, live.token, unsent.token]
    const before = port.snapshot(tokens, facts)
    assert.equal((await fetch(live.value)).status, 200)
    const heldOf = (snapshot: typeof before, token: string) => {
      const read = snapshot.custodyOf(token)
      return read.kind === 'held' ? read.custody : assert.fail(read.reason)
    }
    for (const t of [inert.token, live.token])
      assert.equal(heldOf(before, t).observedUntilMs, before.capturedAtMs)
    assert.deepEqual(before.callbacksOn(tokens), [], 'a snapshot never changes')
    assert.deepEqual(heldOf(before, live.token).hits, [])
    const after = port.snapshot(tokens, facts)
    assert.deepEqual(
      after.callbacksOn(tokens).map(c => c.token),
      [live.token],
    )
    assert.deepEqual(after.custodyOf(unsent.token), { kind: 'absent', reason: 'never_sent' })
    assert.throws(() => after.callbacksOn(['never-in-the-round']), /outside its round/)
  })

  it('closes every carrier watch on the broker receipt clock, never the host clock', () => {
    const runId = 'custody-watch-clock'
    const port = bindBrokerOobCustody(broker, runId, TARGET, OOB_DIRECT_TARGET, brokerNow)
    if (port.kind !== 'bound') assert.fail('expected a bound port')
    const inert = valueOf(port.mintOobCallback('inert', SECRET_READBACK_REPLY))
    const live = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const log = trace(runId, inert.value, live.value)
    const watch = port.snapshot([], log.orderedExchanges()).custodyOf(live.token)
    assert.ok(watch.kind === 'held')
    assert.ok(watch.custody.observedUntilMs >= Date.now() + BROKER_SKEW_MS - 1_000)
  })
})

describe('assembled oob_custody kernel input replays losslessly through the KIS codec', () => {
  it('round-trips the host custody bundle and settles to the identical kernel verdict', async () => {
    const runId = 'custody-kis-roundtrip'
    const port = bindBrokerOobCustody(broker, runId, TARGET, OOB_DIRECT_TARGET, brokerNow)
    if (port.kind !== 'bound') assert.fail('expected a bound port')
    const inert = valueOf(port.mintOobCallback('inert', SECRET_READBACK_REPLY))
    const live = valueOf(port.mintOobCallback('json', SECRET_READBACK_REPLY))
    const log = trace(runId, inert.value, live.value)
    assert.equal((await fetch(live.value)).status, 200)
    const collector = port.snapshot([], log.orderedExchanges())
    const { request } = assembleOobCustodyFromTrace(
      'ssrf',
      log.orderedExchanges(),
      collector,
      runId,
    )
    assert.equal(request.family, 'oob_custody')
    if (request.family !== 'oob_custody') return
    assert.equal(request.input.probe.exchangeId, 'ex-probe')
    assert.equal(request.input.inertControl?.exchangeId, 'ex-control')
    assert.ok(request.input.probe.oobHits.length >= 1)

    const persisted = JSON.parse(JSON.stringify(recordKernelCall(request)))
    const replayed = replayKernelRecord(persisted) as typeof request
    // The host key replays as its exact bytes (the codec's byte plane is `Uint8Array`, a `Buffer` view normalizes).
    const keyBytes = (k: unknown): number[] => [...(k as Uint8Array)]
    assert.ok(replayed.family === 'oob_custody' && replayed.input.hmacKey instanceof Uint8Array)
    assert.deepEqual(keyBytes(replayed.input.hmacKey), keyBytes(request.input.hmacKey))
    assert.deepEqual(
      { ...replayed, input: { ...replayed.input, hmacKey: null } },
      { ...request, input: { ...request.input, hmacKey: null } },
    )
    // The replayed record settles exactly as the live one on the causal `oob_custody` kernel.
    assert.deepEqual(causalOobVerdict(replayed.input), causalOobVerdict(request.input))
    // A malformed codec tag fails closed instead of replaying a guessed value.
    assert.throws(() => replayKernelRecord({ $kis: 'bytes' }), TypeError)
  })
})
