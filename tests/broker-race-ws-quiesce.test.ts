/**
 * C47-MWPI SE-07 (Rung 1, <5s): race / batch bursts hold their origin exclusively at the run's origin quiesce barrier
 * (replacing the per-origin batch lock), sibling WebSocket hops wait FIFO until the burst releases, every burst hop
 * carries its lease so a per-hop gate re-enters without self-deadlocking, and an explicit caller lease is honored.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type BrokerHttpRequest,
  type BrokerLoadEvent,
  type Grant,
  type PublicAddress,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerQuiesceLease,
} from '../src/server/boundary/transport/broker-types.ts'
import { OriginQuiesceError } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'

const ORIGIN = 'https://app.quiesce-se07.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'default'

const grant = (): Grant => ({
  origin: ORIGIN,
  tier: 2,
  allowLocalLab: false,
  canRead: origin => origin === ORIGIN,
  audit: () => {},
})

const raceReq = (path: string, quiesceLease?: BrokerQuiesceLease): BrokerHttpRequest => ({
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  timeoutMs: 2_000,
  ...(quiesceLease ? { quiesceLease } : {}),
})

const tick = (ms = 40) => new Promise(resolve => setTimeout(resolve, ms))

/** Test seam: exposes the broker's run barrier and gates every burst hop like a per-hop quiesce check would. */
class GatedBroker extends RequestBroker {
  readonly hopLeases: Array<BrokerQuiesceLease | undefined> = []

  barrier() {
    return this.originQuiesce.forRun(RUN)
  }

  protected override async executePreparedHttp(
    ...args: Parameters<RequestBroker['executePreparedHttp']>
  ): ReturnType<RequestBroker['executePreparedHttp']> {
    const [, req] = args
    this.hopLeases.push(req.quiesceLease)
    if (req.quiesceLease) {
      // A nested hop gate under the burst's own lease must re-enter immediately, never wait on itself.
      const hop = await this.barrier().enterHop({
        origin: req.origin,
        leaseToken: req.quiesceLease.leaseToken,
        workerId: req.quiesceLease.workerId,
        signal: AbortSignal.timeout(1_000),
        mode: 'EXCLUSIVE_PROVE',
        mutating: false,
      })
      hop.release()
    }
    return super.executePreparedHttp(...args)
  }
}

function harness() {
  const events: BrokerLoadEvent[] = []
  const wire: string[] = []
  const parked: Array<() => void> = []
  let parkRace = false
  const raceParked = Promise.withResolvers<void>()
  const broker = new GatedBroker({
    resolve: async () => [PUBLIC_ADDR],
    onLoadEvent: event => events.push(event),
    transport: async (url, _addr, signal) => {
      wire.push(url.pathname)
      if (parkRace && url.pathname.startsWith('/race')) {
        await new Promise<void>(resolve => {
          parked.push(resolve)
          signal.addEventListener('abort', () => resolve(), { once: true })
          if (parked.length === 2) raceParked.resolve()
        })
      }
      return { status: 200, headers: { 'content-type': 'text/plain' }, body: url.pathname }
    },
    wsTransport: async () => {
      wire.push('ws')
      return {
        connected: true,
        upgradeStatus: 101,
        upgradeHeaders: {},
        subprotocol: null,
        frames: [],
        closeCode: null,
        closeReason: null,
        error: null,
      }
    },
  })
  const ws = () =>
    broker.probeWebsocket(
      { origin: ORIGIN, pathAndQuery: '/socket' },
      grant(),
      AbortSignal.timeout(3_000),
    )
  const count = (kind: BrokerLoadEvent['kind']) => events.filter(e => e.kind === kind).length
  return {
    broker,
    events,
    wire,
    ws,
    count,
    park: () => (parkRace = true),
    raceParked: raceParked.promise,
    unpark: () => {
      for (const resolve of parked.splice(0)) resolve()
    },
  }
}

test('SE-07: a race burst holds the origin exclusively and a sibling WS upgrade waits until it completes', async t => {
  const h = harness()
  t.after(() => h.broker.closeTransport())
  h.park()
  const race = h.broker.executeRaceBurst(
    [raceReq('/race/a'), raceReq('/race/b')],
    grant(),
    AbortSignal.timeout(3_000),
  )
  await Promise.race([
    h.raceParked,
    race.then(
      () => {},
      () => {},
    ),
  ])
  assert.equal(h.broker.isOriginExclusivelyHeld(ORIGIN), true)
  assert.ok(h.count('broker.quiesce.race_exclusive_grants') > 0, 'race_exclusive_grants emitted')

  const sibling = h.ws()
  await tick()
  assert.deepEqual(
    h.wire.filter(w => w === 'ws'),
    [],
    'the sibling WS sends no byte while the burst holds the origin',
  )

  h.unpark()
  const burst = await race
  assert.deepEqual(burst.summary.statuses, [200, 200])
  assert.equal((await sibling).upgradeStatus, 101)
  assert.deepEqual(
    h.wire.slice(-1),
    ['ws'],
    'the WS upgrade reaches the wire only after the burst released',
  )
  assert.ok(h.count('broker.quiesce.ws_gated') > 0, 'ws_gated emitted')
  assert.equal(h.broker.isOriginExclusivelyHeld(ORIGIN), false)

  const telemetry = h.broker.barrier().telemetry()
  assert.equal(telemetry.workers['broker:race']?.exclusive_grants, 1)
  assert.ok((telemetry.workers['broker:ws']?.shared_grants ?? 0) > 0)
})

test('SE-07: every burst hop carries its exclusive lease and re-enters without self-deadlock', async t => {
  const h = harness()
  t.after(() => h.broker.closeTransport())
  const batch = await h.broker.executeBatch(
    [raceReq('/b/1'), raceReq('/b/2')],
    grant(),
    AbortSignal.timeout(3_000),
  )
  assert.equal(batch.length, 2)
  assert.equal(h.broker.hopLeases.length, 2)
  for (const lease of h.broker.hopLeases) assert.equal(lease?.workerId, 'broker:batch')
  assert.equal(h.broker.barrier().telemetry().workers['broker:batch']?.reentrant_hits, 2)
  assert.equal(h.broker.isOriginExclusivelyHeld(ORIGIN), false)
})

test('SE-07: an explicit caller lease re-enters its own exclusive hold, which outlives the burst', async t => {
  const h = harness()
  t.after(() => h.broker.closeTransport())
  const barrier = h.broker.barrier()
  const leaseToken = barrier.openLease({ origin: ORIGIN, workerId: 'prove-worker' })
  const lease: BrokerQuiesceLease = { leaseToken, workerId: 'prove-worker' }
  const held = await barrier.enterHop({
    origin: ORIGIN,
    leaseToken,
    workerId: 'prove-worker',
    signal: null,
    mode: 'EXCLUSIVE_PROVE',
    mutating: true,
  })

  const burst = await h.broker.executeRaceBurst(
    [raceReq('/race/c', lease), raceReq('/race/d', lease)],
    grant(),
    AbortSignal.timeout(2_000),
  )
  assert.equal(burst.results.length, 2, 'the caller-held burst never waits on its own hold')
  for (const hopLease of h.broker.hopLeases) assert.equal(hopLease?.leaseToken, leaseToken)
  assert.match(
    h.events.find(e => e.kind === 'broker.quiesce.race_exclusive_grants')?.reason ?? '',
    /caller lease/,
  )
  const snapshot = barrier.snapshotLease(leaseToken)
  assert.equal(snapshot.holdsExclusive, true, 'the caller window stays exclusive after the burst')
  assert.ok(snapshot.counters.reentrant_hits >= 2)

  const sibling = h.ws()
  await tick()
  assert.equal(h.wire.includes('ws'), false, 'a lease-less WS waits out the caller exclusive hold')
  held.release()
  barrier.releaseLease(leaseToken)
  assert.equal((await sibling).upgradeStatus, 101)
})

test('SE-07: an unknown or conflicting caller lease fails closed before any byte leaves', async t => {
  const h = harness()
  t.after(() => h.broker.closeTransport())
  const bogus: BrokerQuiesceLease = { leaseToken: 'oqb_forged', workerId: 'prove-worker' }
  await assert.rejects(
    h.broker.executeRaceBurst(
      [raceReq('/race/e', bogus), raceReq('/race/f', bogus)],
      grant(),
      AbortSignal.timeout(2_000),
    ),
    (err: unknown) => err instanceof OriginQuiesceError && err.code === 'unknown_lease',
  )
  const other: BrokerQuiesceLease = { leaseToken: 'oqb_other', workerId: 'prove-worker' }
  await assert.rejects(
    h.broker.executeBatch(
      [raceReq('/b/3', bogus), raceReq('/b/4', other)],
      grant(),
      AbortSignal.timeout(2_000),
    ),
    BrokerDenied,
  )
  assert.deepEqual(h.wire, [])
  assert.equal(h.broker.isOriginExclusivelyHeld(ORIGIN), false)
})
