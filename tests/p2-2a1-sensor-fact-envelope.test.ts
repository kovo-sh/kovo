import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  readSensorFactEnvelope,
  replayOnlyTrust,
  signSensorFactEnvelope,
  type HostOrderClock,
  type HostOrderStamp,
  type LabPhysicalSensorRecord,
  type OrderEpochId,
  type ReplayOnlyTrust,
  type SensorEnvelopeTrust,
  type SensorFactEnvelope,
  type SignedSensorFactEnvelope,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  LAB_PHYSICAL_SENSOR_KINDS,
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'

const KEY = 'p2-2a1-host-signing-key'
const BUDGET = 64 * 1024
const HOST = { kind: 'host_observer' } as const
const LOOPBACK = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const

/** Deterministic test clock: fixed epoch, strictly increasing ns. */
function fixedClock(epoch: string): HostOrderClock {
  const orderEpochId = epoch as OrderEpochId
  let ns = 1_000n
  return {
    orderEpochId,
    stamp: (): HostOrderStamp => ({ orderEpochId, monotonicNs: String((ns += 7n)) }),
  }
}

function journal(clock: HostOrderClock, budget = BUDGET): LabPhysicalSensorJournal {
  let now = 50_000
  return new LabPhysicalSensorJournal(budget, () => now++, clock)
}

const bytes = (text: string) => ({ kind: 'bytes', bytes: Buffer.from(text) }) as const
const webhook = (exchangeSeq: number) =>
  ({
    kind: 'webhook_delivery',
    exchangeSeq,
    method: 'POST',
    path: '/sink/hook',
    peer: LOOPBACK,
  }) as const

/** Re-sign a hand-edited envelope so only the reader's structural checks can reject it. */
function resigned(envelope: SensorFactEnvelope): SignedSensorFactEnvelope {
  return signSensorFactEnvelope(envelope, KEY)
}

test('digest-only envelope: sign -> JSON round trip -> host_signed read is byte-parity; tampering rejects', () => {
  const clock = fixedClock('epoch-a')
  const sensors = journal(clock)
  const secret = 's'.repeat(40)
  const digest = sensors.watchSecret(secret)
  sensors.record(webhook(1), bytes(`{"leak":"${secret}","note":"body-text-marker"}`))
  const signed = signSensorFactEnvelope(sensors.envelopeFor('webhook_delivery'), KEY)
  const wire = JSON.stringify(signed)
  assert.ok(!wire.includes(secret), 'raw secret never enters a signed envelope')
  assert.ok(!wire.includes('body-text-marker'), 'raw body text never enters a signed envelope')
  assert.ok(!wire.includes('"headers"') && !wire.includes('"bodyText"'))
  const replayed = JSON.parse(wire) as SignedSensorFactEnvelope
  const read = readSensorFactEnvelope(replayed, clock.orderEpochId, {
    kind: 'host_signed',
    signingKey: KEY,
  })
  assert.equal(read.kind, 'admitted')
  assert.deepEqual(read.kind === 'admitted' && read.envelope, signed.envelope)
  assert.deepEqual(signed.envelope.records[0]?.watchedSecretDigests, [digest])
  assert.equal(signed.envelope.records[0]?.content.kind, 'digest')

  const tampered = { ...replayed, envelope: { ...replayed.envelope, status: 'truncated' as const } }
  assert.deepEqual(
    readSensorFactEnvelope(tampered, clock.orderEpochId, { kind: 'host_signed', signingKey: KEY }),
    {
      kind: 'rejected',
      code: 'signature_mismatch',
    },
  )
  assert.deepEqual(
    readSensorFactEnvelope(replayed, clock.orderEpochId, {
      kind: 'host_signed',
      signingKey: 'other-key',
    }),
    { kind: 'rejected', code: 'signature_mismatch' },
  )
})

test('all four closed forward variants seal and read; malformed / unknown / atime-credited records fail closed', () => {
  const clock = fixedClock('epoch-v')
  const sensors = journal(clock)
  sensors.record(
    {
      kind: 'vfs_access',
      peer: HOST,
      entry: { kind: 'open_read', path: '/srv/a', witness: 'fs_event' },
    },
    { kind: 'absent' },
  )
  sensors.record(
    { kind: 'vfs_access', peer: HOST, entry: { kind: 'atime_only', path: '/srv/b' } },
    { kind: 'absent' },
  )
  sensors.record(
    {
      kind: 'db_wire_ast',
      peer: HOST,
      rawCommandCanaryDigests: ['c'.repeat(64)],
      requestCorrelationId: 'xch-1',
      normalizedAstSkeletonHash: 'd'.repeat(64),
      boundParamCount: 2,
    },
    bytes('wire-command'),
  )
  sensors.record(
    { kind: 'net_sinkhole', peer: HOST, transport: 'tcp', dstHost: 'sink.lab.test', dstPort: 443 },
    { kind: 'absent' },
  )
  sensors.record(
    {
      kind: 'host_exec_observer',
      peer: HOST,
      pathConfinement: 'escaped_allowed_roots',
      canaryDigest: 'e'.repeat(64),
    },
    { kind: 'absent' },
  )
  const reads = LAB_PHYSICAL_SENSOR_KINDS.map(kind =>
    readSensorFactEnvelope(
      signSensorFactEnvelope(sensors.envelopeFor(kind), KEY),
      clock.orderEpochId,
      {
        kind: 'host_signed',
        signingKey: KEY,
      },
    ),
  )
  assert.ok(reads.every(read => read.kind === 'admitted'))
  const admitted = reads
    .flatMap(read => (read.kind === 'admitted' ? read.envelope.records : []))
    .sort((a, b) => a.hostOrder - b.hostOrder)
  assert.deepEqual(
    admitted.map(r => r.kind),
    ['vfs_access', 'vfs_access', 'db_wire_ast', 'net_sinkhole', 'host_exec_observer'],
  )
  for (const r of admitted) assert.equal(r.orderEpochId, clock.orderEpochId)

  const base = sensors.envelopeFor('vfs_access')
  const withRecord = (patch: (r: LabPhysicalSensorRecord) => unknown): SignedSensorFactEnvelope =>
    resigned({
      ...base,
      records: base.records.map((r, i) => (i === 0 ? (patch(r) as LabPhysicalSensorRecord) : r)),
    })
  const trust: SensorEnvelopeTrust = { kind: 'host_signed', signingKey: KEY }
  const atimeCredited = withRecord(r => ({
    ...r,
    entry: { kind: 'open_read', path: '/srv/a', witness: 'atime' },
  }))
  const unknownKind = withRecord(r => ({ ...r, kind: 'gpu_side_channel' }))
  const db = sensors.envelopeFor('db_wire_ast')
  const badParams = resigned({
    ...db,
    records: db.records.map(r => ({ ...r, boundParamCount: -1 })),
  })
  const badNs = withRecord(r => ({ ...r, monotonicNs: '0012' }))
  for (const bad of [atimeCredited, unknownKind, badParams, badNs])
    assert.deepEqual(readSensorFactEnvelope(bad, clock.orderEpochId, trust), {
      kind: 'rejected',
      code: 'malformed_sensor_record',
    })
  const reordered = resigned({ ...base, records: [...base.records].reverse() })
  assert.deepEqual(readSensorFactEnvelope(reordered, clock.orderEpochId, trust), {
    kind: 'rejected',
    code: 'host_order_not_monotonic',
  })
})

test('one shared HostOrderClock orders fact-log exchanges and sensor records; epoch mismatch rejects', () => {
  const clock = fixedClock('epoch-shared')
  const log = new HostFactLog({ signingKey: KEY, orderClock: clock })
  const sensors = journal(clock)
  log.recordExchange({
    exchangeId: 'p2a1-x1',
    method: 'GET',
    origin: 'http://app.lab.test',
    pathAndQuery: '/',
    status: 200,
  })
  const rec = sensors.record(webhook(1), bytes('{}'))
  const stamp = log.getExchangeOrderStamp('p2a1-x1')
  assert.equal(stamp?.kind, 'stamped')
  const ns = stamp?.kind === 'stamped' ? BigInt(stamp.stamp.monotonicNs) : 0n
  assert.equal(stamp?.kind === 'stamped' && stamp.stamp.orderEpochId, clock.orderEpochId)
  assert.ok(
    rec !== null && BigInt(rec.monotonicNs) > ns,
    'sensor record orders after the earlier exchange',
  )
  assert.equal(log.getExchangeOrderStamp('p2a1-unknown'), undefined)

  assert.equal(
    log.admitSensorEnvelope(signSensorFactEnvelope(sensors.envelopeFor('webhook_delivery'), KEY))
      .kind,
    'admitted',
  )
  const foreign = journal(fixedClock('epoch-other'))
  foreign.record(webhook(1), bytes('{}'))
  assert.deepEqual(
    log.admitSensorEnvelope(signSensorFactEnvelope(foreign.envelopeFor('webhook_delivery'), KEY)),
    {
      kind: 'rejected',
      code: 'order_epoch_mismatch',
    },
  )

  // A record smuggled in under a foreign epoch, even inside an envelope stamped with the right one, rejects.
  const env = sensors.envelopeFor('webhook_delivery')
  const smuggled = resigned({
    ...env,
    records: env.records.map(r => ({ ...r, orderEpochId: 'epoch-other' as OrderEpochId })),
  })
  assert.deepEqual(log.admitSensorEnvelope(smuggled), {
    kind: 'rejected',
    code: 'order_epoch_mismatch',
  })

  const unclocked = new HostFactLog({ signingKey: KEY })
  unclocked.recordExchange({
    exchangeId: 'p2a1-x2',
    method: 'GET',
    origin: 'http://app.lab.test',
    pathAndQuery: '/',
    status: 200,
  })
  assert.deepEqual(unclocked.getExchangeOrderStamp('p2a1-x2'), {
    kind: 'unstamped',
    reason: 'no_order_clock_bound',
  })
  assert.deepEqual(
    unclocked.admitSensorEnvelope(
      signSensorFactEnvelope(sensors.envelopeFor('webhook_delivery'), KEY),
    ),
    {
      kind: 'rejected',
      code: 'no_order_clock_bound',
    },
  )
})

test('capture status is sticky truncated after a ring eviction and after a null oversize drop', () => {
  const evicting = journal(fixedClock('epoch-ring'), 1_200)
  const digest = evicting.watchSecret('w'.repeat(32))
  assert.equal(evicting.status('webhook_delivery'), 'complete')
  for (let i = 1; i <= 12 && evicting.telemetry().evictedEntries === 0; i++)
    evicting.record(webhook(i), bytes('{}'))
  assert.ok(evicting.telemetry().evictedEntries > 0)
  assert.equal(evicting.status('webhook_delivery'), 'truncated')
  assert.equal(evicting.envelopeFor('webhook_delivery').status, 'truncated')
  assert.deepEqual(evicting.silenceControl('webhook_delivery', digest), {
    kind: 'inconclusive',
    reason: 'truncated',
  })

  const dropping = journal(fixedClock('epoch-drop'), 600)
  const dropDigest = dropping.watchSecret('q'.repeat(32))
  const huge = { ...webhook(1), path: `/${'p'.repeat(2_000)}` }
  assert.equal(dropping.record(huge, bytes('{}')), null)
  assert.equal(dropping.status('webhook_delivery'), 'truncated')
  dropping.record(webhook(2), bytes('{}'))
  assert.equal(
    dropping.status('webhook_delivery'),
    'truncated',
    'a later successful record never clears truncation',
  )
  assert.deepEqual(dropping.silenceControl('webhook_delivery', dropDigest), {
    kind: 'inconclusive',
    reason: 'truncated',
  })
})

test('unread content fails a silence control closed; read content can be silent or observed', () => {
  const sensors = journal(fixedClock('epoch-unread'))
  const secret = 'u'.repeat(32)
  const digest = sensors.watchSecret(secret)
  sensors.record(webhook(1), bytes('{"plain":true}'))
  assert.deepEqual(sensors.silenceControl('webhook_delivery', digest), { kind: 'silent' })
  sensors.record(webhook(2), { kind: 'unread', reason: 'oversized' })
  assert.deepEqual(sensors.silenceControl('webhook_delivery', digest), {
    kind: 'inconclusive',
    reason: 'unread_content',
  })
  assert.deepEqual(sensors.silenceControl('smtp_delivery', digest), { kind: 'silent' })
  const hit = sensors.record(webhook(3), bytes(`token=${secret}`))
  assert.deepEqual(sensors.silenceControl('webhook_delivery', digest), {
    kind: 'observed',
    hostOrders: [hit?.hostOrder],
  })
})

test('ReplayOnlyTrust is branded: no null live key, no forged replay trust, keyless live logs reject', () => {
  const clock = fixedClock('epoch-trust')
  const sensors = journal(clock)
  sensors.record(webhook(1), bytes('{}'))
  const signed = signSensorFactEnvelope(sensors.envelopeFor('webhook_delivery'), KEY)

  // @ts-expect-error a live reader can never pass `signingKey: null`
  const nullKey: SensorEnvelopeTrust = { kind: 'host_signed', signingKey: null }
  // @ts-expect-error a structural look-alike lacks the replay-only brand
  const lookAlike: ReplayOnlyTrust = { kind: 'replay_only' }
  assert.deepEqual(readSensorFactEnvelope(signed, clock.orderEpochId, nullKey), {
    kind: 'rejected',
    code: 'missing_signing_key',
  })
  assert.deepEqual(
    readSensorFactEnvelope(signed, clock.orderEpochId, { kind: 'host_signed', signingKey: '' }),
    {
      kind: 'rejected',
      code: 'missing_signing_key',
    },
  )
  assert.deepEqual(readSensorFactEnvelope(signed, clock.orderEpochId, lookAlike), {
    kind: 'rejected',
    code: 'forged_replay_trust',
  })
  const replay = readSensorFactEnvelope(signed, clock.orderEpochId, replayOnlyTrust())
  assert.equal(replay.kind === 'admitted' && replay.trust, 'replay_only')
  assert.throws(() => signSensorFactEnvelope(signed.envelope, ''), /non-empty/)

  const liveKeyless = new HostFactLog({ orderClock: clock })
  assert.deepEqual(liveKeyless.admitSensorEnvelope(signed), {
    kind: 'rejected',
    code: 'unsigned_live_log',
  })
  const rebuilt = HostFactLog.fromTranscript({ entries: [] }, { orderClock: clock })
  const rebuiltRead = rebuilt.admitSensorEnvelope(signed)
  assert.equal(rebuiltRead.kind === 'admitted' && rebuiltRead.trust, 'replay_only')
})

test('processHostOrderClock is one shared, strictly increasing process clock', () => {
  const a = processHostOrderClock()
  assert.equal(processHostOrderClock(), a)
  const stamps = Array.from({ length: 64 }, () => a.stamp())
  for (let i = 1; i < stamps.length; i++) {
    assert.equal(stamps[i]?.orderEpochId, a.orderEpochId)
    assert.ok(BigInt(stamps[i]?.monotonicNs ?? '0') > BigInt(stamps[i - 1]?.monotonicNs ?? '0'))
  }
})
