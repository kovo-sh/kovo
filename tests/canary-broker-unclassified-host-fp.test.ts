import assert from 'node:assert/strict'
import test from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { isPrivateOrInternalHost } from '../src/server/boundary/transport/canary-broker-listeners.ts'
import '../src/server/storage/oob-relay.ts'

// A blind `internal_hit` confirms only on `externalIsPrivate === false`; an unclassified DNS name (a co-hosted relay
// alias on the target's bridge network) must never be reported as an attested public callback base.
test('unclassified non-IP hostnames are never attested public (FP pin)', () => {
  const unclassified = [
    'oob-relay',
    'mock-internal',
    'internal.local',
    'relay.lan',
    'oob-relay.default.svc.cluster.local',
    'oob.example.com',
    'OOB-RELAY.',
    '',
  ]
  for (const host of unclassified) {
    const cls = isPrivateOrInternalHost(host)
    assert.notEqual(cls, false, host)
    assert.equal(cls, null, host)
  }
})

test('non-public IP literal space stays unattested, never public', () => {
  for (const host of ['0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255', '::', 'ff02::1']) {
    assert.equal(isPrivateOrInternalHost(host), null, host)
  }
})

test('positive controls: public IP literals are false, private/internal hosts are true', () => {
  for (const host of ['93.184.216.34', '8.8.8.8', '198.18.0.5', '2606:4700::1111']) {
    assert.equal(isPrivateOrInternalHost(host), false, host)
  }
  for (const host of [
    '127.0.0.1',
    '10.0.0.5',
    '169.254.169.254',
    'localhost',
    'oob-relay.internal',
    '[::1]',
  ]) {
    assert.equal(isPrivateOrInternalHost(host), true, host)
  }
})

test('co-hosted relay alias as public base reports externalIsPrivate=null, so Tier B cannot attest', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  await broker.startListener({
    host: '127.0.0.1',
    port: 0,
    publicBaseUrl: 'http://oob-relay:8080/c/1',
    imds: { host: '127.0.0.1', port: 0 },
  })
  assert.deepEqual(broker.addressClass(), { externalIsPrivate: null, internalIsPrivate: true })
  assert.equal(broker.listenerInfo().externalIsPrivate, null)
  const minted = broker.issueInternalSentinel('run-unclassified', 'internal-probe')
  if (minted) assert.notEqual(minted.externalIsPrivate, false)
})

test('public IP literal base with a private internal listener stays attested disjoint (recall control)', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  await broker.startListener({
    host: '127.0.0.1',
    port: 0,
    publicBaseUrl: 'http://93.184.216.34:8080',
    imds: { host: '127.0.0.1', port: 0 },
  })
  assert.deepEqual(broker.addressClass(), { externalIsPrivate: false, internalIsPrivate: true })
})
