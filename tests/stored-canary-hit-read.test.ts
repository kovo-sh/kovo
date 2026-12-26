/**
 * A canary hit read back from its SQLite row (after a broker restart or a `hitsByToken` eviction) is the hit that was
 * recorded: receipts, digests, peer verdict and capture bounds included, so a cut echo scan is still `cut`. A row that
 * does not hold a complete hit reads as `legacy_lossy`: display fields only, no receipt, never a `whole` echo scan.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { readStoredCanaryHit } from '../src/server/boundary/transport/canary-broker-callback.ts'
import type { CanaryHit } from '../src/server/boundary/transport/canary-broker-types.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { CANARY_CALLBACK_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import '../src/server/storage/oob-relay.ts'
import { Store } from '../src/server/store.ts'
import { oobEchoFields } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'

const TOKEN = `kovo-canary-${'a'.repeat(32)}`
const HASH = 'b'.repeat(64)

/** A hit with every field set; `Required` makes a field added to `CanaryHit` fail here until it is covered. */
const FULL: Required<CanaryHit> = {
  protocol: 'https',
  token: TOKEN,
  method: 'POST',
  path: `/r/${TOKEN}`,
  query: '?a=1',
  queryType: 'A',
  dnsHost: `${TOKEN}.canary.example`,
  remoteIp: '127.0.0.1',
  userAgent: 'ua',
  headers: { 'x-note': 'n' },
  bodyPreview: 'preview',
  bodyBytes: 7,
  capture: {
    wireBytes: 7,
    retainedWireBytes: 7,
    wireTruncated: false,
    decode: { kind: 'decoded', encodings: ['gzip'], decodedBytes: 20 },
    clippedFields: ['body', 'user_agent'],
  },
  servedSecretEchoes: [{ token: TOKEN, plane: 'body', servedSecretSha256: HASH }],
  peerAttestation: { kind: 'attested', runId: 'r', containerId: 'c', connId: 'n' },
  watchedSecretEchoes: [{ secretKind: 'oidc_code', secretSha256: HASH, plane: 'query' }],
  evaluatedProducts: [{ plane: 'dns_qname', productSha256: HASH }],
  artifact: 'art',
  receiptKind: 'readback_served',
  responseBodyMode: 'secret_readback',
  responseSecretSha256: HASH,
  imdsCanaryTokenSha256: HASH,
  redirectSentinelTokenSha256: HASH,
  receivedAt: '2026-01-01T00:00:00.000Z',
  timestamp: 1_767_225_600_000,
}
const stored = (hit: unknown): unknown => JSON.parse(JSON.stringify(hit))

test('exact: every recorded field survives the JSON row, on each of the four protocols', () => {
  for (const protocol of ['http', 'https', 'dns', 'tcp'] as const) {
    const hit = { ...FULL, protocol }
    assert.deepEqual(readStoredCanaryHit(TOKEN, stored(hit)), { kind: 'exact', hit })
  }
  const { capture: _none, ...uncaptured } = FULL
  for (const protocol of ['dns', 'tcp'] as const)
    assert.equal(readStoredCanaryHit(TOKEN, stored({ ...uncaptured, protocol })).kind, 'exact')
})

test('exact: a DNS callback keeps the echoes its query name carried and its attested peer', () => {
  const { capture: _none, ...uncaptured } = FULL
  const hit: CanaryHit = {
    ...uncaptured,
    protocol: 'dns',
    servedSecretEchoes: [{ token: TOKEN, plane: 'dns_qname', servedSecretSha256: HASH }],
    watchedSecretEchoes: [{ secretKind: 'fs_sentinel', secretSha256: HASH, plane: 'dns_qname' }],
  }
  assert.deepEqual(readStoredCanaryHit(TOKEN, stored(hit)), { kind: 'exact', hit })
})

test('exact: each decode outcome round-trips and a refused decode stays cut', () => {
  const encodings = ['gzip']
  for (const [decode, echoScan] of [
    [{ kind: 'identity' }, 'whole'],
    [{ kind: 'ceiling_exceeded', encodings, ceilingBytes: 9 }, 'cut'],
    [{ kind: 'failed', encodings, code: 'Z_DATA_ERROR' }, 'cut'],
    [{ kind: 'unsupported', encodings: ['zz'] }, 'cut'],
  ] as const) {
    const hit = { ...FULL, capture: { ...FULL.capture, decode } }
    const read = readStoredCanaryHit(TOKEN, stored(hit))
    assert.deepEqual(read, { kind: 'exact', hit })
    assert.equal(oobEchoFields(read.hit).echoScan, echoScan, decode.kind)
  }
})

test('legacy_lossy: an incomplete row claims no custody, keeps its protocol and never reads as whole', () => {
  const { capture: _none, ...uncaptured } = FULL
  for (const [label, row] of [
    ['http(s) hit without capture bounds', uncaptured],
    ['unknown field', { ...FULL, later: 1 }],
    ['malformed capture', { ...FULL, capture: { wireBytes: 1 } }],
    ['another token', { ...FULL, token: `kovo-canary-${'c'.repeat(32)}` }],
  ] as const) {
    const read = readStoredCanaryHit(TOKEN, stored(row))
    assert.equal(read.kind, 'legacy_lossy', label)
    assert.equal(read.hit.token, TOKEN, label)
    assert.equal(read.hit.protocol, 'https', label)
    assert.equal(read.hit.receiptKind, undefined, label)
    assert.equal(read.hit.responseSecretSha256, undefined, label)
    assert.equal(oobEchoFields(read.hit).echoScan, 'cut', label)
  }
  for (const row of [null, 'text', [], {}])
    assert.equal(oobEchoFields(readStoredCanaryHit(TOKEN, row).hit).echoScan, 'cut')
})

test('a second broker over the same store reads the recorded receipt and cut bounds', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stored-canary-hit-'))
  const store = new Store(dir)
  const broker = new CanaryBroker({ storage: store })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.projectsRepo.createProject({
    requestId: randomUUID(),
    name: 'Stored canary hits',
    seeds: ['https://app.example.test'],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Benign canary verification.',
    sourceMode: 'public',
    capabilityTier: 1,
    ...{ budgetUsd: 1, budgetRequests: 0, maxRpsPerOrigin: 1, workerConcurrency: 1 },
    workerMaxTurns: 1,
  })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  const send = async (url: string, body: string) => {
    const res = await fetch(url, { method: 'POST', body, signal: AbortSignal.timeout(4_000) })
    await res.text()
  }
  const whole = broker.issueReadbackToken(runId, 'whole')
  const cut = broker.issueReadbackToken(runId, 'cut')
  await send(whole.httpUrl, 'ok')
  await send(cut.httpUrl, 'x'.repeat(CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes + 1))

  const restarted = new CanaryBroker({ storage: store })
  t.after(() => restarted.closeOob())
  for (const [token, echoScan] of [
    [whole.token, 'whole'],
    [cut.token, 'cut'],
  ] as const) {
    const recorded = broker.checkCanary(token, { runId }).hits
    const readBack = restarted.checkCanary(token, { runId }).hits
    assert.equal(readBack.length, 1)
    assert.deepEqual(readBack, stored(recorded))
    assert.equal(readBack[0]?.receiptKind, 'readback_served')
    assert.equal(oobEchoFields(readBack[0]!).echoScan, echoScan)
  }
})
