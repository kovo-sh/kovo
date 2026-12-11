/**
 * M1/M3 wire custody downstream of `LiveEgress` (council c54 Seam Edge E2 upstream half, < 5s, $0): a clean non-UTF-8
 * body's canonical `rawResponseBodyBase64`, `bodyTruncated`, raw `locationCount` and `headerTruncated` survive
 * `HostFactLog.recordExchange` and the seam's `RuntimeHttpResponse` projection byte-exact; UTF-8 responses carry no
 * base64; an illegal custody shape (non-canonical / UTF-8 base64, negative count) fails closed before recording.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { EngineHttpResponse } from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { wireCustodyOf } from '../src/server/engine/live-wire-body.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://app.test'
/** A ZIP-magic body followed by every high-bit byte: never valid UTF-8. */
const BINARY = Buffer.concat([
  Buffer.from([0x50, 0x4b, 0x03, 0x04]),
  Buffer.from(Array.from({ length: 128 }, (_, i) => 0x80 + i)),
])
const BINARY_B64 = BINARY.toString('base64')

const binaryResponse: EngineHttpResponse = {
  status: 200,
  exchangeId: 'gx-bin-1',
  headers: { 'content-type': 'application/zip', location: '/a' },
  bodyText: BINARY.toString('latin1'),
  bodyTruncated: false,
  rawResponseBodyBase64: BINARY_B64,
  locationCount: 2,
  headerTruncated: true,
}

const textResponse: EngineHttpResponse = {
  status: 200,
  exchangeId: 'gx-txt-1',
  headers: { 'content-type': 'application/json' },
  bodyText: '{"name":"café"}',
  bodyTruncated: true,
  headerTruncated: false,
}

function factInput(exchangeId: string, custody: ReturnType<typeof wireCustodyOf>) {
  return {
    exchangeId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/export',
    status: 200,
    rawResponseBody: 'body',
    ...custody,
  }
}

function seamState(res: EngineHttpResponse): SeamBridgeState {
  const counters = new Map<string, number>()
  return {
    runId: 'run-binary-custody',
    seam: { v9Transport: async () => res } as unknown as V9Option7ExecutionSeam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
}

describe('HostFactLog wire custody', () => {
  it('records clean-binary base64, body cut, raw Location count and header clip verbatim', () => {
    const log = new HostFactLog()
    const fact = log.recordExchange(factInput('gx-bin-1', wireCustodyOf(binaryResponse)))
    assert.equal(fact.rawResponseBodyBase64, BINARY_B64)
    assert.deepEqual(Buffer.from(fact.rawResponseBodyBase64!, 'base64'), BINARY)
    assert.equal(fact.bodyTruncated, false)
    assert.equal(fact.locationCount, 2)
    assert.equal(fact.headerTruncated, true)
    assert.equal(log.getExchange('gx-bin-1'), fact)
  })

  it('keeps rawResponseBodyBase64 absent on a UTF-8 response', () => {
    const fact = new HostFactLog().recordExchange(
      factInput('gx-txt-1', wireCustodyOf(textResponse)),
    )
    assert.equal(fact.rawResponseBodyBase64, undefined)
    assert.equal('rawResponseBodyBase64' in fact, false)
    assert.equal('locationCount' in fact, false)
    assert.equal(fact.bodyTruncated, true)
    assert.equal(fact.headerTruncated, false)
  })

  it('fails closed on illegal custody shapes before recording', () => {
    const log = new HostFactLog()
    const utf8B64 = Buffer.from('plain text', 'utf8').toString('base64')
    for (const bad of [
      { rawResponseBodyBase64: utf8B64 },
      { rawResponseBodyBase64: `${BINARY_B64}\n` },
      { locationCount: -1 },
      { locationCount: 1.5 },
    ]) {
      assert.throws(() => log.recordExchange(factInput('gx-bad-1', bad)), TypeError)
    }
    assert.equal(log.getExchange('gx-bad-1'), undefined)
  })

  it('treats a re-record with different binary bytes as an exchange id collision', () => {
    const log = new HostFactLog()
    log.recordExchange(factInput('gx-bin-2', wireCustodyOf(binaryResponse)))
    const other = Buffer.from([0xff, 0xfe, 0x00, 0x81]).toString('base64')
    assert.throws(
      () => log.recordExchange(factInput('gx-bin-2', { rawResponseBodyBase64: other })),
      /rawResponseBodyBase64/,
    )
  })
})

describe('seam RuntimeHttpResponse wire custody', () => {
  it('projects binary custody onto the runtime response for explore and prove sends', async () => {
    const { send, proveSend } = createSeamSend(seamState(binaryResponse), new Set(), () => {})
    const req = { method: 'GET', url: `${ORIGIN}/export` }
    for (const res of [
      await send('anonymous', req),
      await proveSend('anonymous', req, AbortSignal.timeout(2_000)),
    ]) {
      assert.equal(res.rawResponseBodyBase64, BINARY_B64)
      assert.equal(res.bodyTruncated, false)
      assert.equal(res.locationCount, 2)
      assert.equal(res.headerTruncated, true)
    }
  })

  it('leaves rawResponseBodyBase64 absent on a UTF-8 runtime response', async () => {
    const { send } = createSeamSend(seamState(textResponse), new Set(), () => {})
    const res = await send('anonymous', { method: 'GET', url: `${ORIGIN}/items` })
    assert.equal('rawResponseBodyBase64' in res, false)
    assert.equal('locationCount' in res, false)
    assert.equal(res.bodyTruncated, true)
    assert.equal(res.headerTruncated, false)
    assert.equal(res.body, '{"name":"café"}')
  })
})
