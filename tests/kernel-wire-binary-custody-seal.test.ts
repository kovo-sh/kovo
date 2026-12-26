/**
 * Binary response custody on the witnessed-exchange seal: `responseBodyBase64` / `responseBodyTruncated` are bound into
 * the host seal digest (tamper → `_not_sealed`), malformed custody fails closed, and custody-free exchanges keep the
 * exact legacy digest bytes.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const BYTES = Buffer.from([0x00, 0x7f, 0x80, 0x9a, 0xc3, 0xfe, 0xff, 0x50, 0x4b, 0x03, 0x04])
const B64 = BYTES.toString('base64')

const base = (o: Partial<WitnessedWireExchange> = {}): WitnessedWireExchange => ({
  hostWitness: createHostVerifiedExchangeWitness('bin-1'),
  seq: 3,
  origin: 'https://app.target.test',
  method: 'GET',
  path: '/files/export',
  status: 200,
  principal: 'alice',
  credentialFingerprint: 'fp-a',
  requestHeaders: { accept: '*/*' },
  responseHeaders: { 'content-type': ['application/octet-stream'] },
  responseBody: 'PK',
  ...o,
})

/** Strongest forgery: spread copy with fields rewritten / dropped that carries the original seal digest along. */
function forge(
  sealed: WitnessedWireExchange,
  set: Record<string, unknown>,
  drop: readonly string[] = [],
): WitnessedWireExchange {
  const forged: Record<PropertyKey, unknown> = { ...sealed, ...set }
  for (const k of drop) delete forged[k]
  for (const sym of Object.getOwnPropertySymbols(sealed))
    Object.defineProperty(forged, sym, Object.getOwnPropertyDescriptor(sealed, sym)!)
  return Object.freeze(forged) as unknown as WitnessedWireExchange
}

const sealedDigest = (e: WitnessedWireExchange): unknown => {
  const syms = Object.getOwnPropertySymbols(e)
  assert.equal(syms.length, 1)
  return (e as unknown as Record<symbol, unknown>)[syms[0]!]
}

describe('witnessed exchange binary custody seal', () => {
  it('round-trips high-byte binary custody and stays frozen primitive data', () => {
    const sealed = sealWitnessedWireExchange(
      base({ responseBodyBase64: B64, responseBodyTruncated: false }),
    )
    assert.equal(witnessedExchangeError(sealed, 'probe'), null)
    assert.ok(Object.isFrozen(sealed))
    assert.equal(typeof sealed.responseBodyBase64, 'string')
    assert.deepEqual([...Buffer.from(sealed.responseBodyBase64!, 'base64')], [...BYTES])
    assert.throws(() => {
      ;(sealed as { responseBodyTruncated?: boolean }).responseBodyTruncated = true
    }, TypeError)
    const prefixOnly = sealWitnessedWireExchange(
      base({ responseBodyBase64: B64, responseBodyTruncated: true }),
    )
    assert.equal(witnessedExchangeError(prefixOnly, 'probe'), null)
    assert.notEqual(sealedDigest(prefixOnly), sealedDigest(sealed))
  })

  it('rejects tampered, truncated, swapped, or stripped binary custody under a carried seal', () => {
    const sealed = sealWitnessedWireExchange(
      base({ responseBodyBase64: B64, responseBodyTruncated: false }),
    )
    const flipped = Buffer.from(BYTES)
    flipped[4] = flipped[4]! ^ 0x01
    const tampers: [string, WitnessedWireExchange][] = [
      ['byte flip', forge(sealed, { responseBodyBase64: flipped.toString('base64') })],
      [
        'byte truncation',
        forge(sealed, { responseBodyBase64: BYTES.subarray(0, 6).toString('base64') }),
      ],
      ['truncated flag flip', forge(sealed, { responseBodyTruncated: true })],
      [
        'custody moved to responseBody',
        forge(sealed, { responseBody: B64 }, ['responseBodyBase64']),
      ],
      ['custody stripped', forge(sealed, {}, ['responseBodyBase64', 'responseBodyTruncated'])],
      ['custody grafted', forge(sealWitnessedWireExchange(base()), { responseBodyBase64: B64 })],
    ]
    for (const [label, ex] of tampers)
      assert.match(
        witnessedExchangeError(ex, 'probe') ?? '',
        /^probe_(not_sealed|invalid_binary_custody)$/,
        label,
      )
    assert.equal(witnessedExchangeError(tampers[0]![1], 'probe'), 'probe_not_sealed')
    assert.equal(witnessedExchangeError(tampers[2]![1], 'probe'), 'probe_not_sealed')
    assert.equal(witnessedExchangeError(tampers[4]![1], 'probe'), 'probe_not_sealed')
  })

  it('fails closed on malformed custody even when host-sealed', () => {
    const malformed: [string, Record<string, unknown>, string][] = [
      [
        'junk base64 char',
        { responseBodyBase64: `${B64.slice(0, 4)}!${B64.slice(4)}` },
        'probe_invalid_binary_custody',
      ],
      [
        'unpadded base64',
        { responseBodyBase64: B64.replace(/=+$/, '') },
        'probe_invalid_binary_custody',
      ],
      ['non-string base64', { responseBodyBase64: 42 }, 'probe_invalid_binary_custody'],
      [
        'non-boolean flag',
        { responseBodyBase64: B64, responseBodyTruncated: 'false' },
        'probe_invalid_binary_custody',
      ],
      ['flag without bytes', { responseBodyTruncated: false }, 'probe_invalid_binary_custody'],
      // A prefix must never pose as the whole body: bytes without an explicit flag fail closed.
      ['bytes without flag', { responseBodyBase64: B64 }, 'probe_invalid_binary_custody'],
      ['live byte buffer', { responseBodyBase64: Uint8Array.from(BYTES) }, 'probe_not_sealed'],
    ]
    for (const [label, o, code] of malformed) {
      const sealed = sealWitnessedWireExchange(base(o as Partial<WitnessedWireExchange>))
      assert.equal(witnessedExchangeError(sealed, 'probe'), code, label)
    }
  })

  it('custody-free exchanges keep the exact legacy seal digest', () => {
    const ex = base({ requestBody: '{"q":1}' })
    const legacy = createHash('sha256')
      .update(
        JSON.stringify([
          ex.hostWitness.signedExchangeId,
          ex.hostWitness.verifiedBy,
          ex.seq,
          ex.origin,
          ex.method,
          ex.path,
          ex.status,
          ex.principal,
          ex.credentialFingerprint ?? null,
          ex.requestHeaders ?? null,
          ex.requestBody ?? null,
          ex.responseHeaders ?? null,
          ex.responseBody ?? null,
        ]),
      )
      .digest('hex')
    const sealed = sealWitnessedWireExchange(ex)
    assert.equal(sealedDigest(sealed), legacy)
    assert.equal(witnessedExchangeError(sealed, 'probe'), null)
    const explicitUndefined = sealWitnessedWireExchange(
      base({
        requestBody: '{"q":1}',
        responseBodyBase64: undefined,
        responseBodyTruncated: undefined,
      }),
    )
    assert.equal(sealedDigest(explicitUndefined), legacy)
  })
})
