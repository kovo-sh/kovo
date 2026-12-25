/**
 * Post-merge review pmr-a47a54dc4468 (R1 hollow wiring): broker wire custody (`rawResponseBodyBase64`,
 * `bodyTruncated`, `locationCount`, `headerTruncated`) had no production reader once stamped on a host exchange fact,
 * so the fact log must not store it. `live-wire-body` exports no host-fact custody projection either. A future reader
 * must land together with the field (and bind it into the signed host entry). < 5s, $0.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import * as brokerWireBody from '../src/server/boundary/transport/broker-wire-body.ts'
import * as liveWireBody from '../src/server/engine/live-wire-body.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'

const UNREAD_CUSTODY_KEYS = [
  'rawResponseBodyBase64',
  'bodyTruncated',
  'locationCount',
  'headerTruncated',
] as const

/** A ZIP-magic body followed by high-bit bytes: never valid UTF-8. */
const BINARY_B64 = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x80, 0x81, 0xfe, 0xff]).toString('base64')

function inputWithCustody(exchangeId: string): HostExchangeFactInput {
  const custody = {
    rawResponseBodyBase64: BINARY_B64,
    bodyTruncated: true,
    locationCount: 2,
    headerTruncated: true,
  }
  return {
    exchangeId,
    origin: 'http://app.test',
    method: 'GET',
    pathAndQuery: '/export',
    status: 200,
    rawResponseBody: 'body',
    ...custody,
  } as HostExchangeFactInput
}

describe('HostFactLog stores no unread broker wire custody', () => {
  it('drops custody scalars from the recorded fact', () => {
    const log = new HostFactLog()
    const fact = log.recordExchange(inputWithCustody('gx-custody-1'))
    for (const key of UNREAD_CUSTODY_KEYS) assert.equal(key in fact, false, key)
    assert.equal(fact.rawResponseBody, 'body')
    assert.equal(log.getExchange('gx-custody-1'), fact)
  })

  it('does not treat differing custody on a re-recorded id as content', () => {
    const log = new HostFactLog()
    const first = log.recordExchange(inputWithCustody('gx-custody-2'))
    const again = log.recordExchange({
      ...inputWithCustody('gx-custody-2'),
      rawResponseBodyBase64: 'x',
    } as HostExchangeFactInput)
    assert.equal(again, first)
  })

  it('live-wire-body / broker-wire-body export no host-fact custody projection', () => {
    assert.equal('wireCustodyOf' in liveWireBody, false)
    assert.equal('wireCustodyOf' in brokerWireBody, false)
  })
})
