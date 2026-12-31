/**
 * Scratch-bound browser header planes (`har-scratch-sink.ts`): the HAR record and the request template carry the
 * branded `ScratchScrubbedHeaders` plane minted by the module's single redaction loop. Pins the plane's invariants
 * (lowercased names, credential-bearing names strictly `[redacted]`, exact scrub on every other value, frozen) and,
 * at compile time, that a raw header record is not assignable where the scrubbed plane is required.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  harScratchRecord,
  REDACTED_HEADER_VALUE,
  wireRequestTemplate,
  type HarScratchRecord,
  type ScratchScrubbedHeaders,
  type WireRequestTemplate,
} from '../src/server/boundary/browser/har-scratch-sink.ts'
import { wireFrameOperationOf } from '../src/server/boundary/browser/wire-frame-operation.ts'
import type { WireTapCapturedFrame } from '../src/server/boundary/browser/wire-tap.ts'

const NEEDLE = 'kovo-w6-needle-4b1d'
const scrub = (text: string): string => text.split(NEEDLE).join('[redacted:persona]')

const frame: WireTapCapturedFrame = {
  ...wireFrameOperationOf({
    origin: 'https://app.example',
    method: 'POST',
    url: 'https://app.example/api/items',
    headers: new Map([['content-type', 'application/json']]),
    body: '{"name":"widget"}',
  }),
  method: 'POST',
  url: 'https://app.example/api/items',
  origin: 'https://app.example',
  resourceType: 'fetch',
  persona: 'alice',
  requestHeaders: new Map([
    ['Content-Type', 'application/json'],
    ['Authorization', `Bearer ${NEEDLE}`],
    ['X-Team-Id', '42'],
    ['X-Echo', `prefix-${NEEDLE}`],
    ['__proto__', `prefix-${NEEDLE}`],
  ]),
  requestBody: '{"name":"widget"}',
  requestBodyTruncated: false,
  status: 201,
  mediaType: 'application/json',
  responseHeaders: new Map([
    ['Set-Cookie', `sid=${NEEDLE}`],
    ['Content-Type', 'application/json'],
  ]),
  responseBody: '{"id":7}',
  responseBodyTruncated: false,
  frameworkRpc: false,
  capturedAt: '2026-12-14T00:00:00.000Z',
}

/** Compile-time pin: a raw `Record<string, string>` never satisfies the scrubbed plane (the brand is unforgeable). */
type RawIsNotScrubbed = Record<string, string> extends ScratchScrubbedHeaders ? false : true
const rawIsNotScrubbed: RawIsNotScrubbed = true
/** Compile-time pin: every scratch-bound header field is the branded plane. */
type FieldsAreScrubbed = [
  HarScratchRecord['requestHeaders'],
  HarScratchRecord['responseHeaders'],
  WireRequestTemplate['requestHeaders'],
] extends [ScratchScrubbedHeaders, ScratchScrubbedHeaders, ScratchScrubbedHeaders]
  ? true
  : false
const fieldsAreScrubbed: FieldsAreScrubbed = true

function assertScrubbedPlane(headers: ScratchScrubbedHeaders, credentialName: string): void {
  assert.ok(Object.isFrozen(headers), 'the minted plane is frozen')
  for (const name of Object.keys(headers))
    assert.equal(name, name.toLowerCase(), 'names are lowercased')
  assert.equal(headers[credentialName], REDACTED_HEADER_VALUE)
  assert.ok(!JSON.stringify(headers).includes(NEEDLE), 'no credential needle survives in any value')
}

describe('ScratchScrubbedHeaders plane', () => {
  test('type pins hold', () => {
    assert.equal(rawIsNotScrubbed, true)
    assert.equal(fieldsAreScrubbed, true)
  })

  test('HAR record request + response headers are minted scrubbed planes', () => {
    const record = harScratchRecord(frame, scrub)
    assertScrubbedPlane(record.requestHeaders, 'authorization')
    assertScrubbedPlane(record.responseHeaders, 'set-cookie')
    assert.equal(
      record.requestHeaders['x-team-id'],
      '42',
      'non-credential tenant selectors survive',
    )
    assert.equal(record.requestHeaders['x-echo'], 'prefix-[redacted:persona]')
    assert.equal(Object.hasOwn(record.requestHeaders, '__proto__'), true)
    assert.equal(record.requestHeaders['__proto__'], 'prefix-[redacted:persona]')
    assert.equal(record.responseHeaders['content-type'], 'application/json')
  })

  test('request template headers are a minted scrubbed plane that still feeds the codec', () => {
    const template = wireRequestTemplate(frame, scrub)
    assertScrubbedPlane(template.requestHeaders, 'authorization')
    assert.equal(template.requestHeaders['x-team-id'], '42')
    assert.equal(template.requestHeaders['__proto__'], 'prefix-[redacted:persona]')
    assert.equal(template.requestBody?.mediaType, 'application/json')
  })

  test('the minted plane rejects mutation', () => {
    const { requestHeaders } = harScratchRecord(frame, scrub)
    assert.throws(() => {
      ;(requestHeaders as Record<string, string>)['authorization'] = NEEDLE
    }, TypeError)
  })
})
