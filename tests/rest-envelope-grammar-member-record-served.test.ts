/**
 * c60-dc4b0b2759 (Leak 8, REST envelope grammar): `carriesRecord` skipped every envelope-grammar member (`details`,
 * `detail`, ...), so a whole-`200` refusal envelope serving the record under `details` decoded as a clean `classified`
 * denial: the kernel's typed fold credited it as a refusal (`forbidden`) and the served-beside-refusal veto never read
 * it. A case-variant `Data` the exact-case member wins over (`{ data: null, Data: {..} }`) was dropped the same way.
 *
 * Fixed: a structured substantive value under any envelope-grammar member but the failure carriers (`error` /
 * `errors`) is a record whatever the envelope declares, and a dropped case-variant member still served what it holds,
 * so those envelopes are `mixed` (a refusal they may veto with, never credit). Scalar envelope metadata (`requestId`,
 * `retryAfter`) and bare / JSON:API / RFC 9457 refusals keep their `classified` denial (true positives kept).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  decodeErrorEnvelope,
  restEnvelopeServesRecord,
} from '../src/server/protocol/codecs/rest.ts'
import { foldOutcome } from '../src/server/kernel/support/typed-outcome.ts'

const RECORD = { id: 'doc_7f2', title: 'Payroll Q3', owner: 'usr_b' }
/** Pre-fix these decoded as a clean `classified` denial (refusal credit) although they serve `RECORD`. */
const SERVED: Readonly<Record<string, unknown>> = {
  'details record': { error: { code: 'FORBIDDEN' }, details: RECORD },
  'details list': { error: 'forbidden', details: [RECORD] },
  'details beside ok:false': { ok: false, error: 'forbidden', details: RECORD },
  'detail beside success:false': { success: false, error: 'forbidden', detail: { item: RECORD } },
  'dropped Data variant': { data: null, Data: RECORD, error: { code: 'FORBIDDEN' } },
}
/** Refusals carrying nothing but their failure and scalar metadata: still a classified denial. */
const REFUSED: Readonly<Record<string, unknown>> = {
  'bare error object': { error: { code: 'FORBIDDEN', message: 'no' }, requestId: 'r-1' },
  'ok:false with a scalar lockout': { ok: false, error: 'forbidden', retryAfter: 30 },
  'JSON:API errors document': {
    errors: [{ status: '403', code: 'FORBIDDEN', title: 'Forbidden' }],
  },
  'RFC 9457 problem': { type: 'about:blank', title: 'Forbidden', status: 403, detail: 'no access' },
}

const fold200 = (json: unknown) =>
  foldOutcome({
    status: 200,
    origin: 'http://127.0.0.1:4411',
    method: 'GET',
    pathAndQuery: '/api/docs/doc_7f2',
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
  })

describe('REST envelope grammar: a record under any member beside a refusal is served (@kernel)', () => {
  for (const [name, body] of Object.entries(SERVED)) {
    test(`${name}: mixed (veto-only refusal), never a refusal credit`, () => {
      const o = decodeErrorEnvelope(body, 'envelope')
      assert.equal(o.kind, 'mixed', JSON.stringify(o))
      assert.equal(restEnvelopeServesRecord(body), true)
      const f = fold200(body)
      assert.equal(f.kind, 'error', JSON.stringify(f))
      assert.equal('servedRefusal' in f && f.servedRefusal, 'forbidden')
    })
  }
  for (const [name, body] of Object.entries(REFUSED)) {
    test(`${name}: still a classified denial (true positive kept)`, () => {
      const o = decodeErrorEnvelope(body, 'envelope')
      assert.equal(o.kind, 'classified', JSON.stringify(o))
      assert.equal(restEnvelopeServesRecord(body), false)
      assert.equal(fold200(body).kind, 'forbidden')
    })
  }
  test('a WebSocket frame member keeps its classified reading (mixed is HTTP-body only)', () => {
    assert.equal(decodeErrorEnvelope(SERVED['details record'], 'frame').kind, 'classified')
  })
})
