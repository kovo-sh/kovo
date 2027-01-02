/**
 * Rung-1 (<5s) pins for the verify-plane soft-200 pre-filter and the recorded-body Flight decode:
 *  - `provenSoftDenial` reads a redirect only from the protocol codec (`decodeProtocolResponse` -> `auth_redirect`),
 *    never from a header-name list; the kernel's fact re-derivation stays the verdict.
 *  - `parseJsonSafe` frames header-less Flight bodies with the shared `readFlightRows` framer and, given the real wire
 *    headers + origin, decodes a `text/x-component` response once.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseJsonSafe } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'

const O = 'http://127.0.0.1'
test('parseJsonSafe: header-less Flight bodies are framed by readFlightRows; unframed lines stay undefined', () => {
  assert.deepEqual(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1","title":"t"}\n'), {
    id: 'doc_1',
    title: 't',
  })
  // A length-prefixed text row spans raw newlines: the framer consumes its exact bytes.
  assert.equal(parseJsonSafe('0:{"a":"$@1"}\n1:T6,ab\ncd\n2:{"x":1}\n'), 'ab\ncd\n')
  assert.equal(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1"}\nnot a row\n'), undefined)
  assert.equal(parseJsonSafe('plain text'), undefined)
})

test('parseJsonSafe: real wire headers decode a text/x-component response with its origin; JSON stays JSON', () => {
  const wire = { headers: { 'Content-Type': 'text/x-component' }, origin: O }
  assert.deepEqual(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1"}\n', wire), { id: 'doc_1' })
  assert.equal(
    parseJsonSafe('0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n', wire),
    undefined,
  )
  assert.deepEqual(parseJsonSafe('{"ok":true}', wire), { ok: true })
})
