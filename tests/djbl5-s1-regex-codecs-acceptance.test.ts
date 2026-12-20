/**
 * DJ-BL5-S1 acceptance: wire codecs classify soft denials from structure (Flight digests, exact code-table tokens), never
 * from English prose, and the semantic-regex gate closes the laundering shapes that hid prose matchers.
 *
 *   - M1 / M2: an HTTP 500 Flight `E` row only names a denial through its `NEXT_HTTP_ERROR_FALLBACK;401|403` digest;
 *     message text (even a whole table code) never unlocks the 500 arm.
 *   - M3 / M4: a REST 2xx bare `{ message: <prose> }` stays `ok` with no denial reason; structured codes still deny.
 *   - M5: the gate flags escaped / single-letter-class regex words and `UPPER_SNAKE` code tables outside the allowlist,
 *     while the codec's exact wire grammar (`NEXT_ACTION_ID_RE`, the allowlisted code table) passes.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { scanSemanticSource } from '../scripts/check-no-semantic-regex.ts'
import * as authDenialCodes from '../src/server/core/http/auth-denial-codes.ts'
import * as nextFlight from '../src/server/core/http/next-flight.ts'
import { GENERIC_FAILURE_TOKEN_RE as WIRE_FAILURE_TOKEN_RE } from '../src/server/core/http/wire-failure-token.ts'
import * as multipart from '../src/server/protocol/codecs/multipart-envelope.ts'
import * as rest from '../src/server/protocol/codecs/rest.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ACTION_ID = 'a'.repeat(40)

const flight = (status: number, row: string, requestAction = true) =>
  nextFlight.classifyNextActionResponse({
    status,
    headers: { 'content-type': 'text/x-component' },
    ...(requestAction ? { requestHeaders: { 'next-action': ACTION_ID } } : {}),
    body: `0:{"a":"$@1"}\n1:${row}\n`,
  })

const rest200 = (json: unknown, isReadOperation = true) =>
  rest.decodeRestResponse(
    {
      status: 200,
      headers: { 'content-type': 'application/json' },
      json,
      bodyText: JSON.stringify(json),
    },
    { isReadOperation },
  )

describe('M1 / M2: Flight HTTP 500 denial needs a structural digest', () => {
  test('M1: a 500 `E` row carrying only message text is rsc_error, never rsc_auth_denial', () => {
    assert.equal(flight(500, 'E{"message":"Not authorized"}'), 'rsc_error')
    assert.equal(flight(500, 'E{"message":"Unauthorized"}'), 'rsc_error')
    assert.equal(flight(500, 'E{"message":"You must be logged in to continue"}'), 'rsc_error')
  })

  test('M2 clean twin: the 500 fallback digest stays rsc_auth_denial', () => {
    assert.equal(flight(500, 'E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}'), 'rsc_auth_denial')
    assert.equal(flight(500, 'E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}'), 'rsc_auth_denial')
    // Without the request `Next-Action` header the 500 arm never opens.
    assert.equal(flight(500, 'E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}', false), 'rsc_error')
  })

  test('a 2xx row reads a whole-string table code, never prose around it', () => {
    assert.equal(flight(200, 'E{"message":"Not authorized."}'), 'rsc_auth_denial')
    assert.equal(flight(200, '{"error":"permission denied"}'), 'rsc_auth_denial')
    assert.equal(flight(200, 'E{"message":"You must be logged in to continue"}'), 'rsc_error')
    // Prose in a failed envelope is still an error row (never success data), but no denial.
    assert.equal(flight(200, '{"ok":false,"message":"Please log in to continue"}'), 'rsc_error')
    assert.equal(flight(200, '"Internal Server Error"'), 'rsc_error')
    assert.equal(flight(200, '{"items":[1]}'), 'success')
  })
})

describe('M3 / M4: REST 2xx message prose mints no denial', () => {
  test('M3: bare 200 `{ message: <prose> }` mints no prose-derived denial; a read is never a clean ok', () => {
    for (const message of ['You must be logged in to continue', 'deleted']) {
      // R3-05 veto monotonicity: a prose-only read answer is an untyped `error`, never served data.
      const read = rest200({ message })
      assert.equal(read.outcome, 'error', message)
      assert.equal(read.denialReason, undefined, message)
      // A write's prose acknowledgement stays `ok` (its effect is proven by readback).
      const write = rest200({ message }, false)
      assert.equal(write.outcome, 'ok', message)
      assert.equal(write.denialReason, undefined, message)
    }
    assert.equal(rest.classifyErrorText('You must be logged in to continue'), null)
  })

  test('M4 clean twin: structured denial codes still deny with their code reason', () => {
    const coded = rest200({ error: { code: 'FORBIDDEN' } })
    assert.equal(coded.outcome, 'denied')
    assert.equal(coded.denialReason, 'FORBIDDEN')
    // A numeric HTTP-status `code` slot is structural: `denied` with its status reason.
    const status = rest200({ code: 403, message: 'denied' })
    assert.equal(status.outcome, 'denied')
    assert.equal(status.denialReason, 'code_403')
    // A non-status app error code with a message is opaque: `error`, never a denial.
    assert.equal(
      rest.decodeErrorEnvelope({ code: 40001, message: 'denied' }, 'envelope').kind,
      'opaque_error',
    )
    // A whole-message table code is a denial reason the 401 / 403 partition reads back.
    const message = rest200({ error: true, message: 'Session expired' })
    assert.equal(message.denialReason, 'message:SESSION_EXPIRED')
    assert.equal(rest.denialKindOfReason(message.denialReason), 'unauthenticated')
  })
})

describe('split modules keep one table, one token grammar, one multipart decoder', () => {
  test('re-exports are the same bindings (no second copy)', () => {
    assert.equal(nextFlight.AUTH_DENIAL_CODE_KINDS, authDenialCodes.AUTH_DENIAL_CODE_KINDS)
    assert.equal(rest.GENERIC_FAILURE_TOKEN_RE, WIRE_FAILURE_TOKEN_RE)
    assert.equal(rest.decodeMultipartEnvelope, multipart.decodeMultipartEnvelope)
    assert.equal(rest.multipartBoundaryOf, multipart.multipartBoundaryOf)
  })

  test('the code lookup is whole-string: prose carrying a code word is no code', () => {
    assert.equal(authDenialCodes.authDenialCodeKindOf('Not authorized.'), 'forbidden')
    assert.equal(authDenialCodes.authDenialCodeKindOf('sessionExpired'), 'unauthenticated')
    assert.equal(authDenialCodes.authDenialCodeKindOf('Forbidden: session expired'), null)
    assert.equal(authDenialCodes.authDenialCodeKindOf('You are not authorized'), null)
  })

  test('the multipart decoder still round-trips a header-declared form', () => {
    const body = '--b1\r\nContent-Disposition: form-data; name="x"\r\n\r\n1\r\n--b1--\r\n'
    const env = multipart.decodeMultipartEnvelope('multipart/form-data; boundary=b1', body)
    assert.equal(env?.boundarySource, 'header')
    assert.deepEqual(
      env?.parts.map(p => [p.name, p.rawBody]),
      [['x', '1']],
    )
  })
})

describe('M5: semantic-regex gate closes laundering shapes', () => {
  const hits = (source: string, rel = 'core/http/new-matcher.ts') =>
    scanSemanticSource(source, { rel }).hits.map(h => h.invariant)

  test('single-letter classes and \\x / \\u escapes no longer split a semantic word', () => {
    assert.deepEqual(hits('export const R = /unauthori[z]ed|forbidd[e]n/\n'), ['NO-SEMANTIC-REGEX'])
    assert.deepEqual(hits('export const R = /forbidd\\x65n|unauthori\\u007aed/\n'), [
      'NO-SEMANTIC-REGEX',
    ])
  })

  test('an UPPER_SNAKE code table outside the allowlist is a word-list matcher', () => {
    const table =
      'export const T = Object.freeze({ UNAUTHORIZED: 1, FORBIDDEN: 2, PERMISSION_DENIED: 3, SESSION_EXPIRED: 4 })\n'
    assert.deepEqual(hits(table), ['NO-SEMANTIC-WORDLIST-MATCHER'])
  })

  test('clean twin: the shipped codec grammar and allowlisted code table pass', () => {
    assert.deepEqual(
      hits('export const NEXT_ACTION_ID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{2})?$/i\n'),
      [],
    )
    for (const rel of ['core/http/auth-denial-codes.ts', 'core/http/wire-failure-token.ts']) {
      const source = readFileSync(resolve(ROOT, 'src/server', rel), 'utf8')
      assert.deepEqual(scanSemanticSource(source, { rel }).hits, [], rel)
    }
  })
})
