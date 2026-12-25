import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import { test } from 'node:test'
import {
  setCookieAttributes,
  setCookieLines,
  setCookiePairs,
} from '../src/server/core/http/html-wire-codec.ts'
import { observed, parseSetCookies } from '../src/server/boundary/transport/broker-helpers.ts'
import { sessionCookieEffect } from '../src/server/boundary/transport/persona-death-attribution.ts'

const FOLDED =
  'sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, theme=dark; Secure=1, csrf=t0k; SameSite = Lax'

test('setCookieLines never splits a folded Expires= date', () => {
  assert.deepEqual(setCookieLines(FOLDED), [
    'sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/',
    'theme=dark; Secure=1',
    'csrf=t0k; SameSite = Lax',
  ])
  assert.deepEqual(setCookieLines('a=1\nb=2\n\n'), ['a=1', 'b=2'])
  assert.deepEqual(setCookiePairs(FOLDED), [
    ['sid', 'abc'],
    ['theme', 'dark'],
    ['csrf', 't0k'],
  ])
})

test('setCookieAttributes case-folds names, trims OWS around =, keeps the last occurrence', () => {
  const cookie = setCookieAttributes(
    ' sid = v=1 ; SECURE=1; HttpOnly; SameSite = Strict; samesite=None ',
  )
  assert.ok(cookie)
  assert.equal(cookie.name, 'sid')
  assert.equal(cookie.value, 'v=1')
  assert.deepEqual(
    [...cookie.attributes],
    [
      ['secure', '1'],
      ['httponly', ''],
      ['samesite', 'None'],
    ],
  )
  assert.equal(setCookieAttributes('flag-only; Secure'), null)
  assert.equal(setCookieAttributes('=nameless'), null)
})

test('parseSetCookies: Secure=1 is Secure (RFC 6265 §5.2.5) and SameSite = Lax is lax', () => {
  assert.deepEqual(parseSetCookies({ 'set-cookie': [FOLDED, 'plain=1; HttpOnly; SameSite'] }), [
    { name: 'sid', secure: false, httpOnly: false, sameSite: null },
    { name: 'theme', secure: true, httpOnly: false, sameSite: null },
    { name: 'csrf', secure: false, httpOnly: false, sameSite: 'lax' },
    { name: 'plain', secure: false, httpOnly: true, sameSite: null },
  ])
  assert.deepEqual(parseSetCookies({}), [])
})

const observe = (headers: IncomingHttpHeaders) =>
  observed(
    requireCanonicalOrigin('https://app.example'),
    new URL('https://app.example/'),
    { status: 200, headers },
    'public response',
  )

test('serverDisclosure is the RFC 9110 product-version fact, not a vendor list', () => {
  const disclosure = (headers: IncomingHttpHeaders) => observe(headers).serverDisclosure
  assert.equal(disclosure({}), 'absent')
  assert.equal(disclosure({ server: 'nginx' }), 'generic')
  assert.equal(disclosure({ server: 'Apache (Unix)' }), 'generic')
  assert.equal(disclosure({ server: 'nginx/1.25' }), 'technology')
  assert.equal(disclosure({ server: 'edge/stable' }), 'technology')
  assert.equal(disclosure({ server: 'gateway 2' }), 'technology')
  assert.equal(disclosure({ server: 'a/' }), 'generic')
  assert.equal(disclosure({ 'x-powered-by': 'Express' }), 'technology')
})

test('mediaType reuses the preparedObservation media-type grammar', () => {
  assert.equal(observe({ 'content-type': 'Text/HTML; charset=utf-8' }).mediaType, 'text/html')
  assert.equal(
    observe({ 'content-type': 'application/vnd.api+json' }).mediaType,
    'application/vnd.api+json',
  )
  assert.equal(observe({ 'content-type': 'text html' }).mediaType, 'unknown')
  assert.equal(observe({}).mediaType, 'unknown')
})

test('sessionCookieEffect reads folded Set-Cookie lines through the shared codec', () => {
  const persona = { id: 'p_alice', handle: 'alice', authKind: 'cookie', secret: 'sid=old' } as never
  const wire = { sent: new Map([['sid', 'old']]), jarAdopts: false }
  const url = new URL('https://app.example/logout')
  const cleared = { 'Set-Cookie': 'x=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT, sid=; Path=/' }
  assert.equal(sessionCookieEffect(persona, url, cleared, wire), 'cleared')
  const untouched = { 'set-cookie': 'x=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT' }
  assert.equal(sessionCookieEffect(persona, url, untouched, wire), null)
})
