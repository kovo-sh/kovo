/**
 * Header-plane ADTs for the transport guardrails: persona death attribution, session-end carrier judging, the CSRF
 * carrier hop and the admission request/decision header planes read the shared `HeaderBag` (`null` / `undefined` =
 * absent) instead of a raw `Record<string, string>`. The scanner pin keeps the burned primitive-debt shapes gone.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import {
  credentialDependentResponse,
  exchangeSessionCookieEffect,
  sessionCookieEffect,
  type WireSessionCookies,
} from '../src/server/boundary/transport/persona-death-attribution.ts'
import {
  mintedSessionEndCustody,
  sessionEndBodyOf,
  sessionEndCarriersAreOwn,
  type SessionEndCustody,
} from '../src/server/boundary/transport/session-end-carriers.ts'

const APP = 'https://app.guardrail.example'
const NO_WIRE: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const FOREIGN = 'foreign-custody-canary-7f3a9c'

test('persona death attribution treats an absent header bag as credential-dependent and cookie-untouched', () => {
  assert.equal(credentialDependentResponse(null), true)
  assert.equal(credentialDependentResponse(undefined), true)
  assert.equal(credentialDependentResponse({ 'Cache-Control': 'public, max-age=60' }), false)
  assert.equal(credentialDependentResponse({ 'cache-control': 'public', Vary: 'Cookie' }), true)
  assert.equal(sessionCookieEffect(undefined, new URL(`${APP}/me`), null, NO_WIRE), null)
  const exchange = { persona: undefined, origin: APP, pathAndQuery: '/me', wireCookies: NO_WIRE }
  assert.equal(exchangeSessionCookieEffect(exchange, undefined), null)
})

test('session-end body codec reads content headers case-insensitively; an absent bag is the JSON default', () => {
  assert.deepEqual(sessionEndBodyOf('{"a":1}', null, false), { kind: 'json', text: '{"a":1}' })
  assert.deepEqual(sessionEndBodyOf('', undefined, false), { kind: 'none' })
  const form = { 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' }
  assert.deepEqual(sessionEndBodyOf('a=1', form, false), { kind: 'form', text: 'a=1' })
  const gzip = { 'CONTENT-ENCODING': 'gzip' }
  assert.deepEqual(sessionEndBodyOf('a=1', gzip, false), { kind: 'opaque', text: 'a=1' })
  assert.deepEqual(sessionEndBodyOf('{"a":1}', null, true), { kind: 'opaque', text: '{"a":1}' })
})

test('minted session-end custody accepts an absent session bag and caller headers still face the foreign sweep', () => {
  const custody: SessionEndCustody = mintedSessionEndCustody({
    personaHandle: 'persona-a',
    sessionHeaders: null,
    hostCustody: [{ value: ` ${FOREIGN} `, placeholder: '[FOREIGN]' }],
  })
  assert.equal(custody.kind, 'isolated_minted')
  if (custody.kind !== 'isolated_minted') return
  assert.equal(custody.ownValues.size, 0)
  assert.equal(custody.ownHeaders.size, 0)
  assert.deepEqual(custody.foreignValues, [FOREIGN])
  const body = { kind: 'none' } as const
  assert.equal(
    sessionEndCarriersAreOwn({ pathAndQuery: '/logout', body, callerHeaders: null }, custody),
    true,
  )
  assert.equal(
    sessionEndCarriersAreOwn(
      { pathAndQuery: '/logout', body, callerHeaders: { 'X-Session-Target': FOREIGN } },
      custody,
    ),
    false,
    'a caller header carrying foreign host custody never passes as an own-session end',
  )
})

test('scanner pin: burned transport guardrail header records stay ADT-typed', () => {
  const burned: Record<string, readonly string[]> = {
    'src/server/boundary/transport/approval-judge.ts': ['Tier3ApprovalInput.headers'],
    'src/server/boundary/transport/broker-jar-csrf.ts': ['CsrfCarrierHop.callerHeaders'],
    'src/server/boundary/transport/persona-death-attribution.ts': [
      'credentialDependentResponse(headers)',
      'sessionCookieEffect(headers)',
      'exchangeSessionCookieEffect(headers)',
    ],
    'src/server/boundary/transport/request-admission-types.ts': [
      'AdmissionRequest.headers',
      'AdmissionRequest.normalizedHeaders',
      'AdmissionDecision.normalizedHeaders',
    ],
    'src/server/boundary/transport/session-end-carriers.ts': [
      'mintedSessionEndCustody(sessionHeaders)',
      'sessionEndBodyOf(headers)',
      'SessionEndRequest.callerHeaders',
    ],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = new Set(scanSource(rel, readFileSync(rel, 'utf8')).map(h => h.symbol))
    for (const symbol of symbols)
      assert.ok(!hits.has(symbol), `${rel}: ${symbol} regressed to a raw header record`)
  }
})
