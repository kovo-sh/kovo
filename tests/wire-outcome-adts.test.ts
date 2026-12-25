/** @kernel The rank-1 wire-outcome tagged unions: `writeAccepted` (write acknowledgement) and `authDenialOf` (denial basis). */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  authDenialOf,
  exchangeIsPostRedirectGet,
  foldOutcome,
  writeAccepted,
  type OutcomeExchange,
} from '../src/server/protocol/wire-outcome.ts'

const ORIGIN = 'https://app.example'
const post = (
  status: number,
  over: Partial<OutcomeExchange> = {},
  location?: string,
): OutcomeExchange => ({
  status,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/items',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: '{"name":"a"}',
  responseHeaders:
    location === undefined ? { 'content-type': 'application/json' } : { Location: location },
  ...over,
})
const graphql = (body: string): OutcomeExchange =>
  post(200, {
    pathAndQuery: '/graphql',
    requestBody: '{"query":"mutation { add { id } }"}',
    responseBody: body,
    responseJson: JSON.parse(body),
  })
const FORBIDDEN = '{"data":null,"errors":[{"message":"x","extensions":{"code":"FORBIDDEN"}}]}'

test('writeAccepted: a whole 2xx acknowledges; 202 / 207 / 208 / errors / envelope refusals never do', () => {
  for (const s of [200, 201, 204])
    assert.deepEqual(writeAccepted(post(s)), { kind: 'acknowledged' })
  for (const s of [202, 207, 208, 400, 401, 403, 404, 409, 500])
    assert.deepEqual(writeAccepted(post(s)), { kind: 'not_accepted' }, `status ${s}`)
  assert.deepEqual(writeAccepted(graphql(FORBIDDEN)), { kind: 'not_accepted' })
})

test('writeAccepted: only a same-origin non-sink, non-canonical 302 / 303 is a PRG', () => {
  for (const s of [302, 303]) {
    const prg = post(s, {}, '/items/42')
    assert.deepEqual(writeAccepted(prg), { kind: 'post_redirect_get' })
    assert.equal(exchangeIsPostRedirectGet(prg), true)
  }
  const rejected: readonly OutcomeExchange[] = [
    post(302, {}, '/login?next=/items/42'),
    post(302, {}, '/items/'),
    post(303, {}, 'https://other.example/items/42'),
    post(303, { origin: null }, '/items/42'),
    post(303),
    post(307, {}, '/items/42'),
  ]
  for (const ex of rejected) {
    assert.deepEqual(writeAccepted(ex), { kind: 'not_accepted' })
    assert.equal(exchangeIsPostRedirectGet(ex), false)
  }
})

test('authDenialOf names what a denial rests on', () => {
  const basis = (ex: OutcomeExchange): string => {
    const d = authDenialOf(foldOutcome(ex))
    return d.kind === 'denied' ? d.basis : d.kind
  }
  assert.equal(basis(post(401)), 'wire_status')
  assert.equal(basis(post(403)), 'wire_status')
  assert.equal(basis(post(302, {}, '/login')), 'auth_redirect')
  assert.equal(basis(graphql(FORBIDDEN)), 'envelope')
  for (const ex of [
    post(200),
    post(404),
    post(410),
    post(422),
    post(500),
    post(303, {}, '/items/42'),
  ])
    assert.equal(basis(ex), 'not_denied', `status ${ex.status}`)
})
