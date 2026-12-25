/**
 * Bracket keys the sender chose (`metadata[__proto__][customer]`, `metadata[constructor]`) are data in the Kovo
 * compatibility layer's fake Stripe, as in real Stripe: one request never writes onto `Object.prototype` or `Object`,
 * where every later request would read the field as a sent parameter. Driven through the real proxy and fixes.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { lab } from './helpers/stripe-lab.mjs'

const ENDPOINTS = '/v1/webhook_endpoints'
const ENDPOINT = {
  url: 'http://127.0.0.1:9/hooks',
  enabled_events: ['invoice.paid', 'charge.failed'],
}

test('stripe form keys: a nested __proto__ or constructor step is refused as metadata and leaks into no later request', async t => {
  t.after(() => {
    delete Object.prototype.limit
    delete Object.limit
  })
  const { api, ok } = await lab(t)
  await ok('POST', ENDPOINTS, ENDPOINT)
  for (const step of ['__proto__', 'constructor']) {
    // `JSON.parse` makes `__proto__` an own member, as in an app that forwards a user's JSON.
    const metadata = JSON.parse(`{"${step}":{"limit":"0"}}`)
    const [status, body] = await api('POST', ENDPOINTS, { ...ENDPOINT, metadata })
    assert.equal(Object.hasOwn(Object.prototype, 'limit'), false, `${step}: Object.prototype`)
    assert.equal(Object.hasOwn(Object, 'limit'), false, `${step}: Object`)
    assert.equal(status, 400, `${step}: ${JSON.stringify(body)}`)
    assert.equal(body.error.param, `metadata[${step}]`)
    assert.equal((await ok('GET', ENDPOINTS)).data.length, 2, 'an unsent limit stays unsent')
  }
})

test('stripe form keys: metadata named like Object members is kept, updated and removed like any other key', async t => {
  const { ok } = await lab(t)
  const sent = JSON.parse('{"__proto__":"a","constructor":"b","toString":"c","plan":"pro"}')
  const made = await ok('POST', ENDPOINTS, { ...ENDPOINT, metadata: sent })
  assert.deepEqual(Object.entries(made.metadata), Object.entries(sent))
  assert.deepEqual(
    made.enabled_events,
    ENDPOINT.enabled_events,
    'index keys still decode to a list',
  )
  const path = `${ENDPOINTS}/${made.id}`
  await ok('POST', path, {
    metadata: JSON.parse('{"__proto__":"z","constructor":"","plan":"max"}'),
  })
  assert.deepEqual(Object.entries((await ok('GET', path)).metadata), [
    ['__proto__', 'z'],
    ['toString', 'c'],
    ['plan', 'max'],
  ])
})
