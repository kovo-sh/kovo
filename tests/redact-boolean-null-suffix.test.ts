/**
 * Key-suffix redaction keeps entropy-free literal `true` / `false` / `null` values verbatim (target state booleans such
 * as `has_link_password: true`) while every string value under a secret-shaped key, known-token shape, and exact
 * secret still redacts unconditionally. Hermetic, <1s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { redact, redactExactValues, redactJsonValue } from '../src/server/redact.ts'

const LIVE_TOKEN = 'sk' + '-live-' + '1234567890abcdef'
/** Known credential-token shape (redacted with no key context); built by concatenation so scanners never see a literal. */
const KNOWN_SHAPE_TOKEN = 'sk' + '_live_' + 'Ab3dE5gH7jK9mN2pQ4sT6vW8'

describe('key-suffix redaction of literal booleans and null', () => {
  test('JSON text keeps true / false / null under secret-suffixed keys', () => {
    const body =
      '{"has_link_password":true,"password_set":false,"api_token":null,"requires_token": false}'
    assert.equal(redact(body), body)
  })

  test('unquoted key=value and object-literal forms keep true / false / null', () => {
    const query = 'requires_token=true&api_key=false&password=null;next'
    assert.equal(redact(query), query)
    const literal = "{has_link_password: true, 'session_id': null, password: 'p'}"
    assert.equal(redact(literal), "{has_link_password: true, 'session_id': null, [redacted]}")
  })

  test('string secret values still redact unconditionally', () => {
    const body = `{"link_password":"super-secret-value","api_token":"${LIVE_TOKEN}","password":"p"}`
    const out = redact(body)
    assert.equal(
      out,
      '{"link_password":"[redacted]","api_token":"[redacted]","password":"[redacted]"}',
    )
    assert.ok(!out.includes('super-secret-value') && !out.includes(LIVE_TOKEN))
  })

  test('quoted "true" / "null" strings and literal-prefixed values still redact (fail closed)', () => {
    assert.equal(
      redact('{"token":"true","password":"null"}'),
      '{"token":"[redacted]","password":"[redacted]"}',
    )
    for (const text of ['password=truely', 'token=nullsecret', '{"secret":falsehood}']) {
      const out = redact(text)
      assert.ok(out.includes('[redacted]'), `expected redaction for ${text}: ${out}`)
      assert.ok(!/truely|nullsecret|falsehood/.test(out), out)
    }
  })

  test('nested objects and arrays mix preserved literals with redacted string secrets', () => {
    const doc = {
      account: { has_link_password: true, password: 'hunter2-value', api_token: null },
      links: [
        { requires_token: false, token: LIVE_TOKEN },
        { password_hash: null, secret: 'nested-secret-value' },
      ],
    }
    const text = redact(JSON.stringify(doc))
    assert.match(text, /"has_link_password":true/)
    assert.match(text, /"api_token":null/)
    assert.match(text, /"requires_token":false/)
    assert.match(text, /"password_hash":null/)
    for (const leak of ['hunter2-value', LIVE_TOKEN, 'nested-secret-value'])
      assert.ok(!text.includes(leak), leak)
    assert.deepEqual(JSON.parse(text), {
      account: { has_link_password: true, password: '[redacted]', api_token: null },
      links: [
        { requires_token: false, token: '[redacted]' },
        { password_hash: null, secret: '[redacted]' },
      ],
    })

    const tree = redactJsonValue(doc) as typeof doc
    assert.equal(tree.account.has_link_password, true)
    assert.equal(tree.account.api_token, null)
    assert.equal(tree.links[0]!.requires_token, false)
    assert.ok(
      !JSON.stringify(tree).includes('hunter2-value') && !JSON.stringify(tree).includes(LIVE_TOKEN),
    )
  })

  test('known-token shapes and exact secrets stay unconditional beside preserved literals', () => {
    const out = redact(`{"has_link_password":true,"note":"${KNOWN_SHAPE_TOKEN}"}`)
    assert.equal(out, '{"has_link_password":true,"note":"[redacted]"}')
    const exact = redactExactValues('{"password_set":true,"note":"vault-value-42"}', [
      { value: 'vault-value-42', placeholder: '[secret:vault]' },
    ])
    assert.equal(exact, '{"password_set":true,"note":"[secret:vault]"}')
  })
})
