import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { collectExchangeSecretMatches } from '../src/server/boundary/transport/broker.ts'
import {
  redact,
  redactJsonValue,
  redactZdrJsonValue,
  scanSecrets,
  sha256Prefix,
} from '../src/server/redact.ts'
import { redactExportJson } from '../src/server/core/redact/redact-export.ts'

const NAMED = 'zdr-named-canary-77'
const LUHN_PAN = 4532015112830366

describe('ZDR JSON redaction never leaks through keys or numeric literals', () => {
  test('object keys are scrubbed for PII, credentials, and registered secrets', () => {
    const out = redactZdrJsonValue(
      {
        'alice@example.com': { role: 'owner' },
        [NAMED]: 'v',
        nested: { 'Bearer sk_live_keyAsSecretValue4242': 1 },
      },
      { secrets: [{ value: NAMED, placeholder: '[S]' }] },
    )
    const serialized = JSON.stringify(out)
    assert.equal(serialized.includes('alice@example.com'), false)
    assert.equal(serialized.includes(NAMED), false)
    assert.equal(serialized.includes('keyAsSecretValue4242'), false)
    assert.ok(Object.keys(out).includes('[pii:email]'))
    assert.ok(Object.keys(out).includes('[S]'))
  })

  test('object keys under a credential-named or PII-named parent are scrubbed at every depth', () => {
    const email = 'alice@example.com'
    const secrets = [{ value: NAMED, placeholder: '[S]' }]
    const byKey = { [NAMED]: { scopes: ['read'] }, [email]: [{ [NAMED]: true, [email]: 1 }] }
    for (const parent of ['credentials', 'token', 'email']) {
      const value = { [parent]: byKey }
      const secretOnly = [
        redactJsonValue(value, secrets),
        redactExportJson(value, { zdr: false, secrets }, null),
      ]
      const zdr = [
        redactZdrJsonValue(value, { secrets }),
        redactExportJson(value, { zdr: true, secrets }, null),
      ]
      for (const out of [...secretOnly, ...zdr])
        assert.equal(JSON.stringify(out).includes(NAMED), false, parent)
      // Plain email addresses are personal data, which only the ZDR passes hide.
      for (const out of zdr) {
        assert.equal(JSON.stringify(out).includes(email), false, parent)
        assert.deepEqual(out, {
          [parent]: {
            '[S]': { scopes: ['[redacted]'] },
            '[pii:email]': [{ '[S]': true, '[pii:email]': '[redacted]' }],
          },
        })
      }
    }
  })

  test('numeric literals carrying a card, a registered secret, or a credential-key value are scrubbed', () => {
    const out = redactZdrJsonValue(
      {
        amount: 7,
        ref: LUHN_PAN,
        pin: 98765432,
        password: 123456,
        ssn: [123456789],
        enabled: true,
      },
      { secrets: [{ value: '98765432', placeholder: '[PIN]' }] },
    ) as Record<string, unknown>
    assert.equal(out.amount, 7)
    assert.equal(out.enabled, true)
    assert.equal(out.ref, '[pii:card]')
    assert.equal(out.pin, '[PIN]')
    assert.equal(out.password, '[redacted]')
    assert.deepEqual(out.ssn, ['[redacted]'])
  })

  test('secret-only JSON redaction also scrubs numeric credential-key values but keeps plain numbers', () => {
    const out = redactJsonValue({ password: 123456, maxTokens: 4096, session: { otp: 424242 } })
    assert.deepEqual(out, { password: '[redacted]', maxTokens: 4096, session: { otp: 424242 } })
  })
})

describe('capability-tag masking keeps one rendering path', () => {
  test('opaque handles survive while sibling credentials in the same text still redact', () => {
    assert.equal(
      redact('{"password":"cap:cap3","token":"realsecret12345"}'),
      '{"password":"cap:cap3","token":"[redacted]"}',
    )
    assert.equal(redact('x-api-key: cap:cap9'), 'x-api-key: cap:cap9')
    assert.equal(redact('api_key=supersecret999 next'), '[redacted] next')
  })
})

describe('secret scan attributes credential-key JSON leaves in one walk', () => {
  test('credential-key and caller-attested key leaves land at their exact path without duplicates', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ6ZHIifQ.c2lnbmF0dXJlLXZhbHVlLTEyMw'
    const body = JSON.stringify({
      a: { apiToken: 'leaf-token-value-0001', note: 'plain text' },
      session_token: jwt,
      mac_key: 'mac-key-value-0002',
    })
    const plain = scanSecrets(body)
    const token = plain.find(m => m.sha256Prefix === sha256Prefix('leaf-token-value-0001'))
    assert.equal(token?.kind, 'key_value')
    assert.equal(token?.fieldPath, 'body.a.apiToken')
    assert.deepEqual(
      plain.filter(m => m.sha256Prefix === sha256Prefix(jwt)).map(m => m.kind),
      ['jwt'],
    )
    assert.equal(
      plain.some(m => m.sha256Prefix === sha256Prefix('mac-key-value-0002')),
      false,
    )

    const attested = scanSecrets(body, { secretLeafKey: key => key === 'mac_key' })
    const mac = attested.find(m => m.sha256Prefix === sha256Prefix('mac-key-value-0002'))
    assert.equal(mac?.fieldPath, 'body.mac_key')
    assert.equal(JSON.stringify(attested).includes('leaf-token-value-0001'), false)
  })

  test('broker exchange matches keep nested signing-key paths after the second walk is gone', () => {
    const matches = collectExchangeSecretMatches(
      JSON.stringify({
        hooks: [{ hmac_secret_value: 'hmac-leaf-secret-0003', hmacUrl: 'https://x.invalid/h' }],
      }),
      {},
    )
    const hit = matches.find(m => m.sha256Prefix === sha256Prefix('hmac-leaf-secret-0003'))
    assert.equal(hit?.kind, 'key_value')
    assert.equal(hit?.fieldPath, 'body.hooks[0].hmac_secret_value')
    assert.equal(
      matches.some(m => (m.fieldPath ?? '').includes('hmacUrl')),
      false,
    )
    assert.equal(JSON.stringify(matches).includes('hmac-leaf-secret-0003'), false)
  })
})
