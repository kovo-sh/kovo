/**
 * Exact-secret redaction fails closed at its bounds: secrets longer than `MAX_EXACT_SECRET_CHARS` are redacted through
 * their full length (no plaintext tail), and a matcher that must drop distinct secrets past its count cap replaces the
 * whole text instead of passing unmatched secrets through.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  compileSecretMatcher,
  MAX_EXACT_SECRET_CHARS,
  type NamedSecret,
  redactExactValues,
} from '../src/server/redact.ts'

const OVERFLOW = '[redacted:secret_overflow]'

function longSecret(prefixSeed: string, tail: string): string {
  return `${prefixSeed}${'q'.repeat(MAX_EXACT_SECRET_CHARS)}${tail}`
}

describe('exact-secret length bound', () => {
  test('secret past the length bound is redacted through its tail', () => {
    const secret = longSecret('lenbound_a_', 'TAIL-must-not-leak-7731')
    assert.ok(secret.length > MAX_EXACT_SECRET_CHARS)
    const out = redactExactValues(`pre ${secret} post`, [
      { value: secret, placeholder: '[redacted:big]' },
    ])
    assert.equal(out, 'pre [redacted:big] post')
    assert.ok(!out.includes('TAIL-must-not-leak'))
  })

  test('secrets sharing the bounded prefix redact through the longest tail', () => {
    const short = longSecret('lenbound_b_', 'x1')
    const long = longSecret('lenbound_b_', 'x1-LONGER-TAIL-0420')
    const matcher = compileSecretMatcher([
      { value: short, placeholder: '[redacted:s]' },
      { value: long, placeholder: '[redacted:s]' },
    ])
    const out = matcher.redact(`a=${long};b=1`)
    assert.equal(out, 'a=[redacted:s];b=1')
  })

  test('cached matcher for a different tail length is never reused', () => {
    const prefix = 'lenbound_c_'
    const shortOut = compileSecretMatcher([
      { value: longSecret(prefix, 'zz'), placeholder: '[r]' },
    ]).redact(`${longSecret(prefix, 'zz')} keep`)
    assert.equal(shortOut, '[r] keep')
    const long = longSecret(prefix, 'zz-EXTRA-TAIL-5150')
    const longOut = compileSecretMatcher([{ value: long, placeholder: '[r]' }]).redact(
      `${long} keep`,
    )
    assert.equal(longOut, '[r] keep')
  })
})

describe('exact-secret count bound', () => {
  const secrets: NamedSecret[] = [
    { value: 'count_secret_alpha_01', placeholder: '[redacted:a]' },
    { value: 'count_secret_beta_02', placeholder: '[redacted:b]' },
    { value: 'count_secret_gamma_03', placeholder: '[redacted:c]' },
  ]

  test('distinct secret past the cap fails closed on the whole text', () => {
    const matcher = compileSecretMatcher(secrets, { maxSecrets: 2 })
    assert.equal(matcher.secretCount, 2)
    assert.equal(matcher.redact('leak=count_secret_gamma_03'), OVERFLOW)
    assert.equal(matcher.redact(''), '')
  })

  test('duplicates and too-short values past the cap do not trigger fail-closed', () => {
    const matcher = compileSecretMatcher(
      [secrets[0]!, secrets[1]!, secrets[0]!, { value: 'ab', placeholder: '[x]' }],
      { maxSecrets: 2 },
    )
    assert.equal(matcher.redact('k=count_secret_alpha_01 ok'), 'k=[redacted:a] ok')
  })

  test('within-cap and overflowing secret sets never share a cached matcher', () => {
    const within = compileSecretMatcher(secrets.slice(0, 2), { maxSecrets: 2 })
    assert.equal(within.redact('v=count_secret_beta_02'), 'v=[redacted:b]')
    const over = compileSecretMatcher([...secrets], { maxSecrets: 2 })
    assert.equal(over.redact('v=count_secret_beta_02'), OVERFLOW)
  })
})
