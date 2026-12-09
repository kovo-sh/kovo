/**
 * Session-bundle normalization: headers-only bundles are honored, credential values are never sliced, and an
 * over-budget / header-injecting bundle is rejected WHOLE against the registered credential ceilings
 * (`PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes` entries, `CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars` chars).
 * Pure helpers only (no browser launch).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  normalizeSeedBundle,
  personaSessionBundle,
} from '../src/server/boundary/browser/scoped-browser-session-bundle.ts'
import {
  CREDENTIAL_PROVENANCE_BUDGET,
  PERSONA_TOKEN_DISCOVERY_BUDGET,
} from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'

const MAX_CHARS = CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars
const MAX_ENTRIES = PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes

function cookie(name: string, value: string) {
  return { name, value, domain: 'app.fixture.test', path: '/' }
}

function rejected(reason: string) {
  return (err: unknown) => {
    assert.ok(err instanceof Error)
    assert.equal(err.name, 'SessionBundleRejectedError')
    assert.equal((err as Error & { reason: string }).reason, reason)
    return true
  }
}

describe('normalizeSeedBundle shape', () => {
  test('headers-only bundle is a valid bundle', () => {
    const bundle = normalizeSeedBundle({
      headers: { Authorization: 'Bearer abc', 'X-Tenant': 't1' },
    })
    assert.deepEqual(bundle, { headers: { Authorization: 'Bearer abc', 'X-Tenant': 't1' } })
  })

  test('empty or non-object material yields no bundle', () => {
    assert.equal(normalizeSeedBundle({}), null)
    assert.equal(normalizeSeedBundle(null), null)
    assert.equal(normalizeSeedBundle(['cookies']), null)
    assert.equal(normalizeSeedBundle({ headers: {} }), null)
  })

  test('long credential values below the budget are kept verbatim (never sliced)', () => {
    const longValue = 'v'.repeat(20_000)
    const longHeader = 'h'.repeat(10_000)
    const bundle = normalizeSeedBundle({
      cookies: [cookie('sid', longValue)],
      headers: { Authorization: longHeader },
      localStorage: { token: longValue },
    })
    assert.equal(bundle?.cookies?.[0]?.value, longValue)
    assert.equal(bundle?.headers?.Authorization, longHeader)
    assert.equal(bundle?.localStorage?.token, longValue)
  })

  test('more than the former per-list slice counts is applied in full', () => {
    const cookies = Array.from({ length: 100 }, (_, i) => cookie(`c${i}`, `v${i}`))
    const headers = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`x-h${i}`, `v${i}`]))
    const bundle = normalizeSeedBundle({ cookies, headers })
    assert.equal(bundle?.cookies?.length, 100)
    assert.equal(Object.keys(bundle?.headers ?? {}).length, 50)
  })
})

describe('normalizeSeedBundle atomic budget rejection', () => {
  test('a bundle exactly at the char ceiling is accepted', () => {
    const name = 'sid'
    const fixed = name.length + 'app.fixture.test'.length + '/'.length
    const bundle = normalizeSeedBundle({ cookies: [cookie(name, 'x'.repeat(MAX_CHARS - fixed))] })
    assert.equal(bundle?.cookies?.[0]?.value.length, MAX_CHARS - fixed)
  })

  test('an oversized cookie value rejects the whole bundle without leaking the value', () => {
    const secret = `S3CRET-${'x'.repeat(MAX_CHARS)}`
    assert.throws(
      () =>
        normalizeSeedBundle({
          cookies: [cookie('sid', secret)],
          headers: { 'X-Tenant': 't1' },
        }),
      (err: unknown) => {
        rejected('char_budget_exceeded')(err)
        assert.ok(!(err as Error).message.includes('S3CRET'))
        assert.match((err as Error).message, /CREDENTIAL_PROVENANCE_BUDGET\.maxResponseBodyChars/)
        return true
      },
    )
  })

  test('headers pushing the bundle over the char ceiling reject even when cookies alone fit', () => {
    const half = Math.ceil(MAX_CHARS / 2)
    assert.throws(
      () =>
        normalizeSeedBundle({
          cookies: [cookie('sid', 'c'.repeat(half))],
          headers: { Authorization: 'h'.repeat(half) },
        }),
      rejected('char_budget_exceeded'),
    )
  })

  test('too many raw entries rejects the bundle', () => {
    const headers = Object.fromEntries(
      Array.from({ length: MAX_ENTRIES + 1 }, (_, i) => [`x-h${i}`, 'v']),
    )
    assert.throws(() => normalizeSeedBundle({ headers }), rejected('entry_budget_exceeded'))
  })

  test('entries are counted across cookies, storage and headers', () => {
    const cookies = Array.from({ length: MAX_ENTRIES }, (_, i) => cookie(`c${i}`, 'v'))
    assert.ok(normalizeSeedBundle({ cookies }))
    assert.throws(
      () => normalizeSeedBundle({ cookies, localStorage: { k: 'v' } }),
      rejected('entry_budget_exceeded'),
    )
  })

  test('a header carrying CR/LF rejects the bundle instead of silently dropping the header', () => {
    assert.throws(
      () =>
        normalizeSeedBundle({
          cookies: [cookie('sid', 'v')],
          headers: { 'X-Ok': 'fine', 'X-Bad': 'a\r\nInjected: 1' },
        }),
      rejected('header_control_chars'),
    )
  })

  test('legacy persona session material propagates the rejection', () => {
    const personas = new Map([
      ['alice', { sessionBundle: { headers: { Authorization: 'h'.repeat(MAX_CHARS + 1) } } }],
    ])
    const grant = { personas } as unknown as Grant
    assert.throws(() => personaSessionBundle(grant, 'alice'), rejected('char_budget_exceeded'))
  })
})
