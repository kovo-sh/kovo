/**
 * Blindspot audit #4 (P1-3, P1-4, P2-9, P2-10): exact-secret matcher never silently drops secrets past the default
 * 5,000 (scales up to the registered `maxRedactedSecretsPerRun` ceiling), the broker CSRF HTML scan stays linear on
 * hostile `<meta ` floods, placeholders require a closing `]`, and run-event `detail` is redacted before storage.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { isRedactionPlaceholder } from '../src/secret-redaction.ts'
import { extractCsrfFromBody } from '../src/server/boundary/transport/broker-exchange-stages.ts'
import {
  compileSecretMatcher,
  DEFAULT_MAX_EXACT_SECRETS,
  type NamedSecret,
} from '../src/server/redact.ts'
import { RUN_SAFETY_BUDGET_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'

function attr(tag: string, name: string): string | null {
  const m = new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, 'i').exec(tag)
  return m ? m[1]! : null
}

describe('exact-secret matcher capacity', () => {
  test('more than 5,500 secrets are all redacted (no silent overflow)', () => {
    const count = DEFAULT_MAX_EXACT_SECRETS + 600
    const secrets: NamedSecret[] = Array.from({ length: count }, (_, i) => ({
      value: `jar_cookie_${i}_qz8x`,
      placeholder: `[redacted:c${i}]`,
    }))
    const matcher = compileSecretMatcher(secrets)
    assert.equal(matcher.secretCount, count)
    const last = count - 1
    assert.equal(matcher.redact(`a=jar_cookie_${last}_qz8x`), `a=[redacted:c${last}]`)
  })

  test('scaling stops at the registered per-run redaction ceiling', () => {
    const ceiling = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxRedactedSecretsPerRun
    const secrets: NamedSecret[] = Array.from({ length: ceiling + 3 }, (_, i) => ({
      value: `ceil_${i}_secretvalue`,
      placeholder: '[redacted]',
    }))
    assert.equal(compileSecretMatcher(secrets).secretCount, ceiling)
  })
})

describe('broker CSRF HTML scan', () => {
  test("'<meta '.repeat(170000) finishes in under 5 ms", () => {
    const body = '<html>' + '<meta '.repeat(170_000)
    extractCsrfFromBody('text/html', body, attr)
    const start = performance.now()
    const out = extractCsrfFromBody('text/html', body, attr)
    const ms = performance.now() - start
    assert.equal(out, null)
    assert.ok(ms < 5, `hostile meta flood took ${ms.toFixed(2)} ms`)
  })

  test('meta and hidden-input CSRF tokens in the head are still harvested', () => {
    const meta = '<html><head><meta name="csrf-token" content="tok123"></head></html>'
    assert.deepEqual(extractCsrfFromBody('text/html', meta, attr), {
      value: 'tok123',
      sourceKind: 'meta',
      detectedName: 'csrf-token',
    })
    const input = '<form><input type="hidden" name="_xsrf_token" value="v42"></form>'
    assert.equal(extractCsrfFromBody('text/html', input, attr)?.value, 'v42')
  })
})

describe('redaction placeholder grammar', () => {
  test('requires a closing bracket', () => {
    assert.equal(isRedactionPlaceholder('[redacted]'), true)
    assert.equal(isRedactionPlaceholder('[persona:user_a:secret]'), true)
    assert.equal(isRedactionPlaceholder('[sk_live_abc123secret'), false)
  })
})

describe('run-event detail redaction', () => {
  const dir = mkdtempSync(join(tmpdir(), 'redact-run-events-'))
  const store = new Store(dir)
  after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  test('raw error detail never stores credential values', () => {
    const secret = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlX3ZhbHVl'
    const row = store.event(null, 'run.error', 'provider failed', {
      error: `upstream 401 with Authorization: ${secret}`,
      password: 'hunter2-plaintext',
    })
    const serialized = JSON.stringify(row.detail)
    assert.ok(!serialized.includes('hunter2-plaintext'), serialized)
    assert.ok(!serialized.includes('c2lnbmF0dXJlX3ZhbHVl'), serialized)
  })
})
