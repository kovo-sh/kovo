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
import { CSRF_HTML_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'
import {
  compileSecretMatcher,
  DEFAULT_MAX_EXACT_SECRETS,
  type NamedSecret,
} from '../src/server/redact.ts'
import { RUN_SAFETY_BUDGET_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'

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
  /** Per-call ms of one timed batch of `calls` scans of `body` (each must find no token). */
  const batchCost = (body: string, calls: number): number => {
    const start = performance.now()
    for (let i = 0; i < calls; i++) assert.equal(extractCsrfFromBody('text/html', body), null)
    return (performance.now() - start) / calls
  }

  // A wall-clock budget measures the host, not the scan. Instead compare the hostile flood with a 128x smaller one:
  // both fit the 1 MiB window, so a linear scan costs ~128x and a quadratic one ~16,000x. Batches are
  // sized to similar wall time and interleaved so both sides see the same load; the best of 30 samples per side filters scheduler and GC noise.
  test("'<meta '.repeat(170000) costs a linear multiple of a 128x smaller flood (no super-linear scan)", () => {
    const elements = 170_000
    const hostile = '<html>' + '<meta '.repeat(elements)
    const small = '<html>' + '<meta '.repeat(Math.floor(elements / 128))
    batchCost(hostile, 1)
    batchCost(small, 128)
    let hostileBest = Number.POSITIVE_INFINITY
    let smallBest = Number.POSITIVE_INFINITY
    for (let sample = 0; sample < 30; sample++) {
      hostileBest = Math.min(hostileBest, batchCost(hostile, 1))
      smallBest = Math.min(smallBest, batchCost(small, 128))
    }
    const ratio = hostileBest / smallBest
    assert.ok(ratio < 1_024, `hostile meta flood cost ${ratio.toFixed(1)}x a 128x smaller flood`)
  })

  test('meta and hidden-input CSRF tokens in the head are still harvested', () => {
    const meta = '<html><head><meta name="csrf-token" content="tok123"></head></html>'
    assert.deepEqual(extractCsrfFromBody('text/html', meta), {
      value: 'tok123',
      sourceKind: 'meta',
      detectedName: 'csrf-token',
    })
    const input = '<form><input type="hidden" name="_xsrf_token" value="v42"></form>'
    assert.equal(extractCsrfFromBody('text/html', input)?.value, 'v42')
  })
})

describe('broker CSRF HTML scan window', () => {
  /** `chars` of ordinary rendered markup ahead of the token. */
  const filler = (chars: number): string => {
    const row = '<div class="row"><a href="/items/1">Item</a></div>\n'
    return row.repeat(Math.ceil(chars / row.length))
  }
  const FIELD = '<form><input type="hidden" name="_csrf" value="late-field"></form>'

  test('a 128 KiB page yields the meta and hidden-input tokens at its end, unclipped', () => {
    const page = `<html><body>${filler(128 * 1024)}<meta name="csrf-token" content="late-meta">${FIELD}</body></html>`
    assert.ok(page.length > 128 * 1024 && page.length < CSRF_HTML_SCAN_BUDGETS.maxScanChars)
    assert.deepEqual(extractCsrfFromBody('text/html', page), {
      value: 'late-meta',
      sourceKind: 'meta',
      detectedName: 'csrf-token',
      formField: { value: 'late-field', detectedName: '_csrf' },
    })
  })

  test('the window is 1 MiB: a token past it is not read and the clip is warned', async () => {
    assert.equal(CSRF_HTML_SCAN_BUDGETS.maxScanChars, 1_048_576)
    const warnings: (Error & { code?: string })[] = []
    const onWarning = (warning: Error): void => void warnings.push(warning)
    process.on('warning', onWarning)
    const page = filler(CSRF_HTML_SCAN_BUDGETS.maxScanChars) + FIELD
    assert.equal(extractCsrfFromBody('text/html', page), null)
    await new Promise(resolve => setImmediate(resolve)) // `emitWarning` delivers on a later tick
    process.off('warning', onWarning)
    const clip = warnings.find(w => w.code === 'KOVO_CSRF_HTML_SCAN_TRUNCATED')
    assert.equal(clip?.message, `CSRF HTML scan clipped to 1048576 of ${page.length} chars`)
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
