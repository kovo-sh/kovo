/**
 * Dedup fingerprint folds UUID-named files (`<uuid>.<ext>`) to `:id.<ext>` so one root cause served
 * from per-request UUID files keys ONE finding, while the route-shape normalizer keeps them literal
 * (same-page twin checks must still see two distinct files).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
} from '../src/server/core/dedup/finding-fingerprint.ts'
import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'

const UUID_A = '7b91c853-1234-4abc-8def-0123456789ab'
const UUID_B = '5ecf4acc-9876-4fed-8cba-fedcba987654'

describe('dedup fingerprint uuid.ext folding', () => {
  it('two receipts on distinct UUID-named files under one route share one fingerprint', () => {
    const base = { origin: 'http://app.test', cwe: 'CWE-79', method: 'GET' }
    const a = computeFindingFingerprint({ ...base, endpoint: `/temp/${UUID_A}.html` })
    const b = computeFindingFingerprint({ ...base, endpoint: `/temp/${UUID_B}.html` })
    assert.equal(a.normalizedEndpoint, '/temp/:id.html')
    assert.equal(b.normalizedEndpoint, '/temp/:id.html')
    assert.equal(a.hash, b.hash)
    assert.equal(a.key, b.key)
  })

  it('keeps the extension distinct and handles multi-part / case variants', () => {
    assert.equal(normalizeEndpointTemplate(`/temp/${UUID_A}.svg`), '/temp/:id.svg')
    assert.equal(normalizeEndpointTemplate(`/temp/${UUID_A.toUpperCase()}.PDF`), '/temp/:id.pdf')
    assert.equal(
      normalizeEndpointTemplate(`/temp/${UUID_A}.HTML`, { preserveCase: true }),
      '/temp/:id.HTML',
    )
    assert.equal(normalizeEndpointTemplate(`/f/${UUID_A}.tar.gz`), '/f/:id.tar.gz')
    assert.notEqual(
      normalizeEndpointTemplate(`/temp/${UUID_A}.html`),
      normalizeEndpointTemplate(`/temp/${UUID_A}.svg`),
    )
    // Non-UUID file names stay literal.
    assert.equal(normalizeEndpointTemplate('/static/app.js'), '/static/app.js')
  })

  it('route-shape normalizer keeps the two UUID-named files distinct', () => {
    const a = normalizePathTemplate(`/temp/${UUID_A}.html`)
    const b = normalizePathTemplate(`/temp/${UUID_B}.html`)
    assert.equal(a, `/temp/${UUID_A}.html`)
    assert.equal(b, `/temp/${UUID_B}.html`)
    assert.notEqual(a, b)
  })
})
