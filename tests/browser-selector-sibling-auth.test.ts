/**
 * Rung-1 (<1s) contracts of the browser request policy:
 *   - selectors: any non-empty CSS selector up to 256 chars is admitted (no denylist regex);
 *   - sibling sites: PSL registrable-domain equality (`a.co.uk` vs `b.co.uk` are distinct sites).
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  resolvePersonaForBrowserRequest,
  validateSafeSelector,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { BrokerDenied, type Grant } from '../src/server/boundary/transport/broker.ts'

function auditGrant(): { grant: Grant; audits: string[] } {
  const audits: string[] = []
  const grant = { audit: (kind: string) => audits.push(kind) } as unknown as Grant
  return { grant, audits }
}

describe('validateSafeSelector', () => {
  test('valid CSS (combinators, escaped React ids, attribute selectors) is admitted', () => {
    const { grant, audits } = auditGrant()
    for (const selector of ['form#c > textarea', '#\\:r0\\:', 'a[href^="/x"]', 'ul > li + li']) {
      assert.doesNotThrow(() =>
        validateSafeSelector(selector, requireCanonicalOrigin('https://app.example'), grant),
      )
    }
    assert.deepEqual(audits, [])
  })

  test('empty and over-long selectors still fail closed with an audit', () => {
    for (const selector of ['', '   ', 'a'.repeat(257)]) {
      const { grant, audits } = auditGrant()
      assert.throws(
        () => validateSafeSelector(selector, requireCanonicalOrigin('https://app.example'), grant),
        BrokerDenied,
      )
      assert.deepEqual(audits, ['denied'])
    }
  })
})

describe('resolvePersonaForBrowserRequest sibling-site rule', () => {
  const resolve = (pageOrigin: string, targetOrigin: string) =>
    resolvePersonaForBrowserRequest({
      persona: 'alice',
      pageOrigin,
      targetOrigin,
      grant: {
        canRead: () => true,
        personas: new Map([['alice', { originAllowlist: [targetOrigin] }]]),
      } as unknown as Pick<Grant, 'canRead' | 'personas'>,
      assetHydration: false,
      resourceType: 'script',
      requestHeaders: {},
    })

  test('same registrable domain under a multi-label suffix is a sibling', () => {
    assert.equal(resolve('https://app.acme.co.uk', 'https://api.acme.co.uk'), 'alice')
    assert.equal(resolve('https://app.example.com', 'https://api.example.com'), 'alice')
  })

  test('distinct registrable domains sharing a public suffix are not siblings', () => {
    assert.equal(resolve('https://a.co.uk', 'https://b.co.uk'), undefined)
    assert.equal(resolve('https://app.acme.co.uk', 'https://api.other.co.uk'), undefined)
  })

  test('loopback hosts stay siblings', () => {
    assert.equal(resolve('http://localhost:3000', 'http://127.0.0.1:4000'), 'alice')
  })
})
