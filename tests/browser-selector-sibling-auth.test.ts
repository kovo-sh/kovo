/**
 * Rung-1 (<1s) contracts of the browser request policy:
 *   - selectors: any non-empty CSS selector up to 256 chars is admitted (no denylist regex);
 *   - sibling sites: PSL registrable-domain equality (`a.co.uk` vs `b.co.uk` are distinct sites).
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  resolvePersonaForBrowserRequest,
  validateSafeSelector,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** The grant of a run on the app, and the kind of every event the run has stored. */
function auditGrant(t: TestContext) {
  const { grant, stored } = realGrant(t, {
    environment: 'public',
    origins: ['https://app.example'],
  })
  return { grant, audits: () => stored.events().map(({ kind }) => kind) }
}

describe('validateSafeSelector', () => {
  test('valid CSS (combinators, escaped React ids, attribute selectors) is admitted', t => {
    const { grant, audits } = auditGrant(t)
    for (const selector of ['form#c > textarea', '#\\:r0\\:', 'a[href^="/x"]', 'ul > li + li']) {
      assert.doesNotThrow(() =>
        validateSafeSelector(selector, requireCanonicalOrigin('https://app.example'), grant),
      )
    }
    assert.deepEqual(audits(), [])
  })

  test('empty and over-long selectors still fail closed with an audit', t => {
    for (const selector of ['', '   ', 'a'.repeat(257)]) {
      const { grant, audits } = auditGrant(t)
      assert.throws(
        () => validateSafeSelector(selector, requireCanonicalOrigin('https://app.example'), grant),
        BrokerDenied,
      )
      assert.deepEqual(audits(), ['broker.denied'])
    }
  })
})

describe('resolvePersonaForBrowserRequest sibling-site rule', () => {
  /** Who a request of alice's page to `targetOrigin` is sent as; her login is registered for that origin alone. */
  const resolve = (t: TestContext, pageOrigin: string, targetOrigin: string) =>
    resolvePersonaForBrowserRequest({
      persona: 'alice',
      pageOrigin,
      targetOrigin,
      grant: realGrant(t, {
        environment: targetOrigin.startsWith('https:') ? 'public' : 'local-lab',
        origins: [pageOrigin, targetOrigin],
        personas: [
          {
            ...{ handle: 'alice', authKind: 'bearer', secret: 'tokenOfAlice42' },
            origins: [targetOrigin],
          },
        ],
      }).grant,
      assetHydration: false,
      resourceType: 'script',
      requestHeaders: {},
    })

  test('same registrable domain under a multi-label suffix is a sibling', t => {
    assert.equal(resolve(t, 'https://app.acme.co.uk', 'https://api.acme.co.uk'), 'alice')
    assert.equal(resolve(t, 'https://app.example.com', 'https://api.example.com'), 'alice')
  })

  test('distinct registrable domains sharing a public suffix are not siblings', t => {
    assert.equal(resolve(t, 'https://a.co.uk', 'https://b.co.uk'), undefined)
    assert.equal(resolve(t, 'https://app.acme.co.uk', 'https://api.other.co.uk'), undefined)
  })

  test('loopback hosts stay siblings', t => {
    assert.equal(resolve(t, 'http://localhost:3000', 'http://127.0.0.1:4000'), 'alice')
  })
})
