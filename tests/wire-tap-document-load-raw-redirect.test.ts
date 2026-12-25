/**
 * pmr-cdfac226e205: every document hop joins RAW-to-RAW. The broker redacts both the exchange's `pathAndQuery` and its
 * `respHeaders.location` (`?code=…` → `?code=[redacted]`), while Chromium follows the RAW `Location` the WireTap
 * fulfilled it with. A 3xx to a credential-shaped target (OAuth callback code, reset token) must still chain to the
 * next brokered navigation, which the WireTap bound at its raw request target.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  bindDocumentNavigation,
  documentLoadOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'

const APP = 'http://127.0.0.1:4100'

/** A brokered document exchange as the broker projects it (redacted views) bound at its raw WireTap facts. */
function documentNav(
  projected: { pathAndQuery: string; status: number; location?: string },
  raw: { target: string; redirect: string | null },
): BrokerExchangeResult {
  const e = {
    ...{ method: 'GET', origin: APP, finalOrigin: APP, redirectOrigins: [APP] },
    ...{ pathAndQuery: projected.pathAndQuery, status: projected.status, reqHeaders: {} },
    respHeaders: projected.location === undefined ? {} : { location: projected.location },
  } as unknown as BrokerExchangeResult
  const target = new URL(raw.target, APP)
  bindDocumentNavigation(
    e,
    { kind: 'top_level_document', method: 'GET' },
    target,
    raw.redirect === null ? null : new URL(raw.redirect, target),
  )
  return e
}

describe('documentLoad raw redirect custody', () => {
  test('a 3xx to a credential-shaped Location chains to the raw-bound next hop', () => {
    const exchanges = [
      documentNav(
        { pathAndQuery: '/login', status: 302, location: '/cb?code=[redacted]&state=s1' },
        { target: '/login', redirect: '/cb?code=abcdef123456&state=s1' },
      ),
      documentNav(
        { pathAndQuery: '/cb?code=[redacted]&state=s1', status: 302, location: '/home' },
        { target: '/cb?code=abcdef123456&state=s1', redirect: '/home' },
      ),
      documentNav({ pathAndQuery: '/home', status: 200 }, { target: '/home', redirect: null }),
    ]
    const r = documentLoadOf(exchanges, { method: 'GET', url: new URL(`${APP}/login`) }, s => s)
    assert.equal(r?.status, 200)
    assert.equal(r?.finalUrl, `${APP}/home`)
    assert.deepEqual(
      r?.hops.map(h => h.status),
      [302, 302, 200],
    )
  })

  test('a 3xx the WireTap refused to pass on (no raw redirect bound) ends the walk at the 3xx', () => {
    const exchanges = [
      documentNav(
        { pathAndQuery: '/go', status: 302, location: '/home' },
        { target: '/go', redirect: null },
      ),
      documentNav({ pathAndQuery: '/home', status: 200 }, { target: '/home', redirect: null }),
    ]
    const r = documentLoadOf(exchanges, { method: 'GET', url: new URL(`${APP}/go`) }, s => s)
    assert.equal(r?.status, 302)
    assert.equal(r?.hops.length, 1)
  })
})
