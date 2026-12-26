/**
 * Header planes and outcome ADTs for the scoped browser and persona routing-header custody:
 * - `pageResponseOf` mints the frozen page-response header plane Chromium is fulfilled from: a copy of the raw
 *   capture's read-only `HeaderBag` (never the capture object itself), else the exchange's redacted `respHeaders`
 *   when the capture carries no plane;
 * - `BrowserActionOutcome` is a discriminated union: a failure always names why and never carries action output;
 * - persona routing-header validation and layering read the extra / routing bags through `HeaderBag` (frozen or
 *   absent bags accepted; frame headers still win a case-insensitive collision).
 */
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { readContextStorageState } from '../src/server/boundary/auth/context-storage-state.ts'
import type { BrowserActionOutcome } from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  pageResponseOf,
  type RawUpstreamResponse,
} from '../src/server/boundary/browser/wire-tap-page-response.ts'
import {
  normalizePersonaRoutingHeaders,
  withPersonaRoutingHeaders,
} from '../src/server/boundary/custody/persona-routing-headers.ts'
import type { PersonaCredentialFrame } from '../src/server/boundary/custody/vault-bundle.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'

function exchangeOf(respHeaders: Record<string, string>, body: string): BrokerExchangeResult {
  const exchange: Pick<BrokerExchangeResult, 'respHeaders' | 'body'> = {
    respHeaders: brokerHeaderFields(respHeaders),
    body,
  }
  return exchange as BrokerExchangeResult
}

test('pageResponseOf mints a frozen copy of the raw capture header plane', () => {
  const rawHeaders = Object.freeze({ 'Content-Type': 'text/html', 'X-Raw': 'secret-1' })
  const raw: RawUpstreamResponse = {
    body: '<p>secret-1</p>',
    rawBytes: Buffer.from('<p>secret-1</p>'),
    headers: rawHeaders,
    redactionSecrets: [],
  }
  const page = pageResponseOf(exchangeOf({ 'X-Raw': '[redacted]' }, '<p>[redacted]</p>'), raw)
  assert.deepEqual({ ...page.headers }, { 'Content-Type': 'text/html', 'X-Raw': 'secret-1' })
  assert.notEqual(page.headers, rawHeaders, 'the page plane is a copy, never the custody object')
  assert.ok(Object.isFrozen(page.headers))
  assert.deepEqual(page.body, raw.rawBytes)
  assert.equal(page.contentType, 'text/html')
  // @ts-expect-error a raw wire bag is not the minted page-response plane
  const forged: typeof page.headers = { 'x-raw': 'v' }
  assert.equal(forged['x-raw'], 'v')
})

test('pageResponseOf falls back to the redacted exchange headers without a capture plane', () => {
  const redacted = { 'X-Raw': '[redacted]' }
  const bare = { body: 'b', rawBytes: Buffer.from('b'), headers: null, redactionSecrets: [] }
  for (const raw of [null, bare]) {
    const page = pageResponseOf(exchangeOf(redacted, 'redacted-body'), raw)
    assert.deepEqual({ ...page.headers }, redacted)
    assert.ok(Object.isFrozen(page.headers))
    assert.notEqual(page.headers, redacted)
  }
})

test('a failed browser action always names why and never carries output', () => {
  const ok: BrowserActionOutcome = { type: 'dom_snapshot', ok: true, data: { html: '<p/>' } }
  const failed: BrowserActionOutcome = { type: 'click', ok: false, detail: 'no such element' }
  const status: number | null = 404
  const navigated: BrowserActionOutcome = {
    type: 'navigate',
    ok: status === null || status < 400,
    detail: 'Navigated (status 404)',
  }
  assert.equal(ok.ok && ok.data?.html, '<p/>')
  assert.equal(failed.detail, 'no such element')
  assert.equal(navigated.ok, false)
  // @ts-expect-error a failure must name why
  const silent: BrowserActionOutcome = { type: 'click', ok: false }
  // @ts-expect-error a failure never carries action output
  const leaky: BrowserActionOutcome = { type: 'click', ok: false, detail: 'x', data: { html: '' } }
  assert.equal(silent.ok || leaky.ok, false)
})

test('routing-header validation reads frozen or absent extra-header bags', () => {
  const primary = { authKind: 'bearer' }
  const routing = { 'X-Tenant-Id': 'default' }
  for (const extra of [null, undefined, Object.freeze({ 'X-Other': 'v' })]) {
    assert.deepEqual({ ...normalizePersonaRoutingHeaders(routing, primary, extra) }, routing)
  }
  assert.throws(
    () => normalizePersonaRoutingHeaders(routing, primary, Object.freeze({ 'x-tenant-id': 's' })),
    /also declared in "headers"/,
  )
})

test('routing headers layer beneath the frame from a frozen or absent bag', () => {
  const frame: PersonaCredentialFrame = {
    headers: { Authorization: 'Bearer t', 'X-Tenant-Id': 'frame' },
    cookies: [],
    storage: null,
  }
  assert.equal(withPersonaRoutingHeaders(frame, null), frame)
  assert.equal(withPersonaRoutingHeaders(frame, undefined), frame)
  const routed = withPersonaRoutingHeaders(
    frame,
    Object.freeze({ 'x-tenant-id': 'routing', 'X-Region': 'eu' }),
  )
  assert.deepEqual(routed.headers, {
    'X-Region': 'eu',
    Authorization: 'Bearer t',
    'X-Tenant-Id': 'frame',
  })
})

test('a sign-in snapshot asks for IndexedDB and names it when Playwright cannot serialize it', async t => {
  const warn = t.mock.method(console, 'warn', () => {})
  const context = (serializable: boolean): Pick<AuthBrowserContext, 'storageState'> => ({
    async storageState(options) {
      if (options?.indexedDB && !serializable) throw new Error('Unable to serialize IndexedDB: x')
      const indexedDB = options?.indexedDB ? [{ name: 'auth' }] : []
      return {
        cookies: [],
        origins: [{ origin: 'https://a.example', localStorage: [], indexedDB }],
      }
    },
  })
  const page: Pick<AuthBrowserPage, 'evaluate' | 'url'> = {
    url: () => 'about:blank',
    evaluate: async () => ({}) as never,
  }
  const full = await readContextStorageState(context(true), page)
  assert.deepEqual(full.state.origins[0]?.indexedDB, [{ name: 'auth' }])
  assert.equal(warn.mock.callCount(), 0)
  const partial = await readContextStorageState(context(false), page)
  assert.deepEqual(partial.state.origins[0]?.indexedDB, [])
  assert.deepEqual(partial.unread, [
    { plane: 'indexeddb', scope: 'context', detail: 'Unable to serialize IndexedDB: x' },
  ])
  assert.match(String(warn.mock.calls[0]?.arguments[0]), /auth\.indexeddb\.unread/)
})
