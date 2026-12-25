import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import { test } from 'node:test'
import { observed } from '../src/server/boundary/transport/broker-helpers.ts'

const url = new URL('https://app.test/')
const frame = (headers: IncomingHttpHeaders) =>
  observed(
    requireCanonicalOrigin(url.origin),
    url,
    { status: 200, headers: { 'content-type': 'text/html', ...headers } },
    'public response',
  ).frameProtection

test('clean cases: absent, valid XFO, restrictive frame-ancestors, both', () => {
  assert.equal(frame({}), 'absent')
  assert.equal(frame({ 'x-frame-options': 'DENY' }), 'x-frame-options')
  assert.equal(frame({ 'x-frame-options': ' sameorigin ' }), 'x-frame-options')
  assert.equal(frame({ 'x-frame-options': 'ALLOW-FROM https://a.test' }), 'unrecognized')
  assert.equal(
    frame({ 'content-security-policy': "frame-ancestors 'none'" }),
    'csp-frame-ancestors',
  )
  assert.equal(
    frame({
      'content-security-policy': "default-src 'self'; FRAME-ANCESTORS 'self' https://*.a.test",
    }),
    'csp-frame-ancestors',
  )
  assert.equal(
    frame({ 'content-security-policy': "frame-ancestors 'self'", 'x-frame-options': 'DENY' }),
    'both',
  )
  assert.equal(frame({ 'content-security-policy': "default-src 'self'" }), 'absent')
})

test('bug 1: wildcard / any-origin frame-ancestors is not protection', () => {
  for (const sources of ['*', "'self' *", 'https:', 'https://*', '*:443', "'none' *"])
    assert.equal(
      frame({ 'content-security-policy': `frame-ancestors ${sources}` }),
      'unrecognized',
      sources,
    )
  assert.equal(
    frame({ 'content-security-policy': 'frame-ancestors *.a.test' }),
    'csp-frame-ancestors',
  )
})

test('bug 2: enforced frame-ancestors overrides XFO; report-only never counts', () => {
  assert.equal(
    frame({ 'content-security-policy': 'frame-ancestors *', 'x-frame-options': 'DENY' }),
    'unrecognized',
  )
  assert.equal(frame({ 'content-security-policy-report-only': "frame-ancestors 'none'" }), 'absent')
  assert.equal(
    frame({
      'content-security-policy-report-only': 'frame-ancestors *',
      'x-frame-options': 'DENY',
    }),
    'x-frame-options',
  )
})

test('bug 3: multiple CSP policies are parsed independently; any restrictive one applies', () => {
  // Node folds duplicate CSP lines into one comma-joined value; commas separate policies (CSP3 §2.2.1).
  assert.equal(
    frame({ 'content-security-policy': "default-src 'self', frame-ancestors 'none'" }),
    'csp-frame-ancestors',
  )
  assert.equal(
    frame({ 'content-security-policy': ['frame-ancestors *', "frame-ancestors 'self'"] }),
    'csp-frame-ancestors',
  )
  assert.equal(
    frame({ 'content-security-policy': 'frame-ancestors *, frame-ancestors https:' }),
    'unrecognized',
  )
  // First frame-ancestors in a policy wins; a later duplicate is ignored.
  assert.equal(
    frame({ 'content-security-policy': "frame-ancestors *; frame-ancestors 'none'" }),
    'unrecognized',
  )
  // A directive in one policy never leaks into its neighbor.
  assert.equal(
    frame({ 'content-security-policy': "script-src 'self' frame-ancestors, img-src *" }),
    'absent',
  )
})

test("bug 4: empty frame-ancestors is equivalent to 'none'", () => {
  for (const csp of [
    'frame-ancestors;',
    'frame-ancestors',
    "default-src 'self'; frame-ancestors ;",
  ])
    assert.equal(frame({ 'content-security-policy': csp }), 'csp-frame-ancestors', csp)
})

test('bug 5: multi-value / conflicting XFO follows the HTML spec (conflicts block)', () => {
  assert.equal(frame({ 'x-frame-options': 'DENY, SAMEORIGIN' }), 'x-frame-options')
  assert.equal(frame({ 'x-frame-options': 'ALLOWALL, DENY' }), 'x-frame-options')
  assert.equal(frame({ 'x-frame-options': 'deny, DENY' }), 'x-frame-options')
  assert.equal(frame({ 'x-frame-options': ['SAMEORIGIN', 'DENY'] }), 'x-frame-options')
  assert.equal(frame({ 'x-frame-options': 'ALLOWALL' }), 'unrecognized')
  assert.equal(frame({ 'x-frame-options': 'ALLOW-FROM a, ALLOW-FROM b' }), 'unrecognized')
  assert.equal(frame({ 'x-frame-options': '' }), 'unrecognized')
})
