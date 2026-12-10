/**
 * One browser URL admission primitive: target origins, origin-list entries, and operator navigations share
 * `admitBrowserHttpUrl` (scheme, embedded credentials, plaintext-HTTP lab gate, metadata/loopback host refusal).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  admitBrowserHttpUrl,
  validateAndNormalizeOriginEntry,
} from '../src/server/boundary/auth/browser-session-auth-origins.ts'

const REFUSED: ReadonlyArray<readonly [string, boolean, RegExp]> = [
  ['not a url', true, /must be a valid HTTP\(S\) URL/],
  ['ftp://app.example.com', true, /must use http:\/\/ or https:\/\//],
  ['https://u:p@app.example.com', true, /embedded credentials/],
  ['http://app.example.com', false, /Plaintext HTTP .* is blocked for public projects/],
  ['http://169.254.169.254', true, /cloud metadata or link-local/],
  ['https://127.0.0.1:8443', false, /loopback or local hosts/],
  ['https://10.0.0.5', false, /non-public IP addresses/],
]

test('admitBrowserHttpUrl refuses every unsafe class with the caller label', () => {
  for (const [raw, lab, reason] of REFUSED) {
    assert.throws(() => admitBrowserHttpUrl(raw, lab, 'targetOrigin'), reason, raw)
    assert.throws(() => admitBrowserHttpUrl(raw, lab, 'targetOrigin'), /targetOrigin/, raw)
  }
  assert.equal(
    admitBrowserHttpUrl(' https://app.example.com/a?b=1 ', false, 'x').href,
    'https://app.example.com/a?b=1',
  )
  assert.equal(
    admitBrowserHttpUrl('http://127.0.0.1:3000', true, 'x').origin,
    'http://127.0.0.1:3000',
  )
})

test('origin-list entries reuse the same admission: strict throws the reason, lenient returns null', () => {
  for (const [raw, lab, reason] of REFUSED) {
    assert.throws(() => validateAndNormalizeOriginEntry(raw, lab, 'idpOrigins', true), reason, raw)
    assert.throws(
      () => validateAndNormalizeOriginEntry(raw, lab, 'idpOrigins', true),
      /idpOrigins entry/,
      raw,
    )
    assert.equal(validateAndNormalizeOriginEntry(raw, lab, 'idpOrigins', false), null, raw)
  }
  assert.equal(
    validateAndNormalizeOriginEntry('https://IdP.Example.com:443/path', false, 'idpOrigins', true),
    'https://idp.example.com',
  )
})
