/**
 * App script echoes a percent-encoded double-submit cookie decoded, and so does the CSRF binder. The wire stamp must still name
 * that cookie as the one the injected header copies, and no cookie whose value the header does not copy.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { custodyCookieOfRecord } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { stampWireCsrfBinding } from '../src/server/boundary/transport/broker-csrf-wire-stamp.ts'
import type { SessionJar } from '../src/server/boundary/transport/broker-jar.ts'

const RAW = 'eyJpdiI6ImFiYyJ9%3D%3D'
const DECODED = decodeURIComponent(RAW)

function mirrored(
  headerValue: string,
  cookies: Record<string, string>,
  { httpOnly = false, vault = [] as string[] } = {},
) {
  const jarred = Object.entries(cookies).map(([name, value]) => {
    const record = { name, value, domain: 'app-a.example.invalid', path: '/', httpOnly }
    return [name, { key: name, cookie: custodyCookieOfRecord(record as never) }] as const
  })
  const body = { body: '{}', multipartParts: undefined, contentType: 'application/json' }
  const stamp = stampWireCsrfBinding({
    jar: { cookies: new Map(jarred) } as unknown as SessionJar,
    token: {
      ...{ value: headerValue, sourceKind: 'cookie', detectedName: 'XSRF-TOKEN', updatedAt: 0 },
    },
    ...{ injectedHeaderName: 'x-xsrf-token', headerValue, decodeToken: decodeURIComponent },
    outgoingCookies: new Map(Object.entries(cookies)),
    vaultCookies: new Map(vault.map(name => [name, cookies[name] ?? ''])),
    ...{ carrierField: null, literalPlaceholderCarriers: [], before: body, after: body },
  })
  assert.equal(stamp?.headerName, 'x-xsrf-token')
  return stamp.mirroredCookie
}

test('a header with the decoded value of a percent-encoded cookie mirrors that cookie', () => {
  assert.equal(mirrored(DECODED, { 'XSRF-TOKEN': RAW, theme: 'dark' }), 'XSRF-TOKEN')
  assert.equal(mirrored(RAW, { 'XSRF-TOKEN': RAW }), 'XSRF-TOKEN', 'copied as sent')
})

test('clean twins: another value, a second cookie with that value, a vault or an HttpOnly cookie mirror nothing', () => {
  assert.equal(mirrored('eyJpdiI6Inh5eiJ9==', { 'XSRF-TOKEN': RAW }), null)
  assert.equal(mirrored(DECODED, { 'XSRF-TOKEN': RAW, sid: RAW }), null)
  assert.equal(mirrored(DECODED, { 'XSRF-TOKEN': RAW, sid: DECODED }), null)
  assert.equal(mirrored(DECODED, { 'XSRF-TOKEN': RAW }, { vault: ['XSRF-TOKEN'] }), null)
  assert.equal(mirrored(DECODED, { 'XSRF-TOKEN': RAW }, { httpOnly: true }), null)
})
