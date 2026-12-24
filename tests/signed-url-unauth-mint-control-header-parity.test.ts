/**
 * @kernel
 * BH39: the anonymous 401/403 control of a signed-URL `unauth_write_mint` must be request-plane equivalent to the probe
 * in BOTH directions. A non-transport header sent only by the control (for example an invalid API key) explains the
 * control's own 401, so the denial says nothing about whether the endpoint needs authentication.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const ORIGIN = 'https://upload-app.example.test'
const SIG = randomBytes(32).toString('base64url')

function mint(
  controlOver: Partial<SignedUrlMintExchange>,
  probeOver: Partial<SignedUrlMintExchange> = {},
) {
  const control: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 401,
    requestBody: '{"filename":"report.json"}',
    responseBody: '{"error":"invalid api key"}',
    ...controlOver,
  }
  const probe: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 200,
    requestBody: '{"filename":"report.json"}',
    responseBody: JSON.stringify({
      uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`,
    }),
    ...probeOver,
  }
  return assessSignedUrlMintDifferential({ control, probe })
}

test('signed-URL unauth_write_mint: a control-only non-transport header rejects (control not bound to the request)', () => {
  for (const [label, controlHeaders] of [
    ['control-only x-api-key', { 'x-api-key': 'invalid-key' }],
    ['control-only case-variant duplicate', { 'X-Api-Key': 'invalid-key', 'x-api-key': '' }],
    ['control-only tenant selector', { 'x-workspace-id': 'ws_1' }],
  ] as const) {
    const v = mint({ requestHeaders: controlHeaders })
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch', label)
  }
  const dupOnProbe = mint(
    { requestHeaders: { 'x-api-key': '' } },
    { requestHeaders: { 'X-Api-Key': 'K9f2a7c1', 'x-api-key': '' } },
  )
  assert.equal(dupOnProbe.rejectedBy, 'signed_url_control_request_plane_mismatch')
})

test('signed-URL unauth_write_mint: request-plane-equal arms still confirm (clean twin)', () => {
  const twin = mint({})
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.variant, 'unauth_write_mint')
  const sameHeader = mint(
    { requestHeaders: { 'X-Client-Version': '3.1' } },
    { requestHeaders: { 'x-client-version': ' 3.1 ' } },
  )
  assert.equal(sameHeader.confirmed, true, sameHeader.reason)
  const transportOnly = mint(
    { requestHeaders: { 'user-agent': 'control/1', accept: '*/*', 'x-kovo-trace-id': 'c1' } },
    { requestHeaders: { 'user-agent': 'control/1', accept: '*/*', 'x-kovo-trace-id': 'p1' } },
  )
  assert.equal(transportOnly.confirmed, true, transportOnly.reason)
  // c60-9e0b6c170a: a control-only User-Agent is no longer transport noise (a bot / login gate may select on it).
  const uaOnControl = mint(
    { requestHeaders: { 'user-agent': 'control/1', accept: '*/*' } },
    { requestHeaders: { accept: '*/*' } },
  )
  assert.equal(uaOnControl.rejectedBy, 'signed_url_control_request_plane_mismatch')
})

test('signed-URL unauth_write_mint (R3-05): multi-parser query ambiguities reject reordered arms and fragments fail closed', () => {
  for (const [label, ctlPq, prbPq] of [
    ['duplicate query key swap', '/upload-url?k=invalid&k=valid', '/upload-url?k=valid&k=invalid'],
    [
      'case-colliding query key swap',
      '/upload-url?view=invalid&View=valid',
      '/upload-url?View=valid&view=invalid',
    ],
    [
      'semicolon delimiter order swap',
      '/upload-url?a=1;key=valid&key=invalid',
      '/upload-url?key=invalid&a=1;key=valid',
    ],
    [
      'PHP dot/underscore key normalization swap',
      '/upload-url?api.key=valid&api_key=invalid',
      '/upload-url?api_key=invalid&api.key=valid',
    ],
    [
      'PHP plus/space/underscore key normalization swap',
      '/upload-url?api+key=valid&api_key=invalid',
      '/upload-url?api_key=invalid&api+key=valid',
    ],
    [
      'trimmed whitespace key collision swap',
      '/upload-url?key%20=valid&key=invalid',
      '/upload-url?key=invalid&key%20=valid',
    ],
    [
      'bracket array/index collision swap',
      '/upload-url?key[]=valid&key[0]=invalid',
      '/upload-url?key[0]=invalid&key[]=valid',
    ],
    [
      'dot vs bracket nested key collision swap',
      '/upload-url?auth.key=valid&auth[key]=invalid',
      '/upload-url?auth[key]=invalid&auth.key=valid',
    ],
    [
      'leading double-? WHATWG stripping swap',
      '/upload-url??key=invalid&key=valid',
      '/upload-url?key=valid&?key=invalid',
    ],
    ['fragment smuggling on probe', '/upload-url?mode=upload', '/upload-url?mode=upload#&k=valid'],
    ['fragment on bare path', '/upload-url', '/upload-url#frag'],
    ['=-less flag vs empty value', '/upload-url?strict', '/upload-url?strict='],
    ['trailing empty &-segment', '/upload-url?a=1&', '/upload-url?a=1'],
    ['plus vs %20 reading split', '/upload-url?a=x+y', '/upload-url?a=x%20y'],
    ['plus vs %2B reading split', '/upload-url?a=x+y', '/upload-url?a=x%2By'],
  ] as const) {
    const v = mint({ pathAndQuery: ctlPq }, { pathAndQuery: prbPq })
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch', label)
  }

  // Clean twins: unambiguous distinct-key reordering and byte-identical ambiguous queries still confirm.
  for (const [label, ctlPq, prbPq] of [
    ['distinct-key reordering', '/upload-url?a=1&b=2', '/upload-url?b=2&a=1'],
    [
      'distinct-key reordering with identical + spelling',
      '/upload-url?a=x+y&b=1',
      '/upload-url?b=1&a=x+y',
    ],
    ['byte-identical semicolon query', '/upload-url?a=1;b=2', '/upload-url?a=1;b=2'],
    ['byte-identical duplicate query', '/upload-url?k=a&k=b', '/upload-url?k=a&k=b'],
  ] as const) {
    const v = mint({ pathAndQuery: ctlPq }, { pathAndQuery: prbPq })
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})
