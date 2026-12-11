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
    { requestHeaders: { 'user-agent': 'control/1', 'x-kovo-trace': 'c1' } },
    { requestHeaders: { accept: '*/*', 'x-kovo-trace': 'p1' } },
  )
  assert.equal(transportOnly.confirmed, true, transportOnly.reason)
})
