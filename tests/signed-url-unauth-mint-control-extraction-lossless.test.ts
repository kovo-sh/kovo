/**
 * @kernel
 * c60-b99f315dd5: the `unauth_write_mint` clean-control veto (`signed_url_control_minted`) reads the control's
 * extracted signed URLs. Extraction used to stop silently at 24 candidates, the first 32 items of an array and depth 6,
 * so a 401/403 control that DID mint a signed URL past those ceilings read as a clean negative control (fail-open).
 * Extraction is now lossless; each truncation shape must hit the veto, never confirm.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import { extractSignedCloudUrls } from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const ORIGIN = 'https://upload-app.example.test'
const BODY = '{"filename":"report.json"}'
const sasUrl = () =>
  `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${randomBytes(32).toString('base64url')}`
const s3Url = () =>
  'https://bucket-a.s3.amazonaws.com/uploads/report.json?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
  '&X-Amz-Credential=AKIAEXAMPLEKEY01%2F20261201%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261201T000000Z' +
  `&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${randomBytes(32).toString('hex')}`
const cdnLinks = (n: number) =>
  Array.from({ length: n }, (_, i) => `https://cdn.example/asset-${i}.css`)

function mint(controlResponseBody: string) {
  const control: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 403,
    requestBody: BODY,
    responseBody: controlResponseBody,
  }
  const probe: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 200,
    requestBody: BODY,
    responseBody: JSON.stringify({ uploadUrl: sasUrl() }),
  }
  return assessSignedUrlMintDifferential({ control, probe })
}

const escapeSlashes = (json: string) => json.replaceAll('/', '\\/')

test('signed-URL unauth_write_mint: a control signed URL past any extraction ceiling vetoes the control', () => {
  const nested = (depth: number, leaf: unknown): unknown =>
    depth === 0 ? leaf : { n: nested(depth - 1, leaf) }
  const cases: Array<[string, string]> = [
    [
      '25 distinct links then S3 presigned URL',
      JSON.stringify({ assets: cdnLinks(25), next: s3Url() }),
    ],
    ['25 links in plain text then SAS URL', `${cdnLinks(25).join(' ')} ${sasUrl()}`],
    [
      'signed URL at items[40] with escaped slashes',
      escapeSlashes(
        JSON.stringify({ items: [...Array.from({ length: 40 }, (_, i) => `x${i}`), s3Url()] }),
      ),
    ],
    [
      'signed URL nested past depth 6 with escaped slashes',
      escapeSlashes(JSON.stringify(nested(12, s3Url()))),
    ],
  ]
  for (const [label, body] of cases) {
    const ctl: SignedUrlMintExchange = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/',
      status: 403,
      responseBody: body,
    }
    assert.equal(extractSignedCloudUrls(ctl).urls.length, 1, label)
    const v = mint(body)
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'signed_url_control_minted', label)
  }
})

test('signed-URL unauth_write_mint: a noisy clean control with many unsigned links still confirms', () => {
  const v = mint(
    JSON.stringify({
      error: 'forbidden',
      assets: cdnLinks(40),
      deep: { a: { b: { c: { d: { e: { f: { g: cdnLinks(3) } } } } } } },
    }),
  )
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.variant, 'unauth_write_mint')
})

test('extractSignedCloudUrls: a signed URL nested far past the old depth ceiling is still extracted', () => {
  let deep: unknown = s3Url()
  for (let i = 0; i < 2_000; i++) deep = [deep]
  const ex: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    responseJson: deep,
  }
  assert.equal(extractSignedCloudUrls(ex).urls.length, 1)
})
