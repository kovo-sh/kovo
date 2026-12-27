/**
 * Rung-1 (<5s, $0) which URL a `signed_url_upload_policy` settlement judges. A mint response often lists a CDN link
 * before the presigned upload URL: the host keeps only cloud-storage URLs, judges a sole one, and asks the script to
 * name one of several. Loopback through the real scan runtime -> prove host -> untouched kernel; the clean twin signs
 * the upload's `content-length`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'

const BUCKET = 'uploads-bucket'
const CDN = 'https://cdn.example.test/user-uploads/report.bin'

function presigned(key: string, signedHeaders = 'host;content-type'): string {
  const date = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  const scope = `${date.slice(0, 8)}/us-east-1/s3/aws4_request`
  const query = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `TESTCREDENTIAL000001/${scope}`,
    'X-Amz-Date': date,
    'X-Amz-Expires': '900',
    'X-Amz-Signature': '9f2c8b4e1a7d6035c8e2f4a9b1d7e3c5a6f8b2d4e9c1a3f5b7d9e2c4a6f8b0d1',
    'X-Amz-SignedHeaders': signedHeaders,
  })
  return `https://${BUCKET}.s3.us-east-1.amazonaws.com/user-uploads/${key}?${query}`
}

const UPLOAD = presigned('report.bin')
const RESPONSES: Readonly<Record<string, unknown>> = {
  '/cdn-first': { publicUrl: CDN, uploadUrl: UPLOAD, method: 'PUT' },
  '/cdn-first-bounded': {
    publicUrl: CDN,
    uploadUrl: presigned('report.bin', 'content-length;content-type;host'),
    method: 'PUT',
  },
  '/repeated': { uploadUrl: UPLOAD, upload: { url: UPLOAD }, method: 'PUT' },
  '/several': { previewUrl: presigned('preview.png'), uploadUrl: UPLOAD, method: 'PUT' },
  '/cdn-only': { publicUrl: CDN },
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const disposers: Array<() => void> = []

before(async () => {
  const server = createServer((req, res) => {
    req.resume()
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(RESPONSES[req.url ?? ''] ?? {}))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const repo = createSignedUrlHandlerRepo(BUCKET)
  disposers.push(repo.dispose, () => {
    server.closeAllConnections()
    server.close()
  })
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    repoDir: repo.repoDir,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-5550001' } },
    },
  })
})
after(async () => {
  await rt?.dispose()
  for (const dispose of disposers) dispose()
})

const settle = (path: string, args: Readonly<Record<string, unknown>> = {}, tail = '') =>
  rt.kernel.runProofScript({
    oracle: 'signed_url_upload_policy',
    script:
      `const r = (await kovo.diff({ probe: () => kovo.user('member').fetch('${path}', { method: 'POST', json: {} }) })).probe\n` +
      tail,
    args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT', ...args },
  })
const brief = (o: { reasonCode?: string; hint?: string }) => `${o.reasonCode}: ${o.hint}`

describe('signed_url_upload_policy: minted URL selection', () => {
  it('a CDN link before the presigned URL is skipped; the size-bounded clean twin rejects', async () => {
    const vuln = await settle('/cdn-first')
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await settle('/cdn-first-bounded')
    assert.equal(clean.confirmed, false, 'clean twin (0 FP)')
    assert.notEqual(clean.reasonCode, 'signed_url_policy_malformed_input', brief(clean))
  })

  it('one storage URL repeated is one candidate', async () => {
    const out = await settle('/repeated')
    assert.equal(out.confirmed, true, brief(out))
  })

  it('several storage URLs are refused until the script names one', async () => {
    const open = await settle('/several')
    assert.equal(open.confirmed, false)
    assert.equal(open.reasonCode, 'signed_url_policy_malformed_input')
    assert.match(
      open.hint ?? '',
      /minted_url_ambiguous: .* 2 cloud-storage URLs .*kovo\.args\.mintedUrl/,
    )
    assert.doesNotMatch(open.hint ?? '', /X-Amz-Signature/, 'a presigned URL is a credential')
    const bound = await settle(
      '/several',
      {},
      'kovo.bind({ params: { mintedUrl: (await r.json()).uploadUrl } })',
    )
    assert.equal(bound.confirmed, true, brief(bound))
  })

  it('no storage URL, or an explicit one that is not storage, is named and never replaced', async () => {
    const none = await settle('/cdn-only')
    assert.equal(none.confirmed, false)
    assert.match(none.hint ?? '', /minted_url_absent: none of the response's 1 https URLs/)
    const invalid = await settle('/cdn-first', { mintedUrl: CDN })
    assert.equal(invalid.confirmed, false, 'the scan never overrides the named URL')
    assert.match(invalid.hint ?? '', /minted_url_non_cloud_storage_host/)
    const mistyped = await settle('/cdn-first', { mintedUrl: 7 })
    assert.equal(mistyped.confirmed, false)
    assert.match(mistyped.hint ?? '', /minted_url_not_a_string/)
  })
})
