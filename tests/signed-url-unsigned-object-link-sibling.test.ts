/**
 * Rung-1 (<5s, $0) `signed_url_upload_policy` when the mint response pairs the presigned upload URL with the plain,
 * unsigned URL of the same object: only one URL is signed, so the host judges it in either document order. The clean
 * twin signs `content-length`; a plain URL of another object or a second signed URL stays the script's to tell apart.
 * Loopback through the real scan runtime -> prove host -> untouched kernel.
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
// The app hand-builds its plain link on the global host; the presigner signs the regional one.
const PLAIN = `https://${BUCKET}.s3.amazonaws.com/user-uploads/report.bin`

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
const BOUNDED = presigned('report.bin', 'content-length;content-type;host')
const OTHER_PLAIN = `https://${BUCKET}.s3.amazonaws.com/user-uploads/thumb.png`
const RESPONSES: Readonly<Record<string, unknown>> = {
  '/upload-first': { uploadUrl: UPLOAD, fileUrl: PLAIN, method: 'PUT' },
  '/plain-first': { fileUrl: PLAIN, uploadUrl: UPLOAD, method: 'PUT' },
  '/bounded-upload-first': { uploadUrl: BOUNDED, fileUrl: PLAIN, method: 'PUT' },
  '/bounded-plain-first': { fileUrl: PLAIN, uploadUrl: BOUNDED, method: 'PUT' },
  '/other-object': { uploadUrl: UPLOAD, thumbUrl: OTHER_PLAIN, method: 'PUT' },
  '/two-signed': { fileUrl: PLAIN, a: UPLOAD, b: BOUNDED, method: 'PUT' },
  '/plain-only': { fileUrl: PLAIN, method: 'PUT' },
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

const settle = (path: string) =>
  rt.kernel.runProofScript({
    oracle: 'signed_url_upload_policy',
    script:
      `await kovo.diff({ probe: () => kovo.http('member', '${path}', { method: 'POST', json: {} }) })`,
    args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' },
  })
const brief = (o: { reasonCode?: string; hint?: string }) => `${o.reasonCode}: ${o.hint}`

describe('signed_url_upload_policy: plain link beside the presigned URL of one object', () => {
  for (const order of ['upload-first', 'plain-first']) {
    it(`${order}: the signed URL is judged; the size-bounded clean twin rejects in the kernel`, async () => {
      const vuln = await settle(`/${order}`)
      assert.equal(vuln.confirmed, true, brief(vuln))
      const clean = await settle(`/bounded-${order}`)
      assert.equal(clean.confirmed, false, 'clean twin (0 FP)')
      assert.notEqual(clean.reasonCode, 'signed_url_policy_malformed_input', brief(clean))
    })
  }

  for (const path of ['/other-object', '/two-signed']) {
    it(`${path} stays ambiguous`, async () => {
      const out = await settle(path)
      assert.equal(out.confirmed, false)
      assert.match(out.hint ?? '', /minted_url_ambiguous/)
    })
  }

  it('a plain link alone never confirms', async () => {
    const out = await settle('/plain-only')
    assert.equal(out.confirmed, false, brief(out))
  })
})
