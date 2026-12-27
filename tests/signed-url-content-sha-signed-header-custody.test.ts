/**
 * Whether a signed `x-amz-content-sha256` header bounds an S3 SigV4 upload must be a wire fact, not a script
 * claim. When the presign lists `x-amz-content-sha256` in `X-Amz-SignedHeaders` and the mint response does not
 * echo the signed value, the payload hash may be fixed at signing time (a bounded upload). A proof script that
 * asserts `kovo.args.mintedHeaders = { 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' }` must not turn that
 * fail-closed rejection into a confirmed unbounded upload URL; the clean twin whose presign signs only `host`
 * still confirms with no script header claim.
 * Runs through `createSeamScanRuntime` -> prove host -> kernel (`evaluateSignedUrlUploadPolicy`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

const TOKEN = 'Bearer upload-member-token-5550003333'
const BUCKET = 'reports-bucket'
const HANDLER = { handlerFile: 'src/routes/reports.ts', handlerSymbol: 'createReportUrl' } as const

/** S3 SigV4 PUT presign; `signedHeaders` is the raw `X-Amz-SignedHeaders` value. */
function putPresign(signedHeaders: string): string {
  const amzDate = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  return (
    `https://${BUCKET}.s3.us-east-1.amazonaws.com/reports/q4.pdf` +
    '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=AKIAREALREPORTKEY99%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${amzDate}&X-Amz-Expires=900` +
    '&X-Amz-Signature=4b7e1c9a2f6d3058e1a7c4b9d2f6e3a8c5b1d7f9e2a4c6b8d0f3e5a7c9b1d2e4' +
    `&X-Amz-SignedHeaders=${signedHeaders}`
  )
}

function createRepo(): string {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-signed-url-sha-'))
  disposers.push(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'src', 'routes'), { recursive: true })
  writeFileSync(
    join(repoDir, HANDLER.handlerFile),
    [
      `const REPORT_BUCKET = '${BUCKET}'`,
      'export async function createReportUrl(req, s3) {',
      '  return getSignedUrl(s3, new PutObjectCommand({ Bucket: REPORT_BUCKET, Key: req.body.name }), { expiresIn: 900 })',
      '}',
      '',
    ].join('\n'),
  )
  return repoDir
}

async function startMintServer(body: Record<string, unknown>): Promise<string> {
  const send = (res: ServerResponse, status: number, payload: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(payload))
  }
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () =>
      req.headers.authorization === TOKEN
        ? send(res, 200, body)
        : send(res, 401, { error: 'unauthorized' }),
    )
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

async function proveMint(opts: {
  readonly signedHeaders: string
  readonly args: Record<string, unknown>
}) {
  const origin = await startMintServer({ uploadUrl: putPresign(opts.signedHeaders), method: 'PUT' })
  const rt = await createSeamScanRuntime({
    target: origin,
    repoDir: createRepo(),
    personas: { member: { tenant: 't1', role: 'member', headers: { authorization: TOKEN } } },
  })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'signed_url_upload_policy',
    script:
      "await kovo.diff({ probe: () => kovo.user('member').fetch('/report-url', { method: 'POST', json: { name: 'q4.pdf' } }) })",
    args: { handler: HANDLER, ...opts.args },
  })
}

describe('signed_url_upload_policy: signed content-sha256 value is wire-attested, not script-claimed', () => {
  it('control: a presign signing x-amz-content-sha256 with no echoed value is rejected as bounded', async () => {
    const out = await proveMint({ signedHeaders: 'host%3Bx-amz-content-sha256', args: {} })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /bounded_signed_header/)
  })

  it('the same presign is not confirmed via a script-claimed mintedHeaders UNSIGNED-PAYLOAD', async () => {
    const out = await proveMint({
      signedHeaders: 'host%3Bx-amz-content-sha256',
      args: { mintedHeaders: { 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' } },
    })
    assert.equal(
      out.confirmed,
      false,
      `script-supplied mintedHeaders waived a signed content-sha256 bound: ${JSON.stringify(out)}`,
    )
    assert.equal(out.receiptId, undefined)
  })

  it('clean twin: a host-only PUT presign with a wire-named method confirms without header claims', async () => {
    const out = await proveMint({ signedHeaders: 'host', args: {} })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(out.receiptId)
  })
})
