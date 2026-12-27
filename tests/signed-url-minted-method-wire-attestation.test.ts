/**
 * Signed-URL upload intent must be a wire fact, not a script claim. An S3 SigV4 presign with
 * `X-Amz-SignedHeaders=host` is byte-identical for GET and PUT (the method lives only in the signed canonical
 * request), so a mint response carrying such a URL and no method field shows no upload intent on the wire.
 * A proof script that asserts `kovo.args.mintedMethod = 'PUT'` over a GET download presign must not confirm an
 * unbounded upload URL; the clean twin whose mint response itself names `method: 'PUT'` still confirms.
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

const TOKEN = 'Bearer download-member-token-5550002222'
const BUCKET = 'reports-bucket'
const HANDLER = { handlerFile: 'src/routes/reports.ts', handlerSymbol: 'createReportUrl' } as const

/** S3 SigV4 presign signing only `host`: the same bytes whether the signer chose GET or PUT. */
function hostOnlyPresign(): string {
  const amzDate = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  return (
    `https://${BUCKET}.s3.us-east-1.amazonaws.com/reports/q4.pdf` +
    '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=AKIAREALREPORTKEY99%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${amzDate}&X-Amz-Expires=900` +
    '&X-Amz-Signature=4b7e1c9a2f6d3058e1a7c4b9d2f6e3a8c5b1d7f9e2a4c6b8d0f3e5a7c9b1d2e4' +
    '&X-Amz-SignedHeaders=host'
  )
}

/** White-box checkout whose handler presigns with the given SDK command (bucket literal is attested). */
function createRepo(command: 'GetObjectCommand' | 'PutObjectCommand'): string {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-signed-url-method-'))
  disposers.push(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'src', 'routes'), { recursive: true })
  writeFileSync(
    join(repoDir, HANDLER.handlerFile),
    [
      `const REPORT_BUCKET = '${BUCKET}'`,
      'export async function createReportUrl(req, s3) {',
      `  return getSignedUrl(s3, new ${command}({ Bucket: REPORT_BUCKET, Key: req.body.name }), { expiresIn: 900 })`,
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
  readonly command: 'GetObjectCommand' | 'PutObjectCommand'
  readonly responseBody: Record<string, unknown>
}) {
  const origin = await startMintServer(opts.responseBody)
  const rt = await createSeamScanRuntime({
    target: origin,
    repoDir: createRepo(opts.command),
    personas: { member: { tenant: 't1', role: 'member', headers: { authorization: TOKEN } } },
  })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'signed_url_upload_policy',
    script:
      "await kovo.diff({ probe: () => kovo.user('member').fetch('/report-url', { method: 'POST', json: { name: 'q4.pdf' } }) })",
    args: { handler: HANDLER, mintedMethod: 'PUT' },
  })
}

describe('signed_url_upload_policy: upload intent is wire-attested, not script-claimed', () => {
  it('a host-only GET download presign with no response method is not confirmed via mintedMethod PUT', async () => {
    const out = await proveMint({
      command: 'GetObjectCommand',
      responseBody: { url: hostOnlyPresign() },
    })
    assert.equal(
      out.confirmed,
      false,
      `script-supplied mintedMethod alone confirmed a GET download presign: ${JSON.stringify(out)}`,
    )
    assert.equal(out.receiptId, undefined)
  })

  it('clean twin: the mint response itself names method PUT for the same URL shape and still confirms', async () => {
    const out = await proveMint({
      command: 'PutObjectCommand',
      responseBody: { uploadUrl: hostOnlyPresign(), method: 'PUT' },
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(out.receiptId)
  })
})
