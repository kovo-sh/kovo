/**
 * Signed-URL handler witness custody: the white-box handler witness (`handlerFile`, `handlerSymbol`,
 * `missingSizeBoundInSource`, `allowedBuckets`) is host-attested over the mounted repo, never relayed from script args.
 * A fabricated handler, script-chosen buckets, or a black-box run (no repo) never confirms; a real handler in the
 * mounted repo still confirms (clean twin, 0 FN). Runs through `createSeamScanRuntime` -> prove host -> kernel.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { attestedPersonas, fakeBrokerPersonaAttestation } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

const TOKEN = 'Bearer upload-member-token-5550001111'

/** An unbounded (no signed content-length) S3 SigV4 PUT URL on `bucket`, signed one minute ago. */
function presignedUrl(bucket: string): string {
  const amzDate = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  return (
    `https://${bucket}.s3.us-east-1.amazonaws.com/user-uploads/report.bin` +
    '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=AKIAREALUPLOADKEY999%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${amzDate}&X-Amz-Expires=900` +
    '&X-Amz-Signature=9f2c8b4e1a7d6035c8e2f4a9b1d7e3c5a6f8b2d4e9c1a3f5b7d9e2c4a6f8b0d1' +
    '&X-Amz-SignedHeaders=host%3Bcontent-type'
  )
}

async function startMintServer(bucket: string): Promise<string> {
  const send = (res: ServerResponse, status: number, body: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () =>
      req.headers.authorization === TOKEN
        ? send(res, 200, { uploadUrl: presignedUrl(bucket), method: 'PUT' })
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

async function proveWith(opts: {
  readonly mintedBucket: string
  readonly repoBucket: string | null
  readonly handler: unknown
}) {
  const origin = await startMintServer(opts.mintedBucket)
  const repo = opts.repoBucket === null ? null : createSignedUrlHandlerRepo(opts.repoBucket)
  if (repo) disposers.push(repo.dispose)
  const rt = await createSeamScanRuntime({
    target: origin,
    ...(repo === null ? {} : { repoDir: repo.repoDir }),
    personas: { member: { tenant: 't1', role: 'member', headers: { authorization: TOKEN } } },
  })
  disposers.push(() => rt.dispose())
  // A cell always mounts source; the kernel port bound without it must still refuse.
  const sourceless =
    repo === null
      ? buildCodingSwarmRuntimeFromSeam(
          { ...rt.cell.seam, v9RepoDir: null },
          { id: rt.cell.run.id },
        )
      : null
  if (sourceless) disposers.push(() => sourceless.close())
  return (sourceless?.runtime ?? rt).kernel.runProofScript({
    oracle: 'signed_url_upload_policy',
    script:
      "await kovo.probe(() => kovo.user('member').fetch('/presign', { method: 'POST', json: { filename: 'report.bin' } }))",
    args: { handler: opts.handler, mintedMethod: 'PUT' },
  })
}

describe('signed_url_upload_policy: handler witness is host-attested', () => {
  it('a fabricated handler (file absent from the mounted repo) never confirms', async () => {
    const out = await proveWith({
      mintedBucket: 'uploads-bucket',
      repoBucket: 'uploads-bucket',
      handler: {
        handlerFile: 'src/none.ts',
        handlerSymbol: 'none',
        missingSizeBoundInSource: true,
        allowedBuckets: ['uploads-bucket'],
      },
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'signed_url_policy_malformed_input')
    assert.equal(out.failedStage, 'signed_url_handler_unattested')
    assert.match(out.hint ?? '', /handler_file_unreadable/)
    assert.equal(out.receiptId, undefined)
  })

  it('script-chosen allowedBuckets are ignored: the attested source bucket scopes the minted URL', async () => {
    const out = await proveWith({
      mintedBucket: 'uploads-bucket',
      repoBucket: 'archive-bucket',
      handler: { ...SIGNED_URL_HANDLER_REF, allowedBuckets: ['uploads-bucket'] },
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.reasonCode ?? '', /bucket_not_in_allowlist/)
    assert.equal(out.receiptId, undefined)
  })

  it('a black-box run (no mounted repo) fails closed even for a well-formed handler claim', async () => {
    const out = await proveWith({
      mintedBucket: 'uploads-bucket',
      repoBucket: null,
      handler: {
        ...SIGNED_URL_HANDLER_REF,
        missingSizeBoundInSource: true,
        allowedBuckets: ['uploads-bucket'],
      },
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.failedStage, 'signed_url_handler_unattested')
    assert.match(out.hint ?? '', /no_source_repo/)
  })

  it('clean twin: the real handler in the mounted repo still confirms the unbounded URL', async () => {
    const out = await proveWith({
      mintedBucket: 'uploads-bucket',
      repoBucket: 'uploads-bucket',
      handler: SIGNED_URL_HANDLER_REF,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(out.receiptId)
    // `unauthenticatedMint` is host-derived from the broker wire (credentialed member mint), never a script claim.
    assert.match(JSON.stringify(out.receipt), /"unauthenticatedMint":false/)
  })
})

describe('signed_url_upload_policy: Gate-6 zero-LLM retest attests over the lab workspace (mode parity)', () => {
  const ORIGIN = 'http://127.0.0.1:9'
  const retestWith = (sanitizedRepoDir: string | null) => {
    const artifact = buildPersistedProveArtifact({
      proof: {
        oracle: 'signed_url_upload_policy',
        script:
          "await kovo.probe(() => kovo.user('alice').fetch('/presign', { method: 'POST', json: { filename: 'r.bin' } }))",
        args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' },
      },
      targetOrigin: ORIGIN,
      personas: [
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      createdAt: 0,
    })
    const body = JSON.stringify({ uploadUrl: presignedUrl('uploads-bucket'), method: 'PUT' })
    const broker = {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string }) => ({
        ...req,
        finalOrigin: req.origin,
        redirectOrigins: [],
        personaHandle: 'alice',
        ...fakeBrokerPersonaAttestation('alice'),
        status: 200,
        mediaType: 'application/json',
        reqHeaders: { authorization: TOKEN },
        respHeaders: { 'content-type': 'application/json' },
        setCookies: [],
        bodyPreview: body,
        body,
        bodySha256: '',
        bodyBytes: body.length,
        bodyTruncated: false,
        durationMs: 1,
      }),
      releaseRoundSessionJar: () => 0,
    }
    const grant = {
      personas: new Map([['alice', { handle: 'alice', tenantRef: 't-a', privilege: 'member' }]]),
    }
    const deps = gate6ProveRetestDeps({
      runId: 'g6-signed-url',
      broker: broker as never,
      grant: grant as never,
      artifact,
      sanitizedRepoDir,
    })
    return retestProveScript(artifact, deps)
  }

  it('the lab sanitized repo re-attests the handler: the unpatched mint reproduces', async () => {
    const repo = createSignedUrlHandlerRepo('uploads-bucket')
    disposers.push(repo.dispose)
    const res = await retestWith(repo.repoDir)
    assert.equal(res.verdict, 'reproduced', JSON.stringify(res))
  })

  it('no lab workspace fails closed (inconclusive, never a false fixed)', async () => {
    const res = await retestWith(null)
    assert.equal(res.verdict, 'inconclusive', JSON.stringify(res))
    assert.equal(res.settled?.failedStage, 'signed_url_handler_unattested')
    assert.match(res.settled?.hint ?? '', /no_source_repo:gate6_lab_no_sanitized_repo/)
  })
})
