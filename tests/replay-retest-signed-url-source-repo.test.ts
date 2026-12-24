/**
 * Verify-Fix replay retest of a persisted `signed_url_upload_policy` prove artifact: the retest mounts the project
 * repos mount (`reposDir`) through the same white-box root resolution as the agentic seam, so the handler witness
 * re-attests and the unpatched mint reproduces. With no mounted repo the source witness fails closed (inconclusive,
 * never `fixed`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, renameSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import '../src/server/remediation/github-connector.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { retestReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'
import { attestedPersonas, fakeBrokerPersonaAttestation } from './helpers/prove-host-test-ports.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:9'
const TOKEN = 'Bearer upload-member-token-5550001111'

/** An unbounded (no signed content-length) S3 SigV4 PUT URL, signed one minute ago. */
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

/** The unpatched mint endpoint: every presign returns an unbounded PUT URL on the handler's bucket. */
const broker = {
  executeHttp: async (req: { origin: string; method: string; pathAndQuery: string }) => {
    const body = JSON.stringify({ uploadUrl: presignedUrl('uploads-bucket'), method: 'PUT' })
    return {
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
    }
  },
  releaseRoundSessionJar: () => 0,
}

const grant = {
  origin: ORIGIN,
  tier: 2,
  canRead: (o: string) => o === ORIGIN,
  audit: () => undefined,
  personas: new Map([['alice', { handle: 'alice', tenantRef: 't-a', privilege: 'member' }]]),
} as unknown as Grant

test('Verify-Fix retest of a signed-URL artifact attests over the repos mount; no repo fails closed', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-replay-signed-url-'))
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN], environment: 'local-lab' })
  const findingId = randomUUID()
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'signed_url_upload_policy',
      script:
        "await kovo.diff({ probe: () => kovo.http('alice', '/presign', { method: 'POST', json: { filename: 'r.bin' } }) })",
      args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' },
    },
    targetOrigin: ORIGIN,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))

  // A project repos mount (`<reposDir>/<owner>/<repo>`) holding the single mint-handler checkout.
  const reposDir = join(dir, 'repos')
  mkdirSync(join(reposDir, 'owner-a'), { recursive: true })
  const repo = createSignedUrlHandlerRepo('uploads-bucket')
  t.after(repo.dispose)
  renameSync(repo.repoDir, join(reposDir, 'owner-a', 'uploads-svc'))

  const retest = (repos: string | undefined) =>
    retestReplaySpec({
      spec: { kind: 'http_chain', origin: ORIGIN, steps: [] },
      broker: broker as never,
      backend: {} as WorkerBackend,
      grant,
      signal: AbortSignal.timeout(4_000),
      storage,
      runId,
      findingId,
      ...(repos !== undefined ? { reposDir: repos } : {}),
    })

  const mounted = await retest(reposDir)
  assert.equal(mounted.verdict, 'reproduced', JSON.stringify(mounted.replay.outcome))
  assert.equal(mounted.replay.verdict, 'confirmed')

  for (const repos of [undefined, join(dir, 'empty-repos')]) {
    const res = await retest(repos)
    assert.equal(res.verdict, 'inconclusive', JSON.stringify(res.replay.outcome))
    // Same artifact, broker and grant as the mounted run: only the source checkout differs, so the handler
    // witness is what rejects the round (never a false `fixed`).
    assert.equal(res.replay.verdict, 'inconclusive')
    assert.equal(res.replay.evidencePayload.reasonCode, 'retest_rejected_integrity')
  }
})
