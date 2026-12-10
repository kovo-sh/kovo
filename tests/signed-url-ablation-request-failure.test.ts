/**
 * Signed-URL key_traversal: a planned in-prefix ablation request that fails on the wire (socket reset)
 * must reject with `signed_url_ablation_unusable` instead of being treated as "no ablation planned".
 * Clean twin: the same loopback fixture answering the ablation keeps the confirmed verdict.
 *
 * Defensive QA framing: loopback fixture only; no real cloud storage is contacted.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'

import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface RpcResp {
  ok: boolean
  result?: unknown
  error?: string
}

interface SignedUrlProof {
  confirmed: boolean
  rejectedBy: string | null
  missingEvidence: string[]
  ablationFailure?: { event: string; errorClass: string }
  evidence: Record<string, unknown>
}

function rpcCall(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResp> {
  return new Promise((resolvePromise, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', chunk => {
          data += chunk
        })
        res.on('end', () => {
          try {
            resolvePromise(JSON.parse(data) as RpcResp)
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

function makeGrant(origin: string): Grant {
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map(),
    secrets: [],
  }
}

function gcsUrl(objectPath: string, seed: string): string {
  const sig = createHash('sha256').update(seed, 'utf8').digest('hex')
  return (
    `https://storage.googleapis.com/fixture-bucket/${objectPath}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
    '&X-Goog-Credential=sa%40proj.iam.gserviceaccount.com&X-Goog-Date=20261126T000000Z' +
    `&X-Goog-Expires=900&X-Goog-SignedHeaders=content-type%3Bhost&X-Goog-Signature=${sig}`
  )
}

/** Presign fixture: control in `uploads/`, traversal probe escapes it, ablation (`_kovo_` marker) is reset or answered. */
async function startPresignFixture(resetAblation: boolean): Promise<{
  origin: string
  ablationRequests: () => number
  close: () => Promise<void>
}> {
  let ablationHits = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as {
        extension?: string
      }
      const ext = String(parsed.extension ?? 'png')
      let uploadUrl: string
      if (ext.includes('..')) {
        uploadUrl = gcsUrl('escaped-object.json', 'probe-escape')
      } else if (ext.includes('_kovo_')) {
        ablationHits += 1
        if (resetAblation) {
          req.socket.destroy()
          return
        }
        uploadUrl = gcsUrl('uploads/ablation-object.png', 'ablation-in-prefix')
      } else {
        uploadUrl = gcsUrl('uploads/control-object.png', 'control-benign')
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ uploadUrl, method: 'PUT' }))
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const port = (srv.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    ablationRequests: () => ablationHits,
    close: () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  }
}

async function runSignedUrlMint(
  t: test.TestContext,
  resetAblation: boolean,
): Promise<{ proof: SignedUrlProof; ablationRequests: number }> {
  const fixture = await startPresignFixture(resetAblation)
  t.after(() => fixture.close())
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: makeGrant(fixture.origin),
    runId: `run-signed-url-ablation-${resetAblation ? 'reset' : 'ok'}`,
    assignmentId: 'asg-signed-url-ablation',
    targetOrigins: [fixture.origin],
  })
  await rpc.start()
  t.after(() => rpc.close())
  const resp = await rpcCall(rpc, 'prove.signedUrlMint', {
    route: '/generate-upload-url',
    method: 'POST',
    controlBody: { extension: 'png' },
    probeBody: { extension: 'png/../../escaped-object.json' },
  })
  assert.equal(resp.ok, true, `RPC failed: ${resp.error ?? ''}`)
  return { proof: resp.result as SignedUrlProof, ablationRequests: fixture.ablationRequests() }
}

test('a reset on the planned in-prefix ablation request rejects as an unusable ablation', async t => {
  const { proof, ablationRequests } = await runSignedUrlMint(t, true)
  assert.ok(ablationRequests >= 1, 'the auto ablation must have been planned and sent')
  assert.equal(proof.confirmed, false)
  assert.equal(proof.rejectedBy, 'signed_url_ablation_unusable')
  assert.deepEqual(proof.missingEvidence, ['in_prefix_ablation_control'])
  assert.equal(proof.ablationFailure?.event, 'signed_url_ablation_request_failed')
  assert.ok(proof.ablationFailure?.errorClass, 'failure event must carry the error class')
})

test('clean twin: the same fixture answering the ablation keeps the confirmed key_traversal verdict', async t => {
  const { proof, ablationRequests } = await runSignedUrlMint(t, false)
  assert.equal(ablationRequests, 1)
  assert.equal(proof.confirmed, true)
  assert.equal(proof.rejectedBy, null)
  assert.equal(proof.ablationFailure, undefined)
  assert.equal(proof.evidence.ablationVerifiedInPrefix, true)
})
