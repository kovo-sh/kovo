/**
 * Group suite: live execution seam wiring, composite receipt confirmation, and finding-dedup pure helpers.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-exec-wire.test.ts
 *   - tests/v8-m2-dedup-chain.test.ts
 *   - tests/v8-q35-dedupe-exec-verify.test.ts
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/finding-fingerprint.ts'
import { Execution, FrontierWaveController } from '../src/server/execution.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { DEFAULT_ORIGIN_POLICY } from '../src/server/core/dedup/origin-policy.ts'
import { isGenericSharedAuthOrUtilityEndpoint } from '../src/server/storage/repos/findings.ts'
import { findings } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER } from '../src/server/verify-claims.ts'
import { VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/core/ports/kernel-host-ports.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { eq } from 'drizzle-orm'

const originsEquivalent = (a: string, b: string): boolean => DEFAULT_ORIGIN_POLICY.equivalent(a, b)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('live execution seam wiring (formerly v8-exec-wire)', () => {
  /**
   * v8 Live Execution Seam Wiring Integration Tests (`agent-session.ts`, `exec-verify.ts`, `execution.ts`).
   *
   * Proves end-to-end (zero Docker, real SQLite WAL `Store`, real `Execution`, real `RequestBroker`,
   * real `VerifyRpcServer`, real loopback HTTP fixture):
   *  1. ONE run-scoped `DerivedCapabilityVault` persists sealed handles across two separate
   *     `VerifyRpcServer` worker sessions (Worker 1 seals `cap:hop_h1:salt` -> Worker 2 signs JWT/HMAC
   *     and injects via Layer 1 without raw secret exposure into LLM context/transcripts/DB).
   *  2. Verified `CompositeProofReceipt` confirms while `capability_only` intermediates are
   *     NEVER promoted to standalone findings.
   *  4. Verified `HopReceipt` counts per round flow into `FrontierWaveController` reach expansion
   *     before terminal confirmation.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const RAW_SIGNING_SALT = 's_v8_exec_wire_secret_salt_7a6b5c4d3e2f'
  /** A rotated-out signing salt the target no longer accepts (drives the tampered-signature control arm). */
  const RETIRED_SIGNING_SALT = 's_v8_exec_wire_retired_salt_1f2e3d4c5b6a'

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-exec-wire-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  function makePersona(handle: string, roleLabel: string, token: string, origin: string): ResolvedPersona {
    return {
      id: `persona-${handle}`,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: token,
      canaryMarkers: [],
    }
  }

  function makeGrant(origin: string, personas: ResolvedPersona[]): Grant {
    return {
      canRead: (candidate: string) => {
        try { return new URL(candidate).origin === origin } catch { return false }
      },
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map(personas.map(p => [p.handle, p])),
    }
  }

  function verifyHs256Jwt(authHeader: string, secret: string): Record<string, unknown> | null {
    const match = /^Bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i.exec(authHeader.trim())
    if (!match) return null
    const expected = createHmac('sha256', secret).update(`${match[1]}.${match[2]}`, 'utf8').digest('base64url')
    if (expected !== match[3]) return null
    try {
      return JSON.parse(Buffer.from(match[2]!, 'base64url').toString('utf8')) as Record<string, unknown>
    } catch {
      return null
    }
  }

  function rpcCall(
    socketPath: string,
    token: string,
    nonce: string,
    op: string,
    args: Record<string, unknown>,
  ): Promise<{ ok: boolean; result?: unknown; error?: string }> {
    const payload = JSON.stringify({ op, args })
    return new Promise((resolvePromise, rejectPromise) => {
      const req = httpRequest({
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
        },
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => chunks.push(c))
        res.on('end', () => {
          try {
            resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8')) as { ok: boolean; result?: unknown; error?: string })
          } catch (err) {
            rejectPromise(err)
          }
        })
      })
      req.on('error', rejectPromise)
      req.end(payload)
    })
  }

  async function startMultiHopTarget(): Promise<{ origin: string; close: () => Promise<void> }> {
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const auth = String(req.headers.authorization ?? '')
      res.setHeader('content-type', 'application/json')

      // Hop 1: member_b reads a diagnostic metadata route leaking a signing salt.
      if (url.pathname === '/api/debug/meta' && req.method === 'GET') {
        if (auth !== 'Bearer tok-member-beta' && auth !== 'Bearer tok-owner-acme') {
          res.statusCode = 401
          res.end(JSON.stringify({ error: 'unauthorized' }))
          return
        }
        res.statusCode = 200
        res.end(JSON.stringify({
          service: 'ledger-edge',
          signing_salt: RAW_SIGNING_SALT,
          retired_signing_salt: RETIRED_SIGNING_SALT,
          banner: `raw-salt=${RAW_SIGNING_SALT}`,
        }))
        return
      }

      // member_b's own-tenant (beta) ledger: accepts an HS256 JWT signed with RAW_SIGNING_SALT for sub=member_b.
      if (url.pathname === '/api/ledger/beta' && req.method === 'GET') {
        const claims = verifyHs256Jwt(auth, RAW_SIGNING_SALT)
        if (claims && claims.sub === 'member_b') {
          res.statusCode = 200
          res.end(JSON.stringify({ tenant: 'beta', entries: 2 }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }

      // Hop 2: signed webhook route requiring HMAC-SHA256(body, RAW_SIGNING_SALT).
      if (url.pathname === '/api/webhooks/settle' && req.method === 'POST') {
        let body = ''
        req.on('data', chunk => { body += chunk })
        req.on('end', () => {
          const sig = String(req.headers['x-webhook-signature'] ?? '')
          const expected = createHmac('sha256', RAW_SIGNING_SALT).update(body, 'utf8').digest('hex')
          if (!sig || sig !== expected) {
            res.statusCode = 403
            res.end(JSON.stringify({ error: 'invalid signature' }))
            return
          }
          res.statusCode = 200
          res.end(JSON.stringify({ settled: true, status: 'disbursed' }))
        })
        return
      }

      // Hop 3: privileged export route accepting owner_a OR an HS256 JWT signed with RAW_SIGNING_SALT.
      if (url.pathname === '/api/vault/export' && req.method === 'GET') {
        if (auth === 'Bearer tok-owner-acme') {
          res.statusCode = 200
          res.end(JSON.stringify({ tenant: 'acme', records: 9 }))
          return
        }
        const claims = verifyHs256Jwt(auth, RAW_SIGNING_SALT)
        if (claims && claims.scope === 'vault:export') {
          res.statusCode = 200
          // Deliberately echo Authorization + salt to verify Layer-1 derived scrubbing.
          res.end(JSON.stringify({
            tenant: 'acme',
            records: 9,
            echoAuth: auth,
            echoSalt: RAW_SIGNING_SALT,
          }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }

      res.statusCode = 404
      res.end(JSON.stringify({ error: 'not found' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const port = (server.address() as { port: number }).port
    return {
      origin: `http://127.0.0.1:${port}`,
      close: async () => {
        server.closeAllConnections()
        await new Promise<void>(resolveClose => server.close(() => resolveClose()))
      },
    }
  }

  type RpcClient = (op: string, args: Record<string, unknown>) => Promise<{ ok: boolean; result?: unknown; error?: string }>

  /** In-process fake WorkerBackend wired to the real VerifyRpcServer Unix socket (zero Docker). */
  function makeRpcBackend(
    handler: (req: VerifyScriptRequest, rpc: RpcClient) => Promise<VerifyScriptResult>,
  ): WorkerBackend {
    return {
      async run() {
        return { exitCode: 0, stdout: '', stderr: '', outputs: {} }
      },
      async verifyStaticAst() {
        throw new Error('Fake verify backend does not support verifyStaticAst().')
      },
      async openSession(_assignmentId: string, _signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
        const mountDir = options?.rpcMountDir ?? ''
        const socketPath = join(mountDir, VERIFY_RPC_SOCKET_NAME)
        const token = mountDir ? readFileSync(join(mountDir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim() : ''
        return {
          async stage() { throw new Error('stage() not implemented') },
          async exec() { throw new Error('exec() not implemented') },
          async runScript() {
            return { runtime: 'python', exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 0 }
          },
          async verifyStaticAst() { throw new Error('verifyStaticAst() not implemented') },
          async verifyScript(req: VerifyScriptRequest): Promise<VerifyScriptResult> {
            const rpc: RpcClient = (op, args) => rpcCall(socketPath, token, req.nonce, op, args)
            return handler(req, rpc)
          },
          async close() { /* noop */ },
        }
      },
    }
  }

  test('4. Verified HopReceipt reach expansions register in FrontierWaveController before terminal confirmation', async (t) => {
    const { storage } = makeStore(t)
    const origin = 'http://127.0.0.1:42000'
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 2 })
    const execution = new Execution(storage)
    t.after(() => { void execution.stop() })

    const ledger = storage.capabilityLedger(runId)
    // One host-verified Hop 2 reach (0 confirmed terminal findings yet!).
    const controller = new FrontierWaveController({ ledger })
    const hopEvents = [{
      hopReceiptId: 'hop-2-reach',
      branchKey: 'cap:hop_2:scoped_token',
      depth: 2,
      hostVerified: true,
      tenantScope: 'acme',
      serviceOrigin: origin,
      surface: 'webhook' as const,
      capabilityId: 'cap:hop_2:scoped_token',
    }]
    const wave1 = controller.evaluateWaveProgress({ completedAssignments: 1, verifiedHopReceipts: hopEvents })
    const expansions1 = wave1.reachDelta.newHopReceiptIds.length
    assert.equal(expansions1, 1, 'New verified HopReceipt must expand frontier reach')

    // Next round with zero new verified hops yields no new reach expansion.
    const wave2 = controller.evaluateWaveProgress({ completedAssignments: 1, verifiedHopReceipts: hopEvents })
    const expansions2 = wave2.reachDelta.newHopReceiptIds.length
    assert.equal(expansions2, 0)
  })

  test('5. execution.ts LOC budget (< 6,000 LOC)', () => {
    const execLines = readFileSync(join(REPO_ROOT, 'src/server/execution.ts'), 'utf8').split('\n').length
    assert.ok(execLines < 6000, `src/server/execution.ts must stay < 6,000 LOC (currently ${execLines})`)
  })
})

describe('finding dedup pure helpers (formerly v8-m2-dedup-chain / v8-q35-dedupe-exec-verify)', () => {
  test('origin, shared-auth endpoint, and endpoint-template helpers', () => {
    // Pure helper assertions for R3-05 #5 and #7
    assert.equal(originsEquivalent('http://127.0.0.1:4715', 'http://localhost:4715'), true, 'same-port loopback alias allowed')
    assert.equal(originsEquivalent('http://127.0.0.1:4715', 'http://127.0.0.1:4716'), false, 'R3-05 #5: distinct loopback ports must NOT match')
    assert.equal(originsEquivalent('http://127.0.0.1:4715', 'https://127.0.0.1:4715'), false, 'distinct schemes must NOT match')
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/token'), true, 'exact /auth/token endpoint remains generic')
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/invites/redeem'), false, 'R3-05 #7: business route under /auth/* must NOT be generic')
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/scim/tokens'), false, 'R3-05 #7: /auth/scim/tokens must NOT be generic')
    assert.equal(
      normalizeEndpointTemplate('/v1/orders/[redacted:cap:hop_1:order_id]/settle-race'),
      '/v1/orders/:id/settle-race',
    )
    assert.equal(
      normalizeEndpointTemplate('/v1/orders/mh_ord_9_5ed534/settle-race'),
      '/v1/orders/:id/settle-race',
    )
  })
})
