import assert from 'node:assert/strict'
import { statSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { OriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  createCodingProveHost,
  createSwarmRpcLineHandler,
  createSwarmRpcServer,
  DEFAULT_PROVE_DIALECTS_CATALOG,
  MAX_RPC_FRAME_BYTES,
  parseProveDialectsCatalog,
  PROVE_DIALECTS_SCHEMA,
  CANONICAL_PROVE_ORACLES,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const disposers: Array<() => Promise<void> | void> = []
const processEmitAtLoad = process.emit
after(async () => {
  for (const fn of disposers.reverse()) {
    try {
      await fn()
    } catch {
      // Best-effort test teardown.
    }
  }
})

async function startLoopback(
  handler: (req: IncomingMessage, res: ServerResponse, body: string) => void | Promise<void>,
): Promise<{ origin: string; close: () => Promise<void> }> {
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      Promise.resolve(handler(req, res, body)).catch(err => {
        if (!res.headersSent) {
          res.writeHead(500, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: String(err) }))
        }
      })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  const origin = `http://127.0.0.1:${addr.port}`
  const close = () => new Promise<void>(resolve => srv.close(() => resolve()))
  disposers.push(close)
  return { origin, close }
}

function sendUnixRpc(socketPath: string, payload: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = createConnection(socketPath)
    let buf = ''
    sock.once('error', reject)
    sock.on('data', chunk => {
      buf += chunk.toString('utf8')
      const nl = buf.indexOf('\n')
      if (nl !== -1) {
        const line = buf.slice(0, nl)
        sock.end()
        resolve(line)
      }
    })
    sock.once('connect', () => {
      sock.write(payload)
    })
  })
}

describe('parseProveDialectsCatalog fail-closed validation', () => {
  it('loads default catalog with kovo-prove-dialects/v1 schema', () => {
    assert.equal(DEFAULT_PROVE_DIALECTS_CATALOG.schema, PROVE_DIALECTS_SCHEMA)
    assert.ok(DEFAULT_PROVE_DIALECTS_CATALOG.dialects.length >= 6)
    assert.ok(DEFAULT_PROVE_DIALECTS_CATALOG.byId.has('tenancy_read'))
  })

  it('rejects wrong schema, unknown keys, duplicate ids, and invalid mintKinds', () => {
    assert.throws(() => parseProveDialectsCatalog(null), /plain object/)
    assert.throws(
      () => parseProveDialectsCatalog({ schema: 'wrong/v0', dialects: [] }),
      /schema must equal/,
    )
    assert.throws(
      () =>
        parseProveDialectsCatalog({
          schema: PROVE_DIALECTS_SCHEMA,
          dialects: [],
          extraKey: true,
        }),
      /unknown top-level key/,
    )
    assert.throws(
      () =>
        parseProveDialectsCatalog({
          schema: PROVE_DIALECTS_SCHEMA,
          dialects: [
            {
              id: 'a',
              oracle: 'tenancy_canary',
              mode: 'read',
              mintKinds: ['victimCanary'],
              requiresAnonControl: true,
              bogus: 1,
            },
          ],
        }),
      /unknown key/,
    )
    assert.throws(
      () =>
        parseProveDialectsCatalog({
          schema: PROVE_DIALECTS_SCHEMA,
          dialects: [
            {
              id: 'dup',
              oracle: 'tenancy_canary',
              mode: 'read',
              mintKinds: ['victimCanary'],
              requiresAnonControl: true,
            },
            {
              id: 'dup',
              oracle: 'tenancy_canary',
              mode: 'write',
              mintKinds: ['victimCanary'],
              requiresAnonControl: true,
            },
          ],
        }),
      /duplicate dialect id/,
    )
    assert.throws(
      () =>
        parseProveDialectsCatalog({
          schema: PROVE_DIALECTS_SCHEMA,
          dialects: [
            {
              id: 'bad-mint',
              oracle: 'tenancy_canary',
              mode: 'read',
              mintKinds: ['notARealMintKind'],
              requiresAnonControl: true,
            },
          ],
        }),
      /invalid mintKind/,
    )
  })
})

describe('Multi-origin allowedOrigins, OriginBudgetBreaker, Origin parity, and kernel diagnostics', () => {
  it('allows approved sibling origins, blocks unapproved origins, and quarantines a tarpit origin', async () => {
    const primary = await startLoopback((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          origin: 'primary',
          method: req.method,
          originHeader: req.headers.origin ?? null,
        }),
      )
    })
    const sibling = await startLoopback((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ origin: 'sibling' }))
    })
    const unapproved = await startLoopback((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ origin: 'unapproved' }))
    })

    let fakeNow = 1_000
    const breaker = new OriginBudgetBreaker({
      tarpitConsecutiveTimeouts: 2,
      tarpitThresholdMs: 50,
      now: () => fakeNow,
    })

    const rt = createKovoScanRuntime({
      target: primary.origin,
      allowedOrigins: [primary.origin, sibling.origin],
      originBudgetBreaker: breaker,
      nowMs: () => fakeNow,
      personas: {
        alice: {
          cookies: { sid: 'alice-cookie-secret-9988' },
          tenant: 'tenant-a',
          role: 'admin',
        },
      },
      fetchImpl: async (input, init) => {
        const url = input instanceof Request ? input.url : String(input)
        if (url.startsWith(sibling.origin) && url.includes('/tarpit')) {
          const timeoutErr = new Error('request timed out')
          timeoutErr.name = 'TimeoutError'
          throw timeoutErr
        }
        return fetch(input, init)
      },
    })
    disposers.push(() => rt.dispose())

    assert.deepEqual(rt.allowedOrigins, [primary.origin, sibling.origin])
    assert.ok(rt.kernel.listOracles().includes('cross_tenant_read'))
    assert.ok(rt.kernel.listOracles().includes('query_differential'))

    // Cookie-authenticated non-GET auto-injects same-origin Origin header
    const postRes = await rt.broker.send('alice', {
      method: 'POST',
      url: '/items',
      body: JSON.stringify({ name: 'test' }),
    })
    assert.equal(JSON.parse(postRes.body).originHeader, primary.origin)

    // skipOrigin: true suppresses automatic Origin injection
    const skipRes = await rt.broker.send('alice', {
      method: 'POST',
      url: '/items',
      body: JSON.stringify({ name: 'test' }),
      skipOrigin: true,
    })
    assert.equal(JSON.parse(skipRes.body).originHeader, null)

    // Approved sibling origin works
    const sibRes = await rt.broker.send('alice', {
      method: 'GET',
      url: `${sibling.origin}/ok`,
    })
    assert.equal(sibRes.status, 200)

    // Unapproved origin fails closed
    await assert.rejects(
      () =>
        rt.broker.send('alice', {
          method: 'GET',
          url: `${unapproved.origin}/denied`,
        }),
      /off-scope origin/,
    )

    // Two consecutive timeouts quarantine the sibling tarpit origin without stalling primary
    await assert.rejects(
      () =>
        rt.broker.send('alice', {
          method: 'GET',
          url: `${sibling.origin}/tarpit`,
        }),
      /timed out/,
    )
    await assert.rejects(
      () =>
        rt.broker.send('alice', {
          method: 'GET',
          url: `${sibling.origin}/tarpit`,
        }),
      /timed out/,
    )
    assert.equal(breaker.isQuarantined(sibling.origin), true)
    await assert.rejects(
      () => rt.broker.send('alice', { method: 'GET', url: `${sibling.origin}/ok` }),
      /origin_quarantined/,
    )
    const primaryStillHealthy = await rt.broker.send('alice', {
      method: 'GET',
      url: '/health',
    })
    assert.equal(primaryStillHealthy.status, 200)

    // kernel.prove preserves exact kernel rejection reason (never erasing to generic 'kernel_rejected')
    const exId = primaryStillHealthy.headers['x-kovo-exchange-id']!
    const proveRes = await rt.kernel.prove({
      oracle: 'bola',
      hypothesis: 'unsubstantiated single GET',
      evidenceRefs: [exId],
    })
    assert.equal(proveRes.confirmed, false)
    assert.notEqual(proveRes.reasonCode, 'kernel_rejected')
    assert.ok(proveRes.reasonCode.length > 0)
  })
})

describe('SwarmRpcServer auth, frame ceiling, socket permissions, scrubbing, and stdio fallback', () => {
  it('enforces bearer token auth, MAX_RPC_FRAME_BYTES, 0600 perms, scrubbing, and handleRpcLine', async () => {
    const secretCookie = 'kovo-super-secret-session-cookie-value-777'
    const workerToken = 'kovo-worker-bearer-token-abc123456'
    const app = await startLoopback((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, echoedSecret: secretCookie }))
    })

    const socketPath = join(tmpdir(), `kovo-rpc-test-${process.pid}-${Date.now()}.sock`)
    const rt = createKovoScanRuntime({
      target: app.origin,
      personas: {
        userA: {
          cookies: { session: secretCookie },
          tenant: 'tenant-a',
          role: 'member',
        },
      },
      rpcSocketPath: socketPath,
      rpcWorkerTokens: { 'worker-1': workerToken },
    })
    disposers.push(() => rt.dispose())

    assert.ok(rt.rpcServer !== null)
    await rt.rpcServer.listen()
    const mode = statSync(socketPath).mode & 0o777
    assert.equal(mode, 0o600, 'Unix socket must be owner-only 0600')

    // Missing token -> unauthorized
    const noAuthRaw = await sendUnixRpc(
      socketPath,
      `${JSON.stringify({ id: '1', method: 'prove.list' })}\n`,
    )
    const noAuth = JSON.parse(noAuthRaw)
    assert.equal(noAuth.ok, false)
    assert.equal(noAuth.error.code, 'unauthorized')

    // Wrong token -> unauthorized
    const badAuthRaw = await sendUnixRpc(
      socketPath,
      `${JSON.stringify({ id: '2', workerId: 'worker-1', token: 'wrong-token', method: 'prove.list' })}\n`,
    )
    const badAuth = JSON.parse(badAuthRaw)
    assert.equal(badAuth.ok, false)
    assert.equal(badAuth.error.code, 'unauthorized')

    // Valid token -> prove.list succeeds
    const listRaw = await sendUnixRpc(
      socketPath,
      `${JSON.stringify({ id: '3', workerId: 'worker-1', token: `Bearer ${workerToken}`, method: 'prove.list' })}\n`,
    )
    const listResp = JSON.parse(listRaw)
    assert.equal(listResp.ok, true)
    assert.ok(Array.isArray(listResp.result.oracles))
    assert.ok(listResp.result.oracles.includes('cross_tenant_read'))

    // Credential scrubbing on http.send reply
    const httpRaw = await sendUnixRpc(
      socketPath,
      `${JSON.stringify({
        id: '4',
        workerId: 'worker-1',
        token: workerToken,
        method: 'http',
        params: { persona: 'userA', method: 'GET', url: '/echo' },
      })}\n`,
    )
    assert.equal(httpRaw.includes(secretCookie), false, 'persona cookie must be scrubbed')
    assert.equal(httpRaw.includes(workerToken), false, 'worker token must be scrubbed')
    const httpResp = JSON.parse(httpRaw)
    assert.equal(httpResp.ok, true)
    assert.equal(httpResp.result.status, 200)

    // Board read / post / claim via stdio-mux pure handleRpcLine
    const postLine = await rt.rpcServer.handleRpcLine(
      JSON.stringify({
        id: '5',
        workerId: 'worker-1',
        token: workerToken,
        method: 'board.post',
        params: { kind: 'note', body: { path: '/items' } },
      }),
    )
    assert.equal(JSON.parse(postLine).ok, true)
    const readLine = await rt.rpcServer.handleRpcLine(
      JSON.stringify({
        id: '6',
        workerId: 'worker-1',
        token: workerToken,
        method: 'board.read',
      }),
    )
    assert.equal(JSON.parse(readLine).result.entries.length, 1)
    const claimLine = await rt.rpcServer.handleRpcLine(
      JSON.stringify({
        id: '7',
        workerId: 'worker-1',
        token: workerToken,
        method: 'board.claim',
        params: { key: 'route:/items' },
      }),
    )
    assert.equal(JSON.parse(claimLine).result.claimed, true)

    // Oversized frame rejected fail-closed both in handleRpcLine and on socket
    const smallHandler = createSwarmRpcLineHandler({
      workerTokens: { w: workerToken },
      sendHttp: rt.broker.send,
      proveHost: {
        listOracles: () => rt.kernel.listOracles(),
        runProofScript: inp => rt.kernel.runProofScript(inp),
      },
      maxFrameBytes: 128,
    })
    const bigLine = await smallHandler('x'.repeat(256))
    assert.equal(JSON.parse(bigLine).error.code, 'frame_too_large')
    assert.ok(MAX_RPC_FRAME_BYTES >= 1024 * 1024)

    const tinySockPath = join(tmpdir(), `kovo-rpc-small-${process.pid}-${Date.now()}.sock`)
    const tinySrv = createSwarmRpcServer({
      socketPath: tinySockPath,
      workerTokens: { w: workerToken },
      sendHttp: rt.broker.send,
      proveHost: {
        listOracles: () => rt.kernel.listOracles(),
        runProofScript: inp => rt.kernel.runProofScript(inp),
      },
      maxFrameBytes: 128,
    })
    disposers.push(() => tinySrv.close())
    await tinySrv.listen()
    const sockOversized = await sendUnixRpc(tinySockPath, `${'a'.repeat(300)}\n`)
    assert.equal(JSON.parse(sockOversized).error.code, 'frame_too_large')
  })
})

describe('CodingProveHost positive and negative tenancy & RBAC soundness', () => {
  it('confirms multi-tenant read across 2 isolated rounds with distinct opaque handles and rejects clean-twin / public / round-2 failure', async () => {
    const records = new Map<string, { id: string; tenant: string; note: string }>()
    const seenWireNotes: string[] = []
    let nextId = 100
    let mode: 'open_read' | 'public_route' | 'clean_403' | 'fail_round2' = 'open_read'
    let probeHits = 0

    const srv = await startLoopback((req, res, body) => {
      const auth = String(req.headers['x-session'] ?? '')
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (req.method === 'POST' && url.pathname === '/api/records') {
        if (!auth) {
          res.writeHead(401, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'unauthorized' }))
          return
        }
        const parsed = JSON.parse(body) as { note: string }
        seenWireNotes.push(parsed.note)
        const id = String(++nextId)
        const rec = {
          id,
          tenant: auth === 'tok-a' ? 'tenant-a' : 'tenant-b',
          note: parsed.note,
        }
        records.set(id, rec)
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end(JSON.stringify(rec))
        return
      }
      const match = /^\/api\/records\/(\d+)$/.exec(url.pathname)
      if (req.method === 'GET' && match) {
        const rec = records.get(match[1]!)
        if (!rec) {
          res.writeHead(404, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'not_found' }))
          return
        }
        if (!auth) {
          if (mode === 'public_route') {
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify(rec))
            return
          }
          res.writeHead(401, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'unauthorized' }))
          return
        }
        const actorTenant = auth === 'tok-a' ? 'tenant-a' : 'tenant-b'
        if (actorTenant !== rec.tenant) {
          probeHits += 1
          if (mode === 'clean_403' || (mode === 'fail_round2' && probeHits >= 2)) {
            res.writeHead(403, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: 'forbidden' }))
            return
          }
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(rec))
        return
      }
      res.writeHead(404).end()
    })

    const rt = createKovoScanRuntime({
      target: srv.origin,
      personas: {
        victim: {
          headers: { 'x-session': 'tok-a' },
          tenant: 'tenant-a',
          role: 'admin',
        },
        peer: {
          headers: { 'x-session': 'tok-b' },
          tenant: 'tenant-b',
          role: 'admin',
        },
      },
    })
    disposers.push(() => rt.dispose())

    const readScript = `
      const canary = kovo.mint('victimCanary');
      if (!canary.startsWith('__KOVO_MINT_')) throw new Error('expected opaque handle');
      if (typeof process !== 'undefined' || typeof require !== 'undefined') throw new Error('sandbox escape');
      const created = await kovo.http('victim', {
        method: 'POST',
        url: '/api/records',
        json: { note: canary },
        role: 'victimSetup',
      });
      const rec = created.json();
      await kovo.http('victim', { method: 'GET', url: '/api/records/' + rec.id, role: 'control' });
      await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id, role: 'probe' });
    `

    // Positive 2-round verification
    const ok = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/records/101',
      script: readScript,
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.equal(ok.round, 2)
    assert.equal(ok.pathTemplate, '/api/records/:id')
    // Host-minted receipt id binds both rounds' exchanges (engines read `receiptId`, never the raw receipt shape).
    const rounds = ok.receipt as {
      round1: { exchangeIds: string[] }
      round2: { exchangeIds: string[] }
    }
    const roundIds = [...rounds.round1.exchangeIds, ...rounds.round2.exchangeIds]
    assert.ok(roundIds.length > 0)
    for (const id of roundIds) assert.ok(ok.receiptId?.includes(id), `receiptId binds ${id}`)
    assert.equal(seenWireNotes.length, 2)
    assert.notEqual(seenWireNotes[0], seenWireNotes[1], 'Round 1 and Round 2 canaries must differ')
    assert.ok(
      !seenWireNotes[0]!.startsWith('__KOVO_MINT_'),
      'host must substitute handle on egress',
    )

    // Public route veto (anon gets 200) -> 0 FP
    mode = 'public_route'
    const pub = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript,
    })
    assert.equal(pub.confirmed, false)
    assert.equal(pub.round, 1)

    // Clean-twin 403 -> 0 FP
    mode = 'clean_403'
    const clean = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript,
    })
    assert.equal(clean.confirmed, false)
    assert.equal(clean.round, 1)

    // Round 1 pass, Round 2 fail -> 0 FP (round: 2)
    mode = 'fail_round2'
    probeHits = 0
    const flaky = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript,
    })
    assert.equal(flaky.confirmed, false)
    assert.equal(flaky.round, 2)
  })

  it('confirms cross-tenant write and intra-tenant RBAC with clean-twin rejection', async () => {
    const items = new Map<string, { id: string; tenant: string; title: string }>()
    const members = new Map<string, { id: string; tenant: string; role: string }>([
      ['m1', { id: 'm1', tenant: 'tenant-a', role: 'member' }],
    ])
    let nextId = 200
    let enforceRbac = false

    const srv = await startLoopback((req, res, body) => {
      const auth = String(req.headers['x-session'] ?? '')
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (!auth) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'unauthorized' }))
        return
      }
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        const parsed = JSON.parse(body) as { title: string }
        const id = String(++nextId)
        const doc = {
          id,
          tenant: auth === 'tok-a' ? 'tenant-a' : 'tenant-b',
          title: parsed.title,
        }
        items.set(id, doc)
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end(JSON.stringify(doc))
        return
      }
      const docMatch = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      if (docMatch) {
        const doc = items.get(docMatch[1]!)
        if (!doc) {
          res.writeHead(404).end()
          return
        }
        if (req.method === 'GET') {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify(doc))
          return
        }
        if (req.method === 'PUT') {
          const parsed = JSON.parse(body) as { title: string }
          doc.title = parsed.title
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify(doc))
          return
        }
      }
      if (url.pathname === '/api/members/m1/role') {
        const rec = members.get('m1')!
        if (req.method === 'GET') {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify(rec))
          return
        }
        if (req.method === 'PATCH') {
          if (enforceRbac && auth !== 'tok-a-admin') {
            res.writeHead(403, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: 'admin_required' }))
            return
          }
          const parsed = JSON.parse(body) as { role: string }
          rec.role = parsed.role
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify(rec))
          return
        }
      }
      res.writeHead(404).end()
    })

    const rt = createKovoScanRuntime({
      target: srv.origin,
      personas: {
        adminA: {
          headers: { 'x-session': 'tok-a-admin' },
          tenant: 'tenant-a',
          role: 'admin',
        },
        memberA: {
          headers: { 'x-session': 'tok-a-member' },
          tenant: 'tenant-a',
          role: 'member',
        },
        victimA: {
          headers: { 'x-session': 'tok-a' },
          tenant: 'tenant-a',
          role: 'admin',
        },
        peerB: {
          headers: { 'x-session': 'tok-b' },
          tenant: 'tenant-b',
          role: 'admin',
        },
      },
    })
    disposers.push(() => rt.dispose())

    // Cross-tenant write
    const writeRes = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `
        const vc = kovo.mint('victimCanary');
        const mc = kovo.mint('mutationCanary');
        const created = await kovo.http('victimA', {
          method: 'POST',
          url: '/api/docs',
          json: { title: vc },
          role: 'victimSetup',
        });
        const id = created.json().id;
        await kovo.http('victimA', { method: 'GET', url: '/api/docs/' + id, role: 'beforeRead' });
        await kovo.http('peerB', { method: 'PUT', url: '/api/docs/' + id, json: { title: mc }, role: 'probe' });
        await kovo.http('victimA', { method: 'GET', url: '/api/docs/' + id, role: 'afterRead' });
      `,
    })
    assert.equal(writeRes.confirmed, true, JSON.stringify(writeRes))
    assert.equal(writeRes.round, 2)
    assert.equal(writeRes.pathTemplate, '/api/docs/:id')

    // Intra-tenant RBAC with host role premise + defer reset between rounds
    const rbacScript = `
      kovo.defer(async () => {
        await kovo.http('adminA', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' } });
      });
      await kovo.http('adminA', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' }, role: 'privilegedControl' });
      await kovo.http('adminA', { method: 'GET', url: '/api/members/m1/role', role: 'beforeRead' });
      await kovo.http('memberA', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'admin' }, role: 'probe' });
      await kovo.http('adminA', { method: 'GET', url: '/api/members/m1/role', role: 'afterRead' });
    `
    const rolePremise = {
      kind: 'role_defining_mutation',
      hostVerified: true,
      operationKey: 'PATCH /api/members/m1/role',
      requiredRole: 'admin',
      effectKind: 'role_change',
      changedField: 'role',
    }
    const rbacOk = await rt.kernel.runProofScript({
      oracle: 'intra_tenant_rbac',
      rolePremise,
      script: rbacScript,
    })
    assert.equal(rbacOk.confirmed, true, JSON.stringify(rbacOk))
    assert.equal(rbacOk.round, 2)

    // Clean-twin 403 on intra-tenant RBAC -> 0 FP
    enforceRbac = true
    const rbacClean = await rt.kernel.runProofScript({
      oracle: 'intra_tenant_rbac',
      rolePremise,
      script: rbacScript,
    })
    assert.equal(rbacClean.confirmed, false)
    assert.equal(rbacClean.round, 1)
  })
})

describe('CodingProveHost expression evaluation and error classification', () => {
  it('confirms arithmetic evaluation across 2 rounds and rejects pre-computed echo endpoints', async () => {
    const seenInputs: string[] = []
    const srv = await startLoopback((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const val = url.searchParams.get('v') ?? ''
      seenInputs.push(val)
      if (url.pathname === '/calc') {
        const rendered = val.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
          String(Number(a) * Number(b)),
        )
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end(`rendered:${rendered}`)
        return
      }
      if (url.pathname === '/echo') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end(`echo:${val}`)
        return
      }
      res.writeHead(404).end()
    })

    const rt = createKovoScanRuntime({ target: srv.origin })
    disposers.push(() => rt.dispose())

    // Positive 2-round verification with opaque host-minted mathChallenge handles
    const ok = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        if (!m.expr.startsWith('__KOVO_MINT_')) throw new Error('expected opaque expr handle');
        await kovo.http('anonymous', { method: 'GET', url: '/calc?v=' + encodeURIComponent(m.benign) });
        const r = await kovo.http('anonymous', { method: 'GET', url: '/calc?v=' + encodeURIComponent(m.expr) });
        if (r.body.includes('*')) throw new Error('raw expression leaked to script');
      `,
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.equal(ok.round, 2)
    assert.ok(seenInputs.length >= 6)

    // Negative: script attempts to hardcode a product onto an echo endpoint without minting
    const hardcoded = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=hello' });
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=132823' });
      `,
    })
    assert.equal(hardcoded.confirmed, false)
    assert.equal(hardcoded.reasonCode, 'missing_host_math_challenge')

    // Negative: echo endpoint returns raw expression without evaluating -> 0 FP
    const rawEcho = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=' + encodeURIComponent(m.benign) });
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=' + encodeURIComponent(m.expr) });
      `,
    })
    assert.equal(rawEcho.confirmed, false)
    assert.equal(rawEcho.round, 1)
  })

  it('classifies sandbox_timeout, http_error, and script_error cleanly', async () => {
    const srv = await startLoopback((_req, res) => {
      res.writeHead(200).end('ok')
    })
    const rt = createKovoScanRuntime({ target: srv.origin })
    disposers.push(() => rt.dispose())

    const timedOut = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 80,
      script: `await new Promise(() => {});`,
    })
    assert.equal(timedOut.confirmed, false)
    assert.equal(timedOut.errorClass, 'sandbox_timeout')
    assert.equal(timedOut.failedStage, 'sandbox_timeout')

    const httpErr = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      script: `await kovo.http('anonymous', { method: 'GET', url: 'http://127.0.0.1:1/offscope' });`,
    })
    assert.equal(httpErr.confirmed, false)
    assert.equal(httpErr.errorClass, 'http_error')
    assert.equal(httpErr.failedStage, 'http_error')

    const scriptErr = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      script: `throw new Error('boom');`,
    })
    assert.equal(scriptErr.confirmed, false)
    assert.equal(scriptErr.errorClass, 'script_error')
    assert.equal(scriptErr.failedStage, 'script_error')
  })

  it('contains floating script rejections as structured verdicts without a process unhandledRejection', async () => {
    const srv = await startLoopback((_req, res) => {
      res.writeHead(200).end('ok')
    })
    const rt = createKovoScanRuntime({ target: srv.origin })
    disposers.push(() => rt.dispose())
    {
      const floatingScripts = [
        `void Promise.reject(new Error('boom'));`,
        `kovo.http('anonymous', { method: 'GET', url: 'http://127.0.0.1:1/offscope' });`,
        `kovo.http('anonymous', { method: 'GET', url: '/' }).then(() => { throw new Error('late'); });`,
        `(async () => { throw new TypeError('inner'); })();`,
      ]
      for (const script of floatingScripts) {
        const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', script })
        assert.equal(out.confirmed, false, script)
        assert.equal(out.errorClass, 'script_error', script)
        assert.equal(out.failedStage, 'script_execution', script)
        assert.equal(out.reasonCode, 'unhandled_script_rejection', script)
      }

      // A rejection observed later by the script (parallel fan-out) is handled, not a floating error.
      const lateHandled = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        script: `
          const p = kovo.http('anonymous', { method: 'GET', url: 'http://127.0.0.1:1/offscope' });
          await kovo.http('anonymous', { method: 'GET', url: '/' });
          await new Promise(r => kovo.http('anonymous', { method: 'GET', url: '/' }).then(r));
          try { await p } catch {}
        `,
      })
      assert.notEqual(lateHandled.reasonCode, 'unhandled_script_rejection')

      // Never-settling script times out cleanly and leaves no pending timer behind.
      const timedOut = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        timeoutMs: 60,
        script: `await new Promise(() => {});`,
      })
      assert.equal(timedOut.errorClass, 'sandbox_timeout')
      const timers = process.getActiveResourcesInfo().filter(r => r === 'Timeout')
      assert.equal(timers.length, 0)
      await new Promise(r => setImmediate(r))
      await new Promise(r => setImmediate(r))
    }
    // Rejection interception is released with the last round (deterministic disposal).
    assert.equal(process.emit, processEmitAtLoad)
  })
})

describe('CodingProveHost boolean differential soundness', () => {
  it('confirms host-minted boolean differential across 2 rounds and rejects benign ?q=alpha vs ?q=beta filters', async () => {
    const seenParams: string[] = []
    const srv = await startLoopback((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (url.pathname === '/rows') {
        const raw = url.searchParams.get('id') ?? ''
        seenParams.push(raw)
        const eqMatch = /(\d+)\s*=\s*(\d+)/.exec(raw)
        const matches = !eqMatch || Number(eqMatch[1]) === Number(eqMatch[2])
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(
          JSON.stringify({
            rows: matches ? [{ id: 1, label: 'alpha-record' }] : [],
          }),
        )
        return
      }
      if (url.pathname === '/search') {
        const q = url.searchParams.get('q') ?? ''
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(
          JSON.stringify({
            items: q === 'alpha' ? [{ id: 1, name: 'alpha' }] : [],
          }),
        )
        return
      }
      res.writeHead(404).end()
    })

    const rt = createKovoScanRuntime({ target: srv.origin })
    disposers.push(() => rt.dispose())

    // Positive 2-round verification using host-minted opaque booleanPair handles
    const ok = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        if (!bp.trueArm.startsWith('__KOVO_MINT_')) throw new Error('expected opaque trueArm handle');
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
      `,
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.equal(ok.round, 2)
    assert.equal(ok.pathTemplate, '/rows')
    assert.ok(seenParams.length >= 10)

    // Negative: benign search filter ?q=alpha vs ?q=beta without host-minted booleanPair -> 0 FP
    const benign = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        await kovo.http('anonymous', { method: 'GET', url: '/search?q=alpha', role: 'baseline' });
        await kovo.http('anonymous', { method: 'GET', url: '/search?q=alpha' });
        await kovo.http('anonymous', { method: 'GET', url: '/search?q=beta' });
      `,
    })
    assert.equal(benign.confirmed, false)
    assert.equal(benign.reasonCode, 'missing_host_boolean_pair')

    // Direct createCodingProveHost smoke: listOracles matches runtime
    const directHost = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'direct-test',
      targetOrigin: srv.origin,
      send: rt.broker.send,
      personas: rt.personas,
    })
    assert.ok(directHost.listOracles().includes('query_differential'))
  })
})

describe('CodingProveHost canonical oracle routing (ORACLE_ROUTES)', () => {
  it('routes every listOracles() name, hints unknown oracles, and rejects invalid args without throwing', async () => {
    const srv = await startLoopback((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    })
    const rt = createKovoScanRuntime({ target: srv.origin })
    disposers.push(() => rt.dispose())

    const listed = rt.kernel.listOracles()
    for (const name of CANONICAL_PROVE_ORACLES) assert.ok(listed.includes(name), name)
    for (const name of listed) {
      assert.ok(resolveOracleRoute(name) !== null || !CANONICAL_PROVE_ORACLES.includes(name), name)
      const out = await rt.kernel.runProofScript({
        oracle: name,
        script: `await kovo.http('anonymous', '/ping');`,
      })
      assert.equal(out.confirmed, false, name)
      assert.notEqual(out.reasonCode, 'oracle_not_routable', `${name}: ${JSON.stringify(out)}`)
    }
    for (const alias of [
      'bola',
      'idor',
      'bfla',
      'role_escalation',
      'boolean',
      'template_eval',
      'oob',
    ]) {
      assert.ok(resolveOracleRoute(alias), alias)
    }

    const unknown = await rt.kernel.runProofScript({
      oracle: 'cross_tenant_raed',
      script: `await kovo.http('anonymous', '/ping');`,
    })
    assert.equal(unknown.confirmed, false)
    assert.equal(unknown.reasonCode, 'oracle_not_routable')
    assert.match(
      unknown.hint ?? '',
      /kernel\.runProofScript\(\{ oracle, script \}\) with one of: \[cross_tenant_read/,
    )
    assert.match(unknown.hint ?? '', /Closest match for "cross_tenant_raed": cross_tenant_read/)

    const proveUnknown = (await rt.kernel.prove({
      oracle: 'not_an_oracle',
      hypothesis: 'h',
      evidenceRefs: ['x'],
    })) as { confirmed: boolean; reasonCode: string; hint?: string }
    assert.equal(proveUnknown.confirmed, false)
    assert.equal(proveUnknown.reasonCode, 'oracle_not_routable')
    assert.match(proveUnknown.hint ?? '', /with one of: \[cross_tenant_read/)
    // Canonical names route through `prove` too (evidence gate runs next, never oracle_not_routable).
    for (const name of CANONICAL_PROVE_ORACLES) {
      const p = await rt.kernel.prove({ oracle: name, hypothesis: 'h', evidenceRefs: ['missing'] })
      assert.equal(p.reasonCode, 'evidence_not_in_fact_log', name)
    }

    const invalid = await rt.kernel.runProofScript({ oracle: undefined as any, script: '' })
    assert.equal(invalid.confirmed, false)
    assert.equal(invalid.reasonCode, 'invalid_args')
    const noScript = await rt.kernel.runProofScript({
      oracle: 'cross_tenant_read',
      script: 42 as any,
    })
    assert.equal(noScript.reasonCode, 'invalid_args')
  })

  it('confirms cross_tenant_read / cross_tenant_write / intra_tenant_rbac_bfla / boolean aliases end to end, 0 FP on clean twins', async () => {
    const docs = new Map<string, { id: string; tenant: string; title: string }>()
    const member = { id: 'm1', tenant: 'tenant-a', role: 'member' }
    let nextId = 500
    let secure = false
    const srv = await startLoopback((req, res, body) => {
      const auth = String(req.headers['x-session'] ?? '')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(val))
      }
      if (url.pathname === '/rows') {
        const eq = /(\d+)\s*=\s*(\d+)/.exec(url.searchParams.get('id') ?? '')
        const matches = secure || !eq || Number(eq[1]) === Number(eq[2])
        return json(200, { rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] })
      }
      if (!auth) return json(401, { error: 'unauthorized' })
      const tenant = auth.startsWith('tok-a') ? 'tenant-a' : 'tenant-b'
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        const doc = {
          id: String(++nextId),
          tenant,
          title: (JSON.parse(body) as { title: string }).title,
        }
        docs.set(doc.id, doc)
        return json(201, doc)
      }
      const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      const doc = m ? docs.get(m[1]!) : undefined
      if (doc) {
        if (secure && doc.tenant !== tenant) return json(403, { error: 'forbidden' })
        if (req.method === 'PUT') doc.title = (JSON.parse(body) as { title: string }).title
        return json(200, doc)
      }
      if (url.pathname === '/api/members/m1/role') {
        if (req.method === 'PATCH') {
          if (secure && auth !== 'tok-a-admin') return json(403, { error: 'admin_required' })
          member.role = (JSON.parse(body) as { role: string }).role
        }
        return json(200, member)
      }
      res.writeHead(404).end()
    })
    const rt = createKovoScanRuntime({
      target: srv.origin,
      personas: {
        adminA: { headers: { 'x-session': 'tok-a-admin' }, tenant: 'tenant-a', role: 'admin' },
        memberA: { headers: { 'x-session': 'tok-a-member' }, tenant: 'tenant-a', role: 'member' },
        victimA: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
        peerB: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
      },
    })
    disposers.push(() => rt.dispose())

    const readScript = `
      const vc = kovo.mint('victimCanary');
      const created = await kovo.http({ persona: 'victimA', method: 'POST', url: '/api/docs', body: { title: vc }, role: 'victimSetup' });
      const id = created.json().id;
      await kovo.http('victimA', { url: '/api/docs/' + id, role: 'control' });
      await kovo.http('peerB', { url: '/api/docs/' + id, role: 'probe' });
    `
    const writeScript = `
      const vc = kovo.mint('victimCanary');
      const mc = kovo.mint('mutationCanary');
      const id = (await kovo.http('victimA', { method: 'POST', url: '/api/docs', json: { title: vc }, role: 'victimSetup' })).json().id;
      await kovo.http('victimA', { url: '/api/docs/' + id, role: 'beforeRead' });
      await kovo.http('peerB', { method: 'PUT', url: '/api/docs/' + id, body: { title: mc }, role: 'probe' });
      await kovo.http('victimA', { url: '/api/docs/' + id, role: 'afterRead' });
    `
    const rbacScript = `
      kovo.defer(async () => {
        await kovo.http('adminA', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' } });
      });
      await kovo.http('adminA', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' }, role: 'privilegedControl' });
      await kovo.http('adminA', { method: 'GET', url: '/api/members/m1/role', role: 'beforeRead' });
      await kovo.http('memberA', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'admin' }, role: 'probe' });
      await kovo.http('adminA', { method: 'GET', url: '/api/members/m1/role', role: 'afterRead' });
    `
    const rolePremise = {
      kind: 'role_defining_mutation',
      hostVerified: true,
      operationKey: 'PATCH /api/members/m1/role',
      requiredRole: 'admin',
      effectKind: 'role_change',
      changedField: 'role',
    }
    const boolScript = `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
      await kovo.http('anonymous', { url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
      await kovo.http('anonymous', '/rows?id=' + encodeURIComponent(bp.trueArm));
      await kovo.http('anonymous', '/rows?id=' + encodeURIComponent(bp.falseArm));
    `
    const cases = [
      { oracle: 'cross_tenant_read', script: readScript },
      { oracle: 'cross_tenant_write', script: writeScript },
      { oracle: 'intra_tenant_rbac_bfla', script: rbacScript, rolePremise },
      { oracle: 'boolean', script: boolScript },
    ]
    for (const c of cases) {
      const ok = await rt.kernel.runProofScript(c)
      assert.equal(ok.confirmed, true, `${c.oracle}: ${JSON.stringify(ok)}`)
      assert.equal(ok.round, 2)
    }
    secure = true
    for (const c of cases) {
      const clean = await rt.kernel.runProofScript(c)
      assert.equal(clean.confirmed, false, `${c.oracle} clean twin: ${JSON.stringify(clean)}`)
    }
  })

  it('kovo.http accepts object body, object form, string req, resp.text, 204 empties; misuse is sandbox_api_misuse', async () => {
    const seen: Array<{ method: string; path: string; ct: string; body: string }> = []
    const srv = await startLoopback((req, res, body) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      seen.push({
        method: req.method ?? '',
        path: url.pathname,
        ct: String(req.headers['content-type'] ?? ''),
        body,
      })
      if (url.pathname === '/empty') return void res.writeHead(204).end()
      res.writeHead(200, { 'content-type': 'text/plain' }).end('token=abc123; ok')
    })
    const rt = createKovoScanRuntime({ target: srv.origin })
    disposers.push(() => rt.dispose())

    const ergonomic = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      script: `
        const a = await kovo.http('anonymous', { method: 'POST', url: '/obj', body: { a: 1 } });
        const b = await kovo.http({ persona: 'anonymous', url: '/form' });
        const c = await kovo.http('anonymous', '/plain');
        if (!c.text.match(/token=(\\w+)/) || c.text !== c.body) throw new Error('text alias broken');
        if (a.status !== 200 || b.status !== 200) throw new Error('status');
        const e = await kovo.http('anonymous', { url: '/empty' });
        if (e.status !== 204 || e.body !== '' || e.text !== '' || e.json() !== undefined) throw new Error('204');
        const h = await kovo.http('anonymous', { method: 'HEAD', url: '/plain' });
        if (h.text.length !== 0) throw new Error('HEAD');
      `,
    })
    assert.equal(ergonomic.confirmed, false)
    assert.equal(ergonomic.reasonCode, 'missing_host_boolean_pair', JSON.stringify(ergonomic))
    const obj = seen.find(x => x.path === '/obj')!
    assert.equal(obj.body, '{"a":1}')
    assert.match(obj.ct, /application\/json/)
    assert.ok(seen.some(x => x.path === '/form' && x.method === 'GET'))

    const misuses: Array<[string, RegExp]> = [
      [`await kovo.http(42);`, /Usage: kovo\.http\(persona, url/],
      [`await kovo.http('anonymous', { method: 'GET' });`, /url must be a non-empty string/],
      [`kovo.mint('nope');`, /kind one of: \[.*victimCanary/],
      [`kovo.defer('x');`, /Usage: kovo\.defer\(fn/],
    ]
    for (const [script, hint] of misuses) {
      const out = await rt.kernel.runProofScript({ oracle: 'query_differential', script })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', `${script}: ${JSON.stringify(out)}`)
      assert.match(out.hint ?? '', hint)
    }
  })
})
