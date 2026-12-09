/**
 * Systemic Quality Move Q5 regression tests:
 * - Phase-0 declared spec scaling (no 6-spec drop), raised surface-engine caps & truncation telemetry
 * - Single-denial auth fallback (no global discoveryPersona wipe) & followed-redirect protectedPaths + param harvesting
 *
 * Strictly synthetic fixtures (zero benchmark literals).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { ingestDeclaredApiSurfaceAsync, runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { maxParamCandidates, maxWorkerPaths, probeSurface } from '../src/server/surface-engine.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

describe('Q5.1: Spec scaling, raised caps & truncation telemetry', () => {
  test('ingests more than 6 declared OpenAPI specs (no hard 6-spec drop) and emits structured truncation telemetry', async t => {
    const { storage } = makeStore(t, 'kovo-q5-specs-')
    const origin = 'https://api.specs.test'
    const setup = await setupApprovedRun(storage, { seeds: [origin] })
    const run = storage.run(setup.runId)

    // Store 10 OpenAPI specs on the project (previously specs #7..#10 were silently dropped by `.slice(0, 6)`)
    for (let i = 1; i <= 10; i += 1) {
      storage.upsertProjectSpecRaw(run.projectId, {
        name: `spec-${i}.json`,
        kind: 'openapi',
        origin,
        content: JSON.stringify({
          openapi: '3.0.3',
          info: { title: `Spec ${i}`, version: '1.0' },
          paths: {
            [`/api/spec-${i}/items`]: {
              get: { operationId: `listSpec${i}`, responses: { '200': { description: 'ok' } } },
            },
          },
        }),
      })
    }

    const summary = await ingestDeclaredApiSurfaceAsync({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      origin,
    })
    assert.equal(summary.specs, 10)
    assert.equal(summary.declaredOpsSeen, 10)
    assert.equal(summary.declaredOpsMatched, 10)
    const eps = storage.listEndpoints(setup.runId, { origin, limit: 100 })
    assert.ok(eps.some(e => e.pathTemplate === '/api/spec-10/items'), '10th OpenAPI spec must not be dropped')

    // Surface engine raised caps & truncation telemetry
    assert.ok(maxWorkerPaths >= 500)
    assert.ok(maxParamCandidates >= 500)
    const fx = await startHttpFixture(t, (_req, _body, res) => {
      res.statusCode = 404
      res.setHeader('Content-Type', 'text/plain')
      res.end('not found')
    })
    const manyPaths = Array.from({ length: maxWorkerPaths + 5 }, (_, idx) => `/p${idx}`)
    const probeRes = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSurface({
      origin: fx.origin,
      mode: 'paths',
      paths: manyPaths,
      maxRequests: 6,
    }, new RequestBroker({ rejectUnauthorized: false }), makeLabGrant(fx.origin, { tier: 2 }), AbortSignal.timeout(15_000)))
    assert.ok(probeRes.truncations?.some(tr => tr.category === 'worker_paths' && tr.dropped === 5))
  })
})

describe('Q5.2: Single-denial auth fallback & followed-redirect protectedPaths + param harvesting', () => {
  test('single-request BrokerDenied falls back anonymously for that request only without wiping discoveryPersona, and harvests followed redirect params', async t => {
    const authHeadersSeen: Array<{ path: string; auth: string | undefined }> = []
    const fx = await startHttpFixture(t, (req, _body, res) => {
      const full = req.url ?? '/'
      const pathOnly = full.split('?')[0] ?? '/'
      authHeadersSeen.push({ path: pathOnly, auth: req.headers.authorization })
      if (pathOnly === '/') {
        res.setHeader('Content-Type', 'text/html')
        res.end([
          '<html><body>',
          '<a href="/admin/panel">Admin</a>',
          '<a href="/oauth/start">OAuth</a>',
          '<a href="/api/denied-for-persona">Restricted</a>',
          '<a href="/api/profile">Profile</a>',
          '</body></html>',
        ].join(''))
        return
      }
      if (pathOnly === '/admin/panel') {
        res.statusCode = 302
        res.setHeader('Location', '/login?next=%2Fadmin%2Fpanel&returnUrl=%2Fdashboard')
        res.end()
        return
      }
      if (pathOnly === '/login') {
        res.setHeader('Content-Type', 'text/html')
        res.end('<html><body><h1>Sign in</h1></body></html>')
        return
      }
      if (pathOnly === '/oauth/start') {
        res.statusCode = 302
        res.setHeader('Location', '/oauth/authorize?redirect_uri=https%3A%2F%2Fapp.test%2Fcb&state=xyz&code=abc')
        res.end()
        return
      }
      if (pathOnly === '/oauth/authorize') {
        res.setHeader('Content-Type', 'text/html')
        res.end('<html><body><h1>Authorize</h1></body></html>')
        return
      }
      if (pathOnly === '/api/denied-for-persona') {
        res.setHeader('Content-Type', 'application/json')
        res.end(JSON.stringify({ publicInfo: true }))
        return
      }
      if (pathOnly === '/api/profile') {
        res.setHeader('Content-Type', 'application/json')
        res.end(JSON.stringify({ user: req.headers.authorization ? 'owner' : 'anon' }))
        return
      }
      res.statusCode = 404
      res.setHeader('Content-Type', 'text/plain')
      res.end('not found')
    })

    class SinglePathDenyBroker extends RequestBroker {
      override async executeHttp(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult> {
        // Deny persona ONLY on `/api/denied-for-persona` with a message containing "persona"
        if (req.persona === 'owner' && req.pathAndQuery.startsWith('/api/denied-for-persona')) {
          throw new BrokerDenied('Route policy denied persona access on /api/denied-for-persona')
        }
        return super.executeHttp(req, grant, signal)
      }
    }

    const { storage } = makeStore(t, 'kovo-q5-auth-redir-')
    const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 800 })
    const grant = makeLabGrant(fx.origin, { tier: 2 })
    grant.personas = new Map([
      ['owner', {
        id: 'persona-owner',
        handle: 'owner',
        roleLabel: 'owner',
        originAllowlist: [fx.origin],
        authKind: 'bearer' as const,
        headerName: null,
        secret: 'owner-token-q5',
        canaryMarkers: [],
      }],
    ])

    const res = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 2,
      origins: [fx.origin],
      personas: ['owner'],
      budgetRequests: 800,
      broker: new SinglePathDenyBroker({ rejectUnauthorized: false }),
      grant,
      signal: AbortSignal.timeout(20_000),
    }))

    // 1. Single-request BrokerDenied must NOT wipe discoveryPersona globally
    const profileReq = authHeadersSeen.find(r => r.path === '/api/profile')
    assert.ok(profileReq, 'expected /api/profile to be probed')
    assert.equal(profileReq.auth, 'Bearer owner-token-q5', 'discoveryPersona must remain active after a single-path BrokerDenied')
    assert.ok(authHeadersSeen.some(r => r.path === '/api/denied-for-persona' && !r.auth), 'denied path must fall back anonymously')
    assert.ok((res.authRequests ?? 0) >= 2)

    // 2. Followed 3xx redirects (ending in 200) must still harvest redirect target endpoints & query params
    const endpoints = storage.listEndpoints(setup.runId, { origin: fx.origin, limit: 200 })
    const loginEp = endpoints.find(e => e.pathTemplate === '/login' && e.method === 'GET')
    assert.ok(loginEp, 'expected /login redirect target endpoint to be recorded')
    const loginParams = storage.listEndpointParams(setup.runId, loginEp.id).map(p => p.name)
    assert.ok(loginParams.includes('next'), `expected 'next' harvested from followed redirect, got ${loginParams.join(',')}`)
    assert.ok(loginParams.includes('returnUrl'), `expected 'returnUrl' harvested from followed redirect, got ${loginParams.join(',')}`)

    const oauthEp = endpoints.find(e => e.pathTemplate === '/oauth/authorize' && e.method === 'GET')
    assert.ok(oauthEp, 'expected /oauth/authorize redirect target endpoint to be recorded')
    const oauthParams = storage.listEndpointParams(setup.runId, oauthEp.id).map(p => p.name)
    assert.ok(oauthParams.includes('redirect_uri'))
    assert.ok(oauthParams.includes('state'))
    assert.ok(oauthParams.includes('code'))
  })
})
