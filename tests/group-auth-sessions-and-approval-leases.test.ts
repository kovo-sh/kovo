// @fixes R2-09, R2-H-23, H-2, H-23
/**
 * Group suite: bounded scoped approval leases and persona auth session hardening.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/r2-09-lease-bounds.test.ts
 *   - tests/r2-ws9-auth-sessions.test.ts
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  newRun,
  runCommand,
} from '../src/domain.ts'
import { detectSessionExpiry } from '../src/server/boundary/auth/session-liveness.ts'
import { scanJwtCandidatesLinear } from '../src/server/boundary/auth/credential-transport.ts'
import {
  PersonaAuthError,
  PersonaAuthManager,
  PersonaSessionPool,
} from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  isSessionExpired,
  type MintedPersonaSession,
  type ResolvedPersona,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  classifyRequestMutation,
  RequestAdmissionEngine,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { cloneWorkerPersona } from '../src/server/session-isolation.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'
import { withEnv } from './helpers/with-env.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { expiredAt, PERIODIC, reauthSucceeded } from './helpers/refresh-trigger.ts'
import { placeRun } from './helpers/place-run.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { isRouteLeaseEligible } from './helpers/route-lease-eligible.ts'

/** Await an event-driven promise, failing with `message` (instead of hanging) after `ms`. */
async function raceDeadline<T>(promise: Promise<T>, message: string, ms = 5_000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms)
  })
  try {
    return await Promise.race([promise, deadline])
  } finally {
    clearTimeout(timer)
  }
}

describe('R2-09 bounded scoped approval leases (formerly r2-09-lease-bounds)', () => {
  /** R2-01 mutation classification (`isStructuralMutation`, destructive or malformed JSON-RPC, GraphQL mutations). */

  const ORIGIN = requireCanonicalOrigin('https://app.r2-09.example')
  const OTHER_ORIGIN = 'https://other.r2-09.example'

  function makeStore(t: test.TestContext): { store: Store; dir: string; dbPath: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2-09-lease-bounds-'))
    const dbPath = join(dir, 'kovo.db')
    const store = new Store(dbPath)
    t.after(() => {
      try { store.close() } catch { /* already closed */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return { store, dir, dbPath }
  }

  function setupTier3Run(store: Store, origins: string[] = [ORIGIN, OTHER_ORIGIN]) {
    const project = store.createProject({
      requestId: randomUUID(),
      name: `R2-09 Lease Bounds ${randomUUID().slice(0, 6)}`,
      seeds: origins,
    })
    const created = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify bounded scoped approval leases and blast-radius preview',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }))
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId: created.id,
      action: 'discover',
      consent: true,
    }))
    const discovered = store.run(created.id)
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId: discovered.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }))
    placeRun(store, discovered.id, { phase: 'investigation', status: 'running' })
    const approvedRun = store.run(discovered.id)
    const worker = store.makeWorker(
      approvedRun,
      'investigation',
      approvedRun.candidates[0],
      'Lease bounds test worker',
      'Verify lease bounds',
      { sourceOrigins: origins },
    )
    return { projectId: project.id, runId: discovered.id, run: approvedRun, worker }
  }

  test('R2-09 RequestAdmissionEngine asks for approval of structural/destructive R2-01 classifications, which no lease covers', t => {
    const { store } = makeStore(t)
    const { runId } = setupTier3Run(store)

    const engine = new RequestAdmissionEngine()
    const grant = {
      tier: 3 as const,
      canRead: (o: string) => o === ORIGIN,
      scopePolicy: { ...store.scopePolicy(runId), mode: 'ephemeral_lab' as const },
      approvalPolicy: 'auto_review' as const,
      isStateChangeApproved: tier3ApprovalRequired,
    }

    // 1. Structural mutation (DELETE)
    const delCls = classifyRequestMutation({ origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/items/42' })
    assert.equal(delCls.isStructuralMutation, true)
    assert.equal(isRouteLeaseEligible(delCls), false)
    const delDecision = engine.admit({ origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/items/42' }, grant)
    assert.equal(delDecision.allowed, false, 'DELETE structural mutation must never satisfy durable lease')

    // 2. jsonrpc_destructive
    const rpcDestrBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'users.deleteAll', params: {} })
    const rpcDestrCls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'content-type': 'application/json' },
      body: rpcDestrBody,
    })
    assert.equal(rpcDestrCls.kind, 'jsonrpc_destructive')
    assert.equal(isRouteLeaseEligible(rpcDestrCls), false)
    const rpcDestrDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'Content-Type': 'application/json' },
      body: rpcDestrBody,
    }, grant)
    assert.equal(rpcDestrDecision.allowed, false, 'jsonrpc_destructive must never satisfy durable lease')

    // 3. jsonrpc_malformed
    const rpcMalformedBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 123 })
    const rpcMalformedCls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'content-type': 'application/json' },
      body: rpcMalformedBody,
    })
    assert.equal(rpcMalformedCls.kind, 'jsonrpc_malformed')
    assert.equal(isRouteLeaseEligible(rpcMalformedCls), false)
    const rpcMalformedDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'Content-Type': 'application/json' },
      body: rpcMalformedBody,
    }, grant)
    assert.equal(rpcMalformedDecision.allowed, false, 'jsonrpc_malformed must never satisfy durable lease')

    // 4. graphql_mutation_or_unverified
    const gqlMutBody = JSON.stringify({ query: 'mutation { updateProfile(name: "qa") { id } }' })
    const gqlCls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: { 'content-type': 'application/json' },
      body: gqlMutBody,
    })
    assert.equal(gqlCls.kind, 'graphql_mutation_or_unverified')
    assert.equal(isRouteLeaseEligible(gqlCls), false)
    const gqlDecision = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: { 'Content-Type': 'application/json' },
      body: gqlMutBody,
    }, grant)
    assert.equal(gqlDecision.allowed, false, 'graphql_mutation_or_unverified must never satisfy durable lease')
  })
})

describe('WS-9 persona auth sessions, kill switch, and single-flight refresh (formerly r2-ws9-auth-sessions)', () => {
  const APP_ORIGIN = requireCanonicalOrigin('https://app.northstar.example')

  function makeFakeJwt(payload: Record<string, unknown>, sigSuffix = 'sig_998877665544'): string {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
    return `${header}.${body}.${sigSuffix}`
  }

  function makeTempStore(t: { after(fn: () => void): void }, prefix = 'kovo-r2-ws9-'): Store {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed */ }
    })
    return storage
  }

  // ---------------------------------------------------------------------------
  // 2. R2-H-23: Linear JWT scanner defeats quadratic ReDoS on 250KB+ inputs
  // ---------------------------------------------------------------------------

  test('R2-H-23: linear JWT scanner stays sub-second on 250KB+ adversarial payloads and finds every JWT', () => {
    const hyphenEyjPayload = '-eyJ'.repeat(70_000) // 280 KB: previously caused ~40s quadratic backtracking
    const dottedPayload = 'eyJaaaaaaaaaa.eyJbbbbbbbbbb.'.repeat(10_000) // 280 KB dotted repeats
    const longRunPayload = 'eyJ' + 'a'.repeat(300_000) + '.eyJ' + 'b'.repeat(300_000)

    const t0 = performance.now()
    assert.deepEqual(scanJwtCandidatesLinear(hyphenEyjPayload), [])
    assert.deepEqual(scanJwtCandidatesLinear(dottedPayload), [])
    assert.deepEqual(scanJwtCandidatesLinear(longRunPayload), [])
    const elapsedMs = performance.now() - t0

    checkPerfBudget({ file: import.meta.filename, name: 'jwt-linear-scan', ms: elapsedMs, budgetMs: 500 })

    // A legitimate JWT is found at any offset and any size (the broker bounds and reports the text it hands over).
    const validJwt = makeFakeJwt({ iss: 'issuer', sub: 'linear_user', role: 'anon' }, 'linear_sig_123456')
    const early = `const prefix = "${'x'.repeat(20_000)}"; const tok = "${validJwt}";`
    assert.deepEqual(scanJwtCandidatesLinear(early), [validJwt])

    const largeJwt = makeFakeJwt({ sub: 'large_user', roles: 'r'.repeat(10_000) }, 'linear_sig_123456')
    const late = `${'x'.repeat(300_000)} "${validJwt}" "${largeJwt}"`
    assert.deepEqual(scanJwtCandidatesLinear(late), [validJwt, largeJwt])
  })

  // ---------------------------------------------------------------------------
  // 3. H-2: Kill-switch gate on testPersonaAuth & refresher AbortSignal
  // ---------------------------------------------------------------------------

  test('H-2: testPersonaAuth enforces global & tenant-scoped kill switch and sets tenantId on grant', async t => {
    const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => labEnv[Symbol.dispose]())

    let serverHits = 0
    const server = createServer((req, res) => {
      serverHits += 1
      if ((req.headers.cookie ?? '').includes('sid=valid_tok_1234')) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ user: 'alice' }))
        return
      }
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'unauthorized' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => new Promise<void>(r => server.close(() => r())))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

    const storage = makeTempStore(t, 'kovo-h2-testauth-')
    const projA = storage.createProject({
      requestId: randomUUID(),
      name: 'Tenant A Project',
      seeds: [origin],
    })
    storage.setProjectTenant(projA.id, 'tenant-a')
    const projB = storage.createProject({
      requestId: randomUUID(),
      name: 'Tenant B Project',
      seeds: [origin],
    })
    storage.setProjectTenant(projB.id, 'tenant-b')
    const personaA = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: projA.id,
      handle: 'alice_a',
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'cookie',
      secret: 'sid=valid_tok_1234',
      canaryMarkers: [],
    })
    const personaB = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: projB.id,
      handle: 'bob_b',
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'cookie',
      secret: 'sid=valid_tok_1234',
      canaryMarkers: [],
    })

    const ks = new GlobalKillSwitch()
    const broker = new RequestBroker({
      killSwitch: ks,
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    const authMgr = new PersonaAuthManager({ killSwitch: ks })
    t.after(() => authMgr.stopAll())

    // Trip kill switch for tenant-a only: tenant-a throws with ZERO hits; tenant-b still succeeds.
    ks.trip({ reason: 'Contain tenant A', tenantId: 'tenant-a' })
    await assert.rejects(
      testPersonaAuth(storage, broker, { projectId: projA.id, personaId: personaA.id, origin, path: '/api/me' }, authMgr),
      err => err instanceof KillSwitchTrippedError && err.tenantId === 'tenant-a',
    )
    assert.equal(serverHits, 0, 'Tripped tenant must not send any HTTP request')

    const resB = await testPersonaAuth(storage, broker, { projectId: projB.id, personaId: personaB.id, origin, path: '/api/me' }, authMgr)
    assert.equal(resB.ok, true)
    assert.ok(serverHits >= 1)

    // Global trip blocks tenant-b too with zero additional hits.
    const hitsBeforeGlobal = serverHits
    ks.trip({ reason: 'Global emergency stop' })
    await assert.rejects(
      testPersonaAuth(storage, broker, { projectId: projB.id, personaId: personaB.id, origin, path: '/api/me' }, authMgr),
      err => err instanceof KillSwitchTrippedError && err.tenantId === null,
    )
    assert.equal(serverHits, hitsBeforeGlobal, 'Global kill switch must block testPersonaAuth before any HTTP hit')
  })

  test('H-2: background refreshers abort in-flight requests and make ZERO fetches after kill-switch trip', async t => {
    const storage = makeTempStore(t, 'kovo-h2-refresher-')
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Refresher KillSwitch App',
      seeds: [APP_ORIGIN],
    })
    storage.setProjectTenant(projectId, 'tenant-refresh')

    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'refresh_user',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: 'refresh@northstar.example',
        loginUrl: `${APP_ORIGIN}/api/login`,
        refreshUrl: `${APP_ORIGIN}/api/refresh`,
        tokenJsonPath: 'access_token',
        refreshIntervalSec: 0.05 as unknown as number, // 50ms tick for fast deterministic verification
      },
      secret: 'RefreshPass!9',
      canaryMarkers: [],
    })

    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Verify refresher stops on kill switch',
      capabilityTier: 2,
      approvedPersonaIds: [persona.id],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })

    const ks = new GlobalKillSwitch()
    let refreshFetchCalls = 0
    let inFlightAborted = false
    let releaseInFlight: (() => void) | null = null
    let blockNextRefresh = false
    const inFlightStarted = Promise.withResolvers<void>()
    const inFlightAbortSeen = Promise.withResolvers<void>()

    const mgr = new PersonaAuthManager({
      killSwitch: ks,
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString()
        if (url === `${APP_ORIGIN}/api/login`) {
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'u1', exp: Math.floor(Date.now() / 1000) + 60 }, 'init_sig_1111'),
            refresh_token: 'rot_refresh_1',
            expires_in: 60,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        if (url === `${APP_ORIGIN}/api/refresh`) {
          refreshFetchCalls += 1
          if (blockNextRefresh) {
            await new Promise<void>((resolve, reject) => {
              releaseInFlight = resolve
              init?.signal?.addEventListener('abort', () => {
                inFlightAborted = true
                inFlightAbortSeen.resolve()
                reject(init.signal?.reason ?? new Error('aborted'))
              }, { once: true })
              inFlightStarted.resolve()
            })
          }
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'u1', exp: Math.floor(Date.now() / 1000) + 60 }, `rot_${refreshFetchCalls}`),
            refresh_token: `rot_refresh_${refreshFetchCalls + 1}`,
            expires_in: 60,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        return new Response('not found', { status: 404 })
      },
    })
    t.after(() => {
      releaseInFlight?.()
      mgr.stopAll()
    })

    await mgr.startRunRefreshers(storage, runId, projectId, [persona.id])
    blockNextRefresh = true

    // Wait (event-driven) until one refresh fetch is in-flight, then trip the tenant kill switch!
    await raceDeadline(inFlightStarted.promise, 'scheduled refresher tick never started a refresh fetch')
    assert.equal(refreshFetchCalls, 1, 'Expected scheduled refresher tick to start')

    ks.trip({ reason: 'Tenant emergency stop', tenantId: 'tenant-refresh' })
    await raceDeadline(inFlightAbortSeen.promise, 'in-flight refresh fetch was never aborted')

    assert.equal(inFlightAborted, true, 'In-flight refresher fetch must abort immediately on kill-switch trip')
    const countAfterTrip = refreshFetchCalls
    // Negative check: several 50ms refresher intervals pass with no further refresh fetch.
    await new Promise(r => setTimeout(r, 180))
    assert.equal(refreshFetchCalls, countAfterTrip, 'Refresher fetch count MUST remain zero after kill-switch trip')
    assert.equal(await mgr.requestReauthOutcome('refresh_user', PERIODIC, runId).then(reauthSucceeded), false)
    assert.equal(refreshFetchCalls, countAfterTrip)
  })

  // ---------------------------------------------------------------------------
  // 4. H-23: Single-flight owner, generation dedup, pacing/circuit, expiry,
  //    clone servedGeneration, and ephemeral retest session bootstrap
  // ---------------------------------------------------------------------------

  test('H-23: 3 sequential 401s produce 1 refresh; failure backoff & circuit breaker prevent login storms', async () => {
    let fakeNow = 1_000_000
    let upstreamCalls = 0
    let shouldFail = false

    const pool = new PersonaSessionPool({
      minRefreshIntervalMs: 5_000,
      failureBackoffBaseMs: 1_000,
      failureBackoffMaxMs: 10_000,
      circuitBreakerThreshold: 2,
      circuitBreakerOpenMs: 30_000,
      now: () => fakeNow,
    })

    const makeSess = (tok: string): MintedPersonaSession => ({
      headerType: 'bearer',
      value: tok,
      adapterUsed: 'json',
    })

    pool.register('alice', {
      session: makeSess('tok_v1'),
      allowlist: [APP_ORIGIN],
      refresh: async () => {
        upstreamCalls += 1
        if (shouldFail) throw new Error('upstream 503')
        return ok(makeSess(`tok_v${upstreamCalls + 1}`))
      },
    }, 'run-seq')

    // 1. Three sequential 401s observing gen 1 -> 1 refresh, next 2 already-fresh.
    assert.equal(await pool.refresh('alice', expiredAt(1), 'run-seq'), 'refreshed')
    assert.equal(await pool.refresh('alice', expiredAt(1), 'run-seq'), 'already-fresh')
    assert.equal(await pool.refresh('alice', expiredAt(1), 'run-seq'), 'already-fresh')
    assert.equal(upstreamCalls, 1)

    // 2. Sequential 401s observing current gen (2) inside pacing window -> STILL 1 upstream call.
    assert.equal(await pool.refresh('alice', expiredAt(2), 'run-seq'), 'paced')
    assert.equal(upstreamCalls, 1)

    // 3. Generation 2 serves a success (so later 401s are not dead-refresh charges); advance past the pacing
    // window & inject failures -> exponential backoff -> circuit breaker opens!
    assert.equal(pool.noteSuccess('alice', 2, 'run-seq'), true)
    fakeNow += 6_000
    shouldFail = true
    assert.equal(await pool.refresh('alice', expiredAt(2), 'run-seq'), 'failed') // failure #1 -> backoff 1000ms
    assert.equal(upstreamCalls, 2)
    assert.equal(await pool.refresh('alice', expiredAt(2), 'run-seq'), 'paced') // within 1000ms backoff
    assert.equal(upstreamCalls, 2)

    fakeNow += 1_500
    assert.equal(await pool.refresh('alice', expiredAt(2), 'run-seq'), 'failed') // failure #2 -> opens circuit (30_000ms)
    assert.equal(upstreamCalls, 3)
    fakeNow += 5_000
    assert.equal(await pool.refresh('alice', expiredAt(2), 'run-seq'), 'circuit-open')
    assert.equal(upstreamCalls, 3)

    // 4. After circuitOpenMs elapses, half-open probe succeeds and resets circuit cleanly!
    fakeNow += 30_000
    shouldFail = false
    assert.equal(await pool.refresh('alice', expiredAt(2), 'run-seq'), 'refreshed')
    assert.equal(upstreamCalls, 4)
    assert.equal(pool.session('alice', 'run-seq')?.value, 'tok_v5')
  })

  test('H-23: periodic timer + concurrent 401 share ONE single-flight upstream POST (no rotating-token race)', async t => {
    const storage = makeTempStore(t, 'kovo-h23-singleflight-')
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Single Flight App',
      seeds: [APP_ORIGIN],
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'rot_user',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: 'rot@northstar.example',
        loginUrl: `${APP_ORIGIN}/api/login`,
        refreshUrl: `${APP_ORIGIN}/api/refresh`,
        tokenJsonPath: 'access_token',
        refreshIntervalSec: 0.06 as unknown as number, // 60ms tick
      },
      secret: 'RotSecret!7',
      canaryMarkers: [],
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Verify timer + 401 single-flight',
      capabilityTier: 2,
      approvedPersonaIds: [persona.id],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })

    const seenRefreshTokens: string[] = []
    let activeRefreshPosts = 0
    let maxConcurrentRefreshPosts = 0
    let currentExpectedRefreshTok = 'rt_1'
    let tokenVersion = 1
    const firstRefreshPost = Promise.withResolvers<void>()
    // Holds every refresh POST in flight until the concurrent 401 reauths have been issued.
    const refreshPostGate = Promise.withResolvers<void>()

    const mgr = new PersonaAuthManager({
      killSwitch: new GlobalKillSwitch(),
      resolveHost: async () => ['93.184.216.34'],
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString()
        if (url === `${APP_ORIGIN}/api/login`) {
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'rot', exp: Math.floor(Date.now() / 1000) + 120 }, 'acc_v1'),
            refresh_token: 'rt_1',
            expires_in: 120,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        if (url === `${APP_ORIGIN}/api/refresh`) {
          activeRefreshPosts += 1
          maxConcurrentRefreshPosts = Math.max(maxConcurrentRefreshPosts, activeRefreshPosts)
          const parsed = JSON.parse(String(init?.body ?? '{}')) as { refresh_token?: string }
          seenRefreshTokens.push(parsed.refresh_token ?? '')
          firstRefreshPost.resolve()
          await refreshPostGate.promise
          activeRefreshPosts -= 1
          // Simulate strict single-use rotating refresh token family!
          if (parsed.refresh_token !== currentExpectedRefreshTok) {
            return new Response(JSON.stringify({ error: 'refresh_token_reused' }), { status: 400 })
          }
          tokenVersion += 1
          currentExpectedRefreshTok = `rt_${tokenVersion}`
          return new Response(JSON.stringify({
            access_token: makeFakeJwt({ sub: 'rot', exp: Math.floor(Date.now() / 1000) + 120 }, `acc_v${tokenVersion}`),
            refresh_token: currentExpectedRefreshTok,
            expires_in: 120,
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        return new Response('not found', { status: 404 })
      },
    })
    t.after(() => mgr.stopAll())

    await mgr.startRunRefreshers(storage, runId, projectId, [persona.id])

    // Wait until the first timer tick's refresh POST is in flight (held open by the gate), then
    // fire concurrent 401 reauths. They join or bypass the single-flight synchronously on call.
    await raceDeadline(firstRefreshPost.promise, 'scheduled refresher tick never posted a refresh')
    assert.equal(seenRefreshTokens.length, 1)
    const reauths = Promise.all([
      mgr.requestReauthOutcome('rot_user', expiredAt(1), runId).then(reauthSucceeded),
      mgr.requestReauthOutcome('rot_user', expiredAt(1), runId).then(reauthSucceeded),
    ])
    refreshPostGate.resolve()
    const [r1, r2] = await reauths
    assert.equal(r1, true)
    assert.equal(r2, true)
    assert.equal(maxConcurrentRefreshPosts, 1, 'Timer and 401 reauth MUST share one single-flight upstream POST')
    assert.equal(seenRefreshTokens.length, 1, 'Concurrent 401s must join the in-flight timer refresh without replaying rt_1')
    mgr.stopRunRefreshers(runId, 'run')
  })

  test('H-23: cloneWorkerPersona tracks servedGeneration accurately across live rotation and multi-run ambiguity fails closed', () => {
    const pool = new PersonaSessionPool()
    const v1: MintedPersonaSession = { headerType: 'bearer', value: 'tok_gen1', adapterUsed: 'json' }
    const v2: MintedPersonaSession = { headerType: 'bearer', value: 'tok_gen2', adapterUsed: 'json' }
    pool.register('shared_handle', { session: v1, allowlist: [APP_ORIGIN] }, 'run-a')
    pool.register('shared_handle', { session: { headerType: 'bearer', value: 'tok_run_b', adapterUsed: 'json' }, allowlist: [APP_ORIGIN] }, 'run-b')

    // Unscoped lookup fails closed when two concurrent runs share the same handle!
    assert.equal(pool.has('shared_handle'), false)
    assert.equal(pool.clone('shared_handle'), null)

    const base: ResolvedPersona = {
      id: 'p1',
      handle: 'shared_handle',
      roleLabel: 'Member',
      originAllowlist: [APP_ORIGIN],
      authKind: 'login',
      headerName: null,
      secret: 'pw',
      canaryMarkers: [],
      session: v1,
    }
    const workerA = cloneWorkerPersona(
      base,
      'w-a',
      (h, wid) => pool.clone(h, wid, 'run-a'),
      h => pool.session(h, 'run-a'),
    )!
    assert.ok(workerA)
    assert.deepEqual(buildPersonaHeader(workerA.persona, APP_ORIGIN), { Authorization: 'Bearer tok_gen1' })
    assert.equal(workerA.persona.session?.generation, 1)

    // Pool rotates to gen 2 while workerA's gen-1 request is in flight:
    // workerA.persona.session.generation STILL reports 1 (the generation it actually sent)!
    pool.rotate('shared_handle', v2, 'run-a')
    assert.equal(workerA.persona.session?.generation, 1)

    // Once workerA reads headers for its retry, it receives gen 2 and servedGeneration advances to 2.
    assert.deepEqual(buildPersonaHeader(workerA.persona, APP_ORIGIN), { Authorization: 'Bearer tok_gen2' })
    assert.equal(workerA.persona.session?.generation, 2)
  })

  test('H-23: detectSessionExpiry cleanly identifies 401, login-redirect, and 403 invalid_token challenges without RBAC or app-body false positives', async t => {
    assert.deepEqual(detectSessionExpiry({ status: 401 }), { expired: true, reason: 'http_401' })
    assert.deepEqual(
      detectSessionExpiry({ status: 200, headers: { 'X-Clerk-Auth-Status': 'signed-out' } }),
      { expired: false, reason: null },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 302,
        headers: { Location: '/login?next=/dashboard' },
        loginUrl: `${APP_ORIGIN}/login`,
        requestOrigin: APP_ORIGIN,
      }),
      { expired: true, reason: 'login_redirect', redirectTarget: `${APP_ORIGIN}/login?next=/dashboard` },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 302,
        headers: { Location: '/dashboard' },
        requestOrigin: APP_ORIGIN,
      }),
      {
        expired: false,
        reason: null,
        inconclusive: 'unattributed_redirect',
        redirectTarget: `${APP_ORIGIN}/dashboard`,
      },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 403,
        body: JSON.stringify({ error: 'session_expired', message: 'Your session has expired' }),
      }),
      { expired: false, reason: null, inconclusive: 'unexpected_status' },
    )
    assert.deepEqual(
      detectSessionExpiry({
        status: 403,
        headers: { 'WWW-Authenticate': 'Bearer error="invalid_token"' },
      }),
      { expired: true, reason: 'http_403_session_expired' },
    )
    // Normal RBAC 403 must NOT be mistaken for session expiry!
    assert.deepEqual(
      detectSessionExpiry({
        status: 403,
        body: JSON.stringify({ error: 'Forbidden: admin role required' }),
      }),
      { expired: false, reason: null, inconclusive: 'unexpected_status' },
    )

    // isSessionExpired helper
    assert.equal(isSessionExpired(null), true)
    assert.equal(isSessionExpired({ headerType: 'bearer', value: 'x', adapterUsed: 'json', expiresAt: Date.now() - 1000 }), true)
    assert.equal(isSessionExpired({ headerType: 'bearer', value: 'x', adapterUsed: 'json', expiresAt: Date.now() + 60_000 }), false)

    // testPersonaAuth refuses to follow a same-origin 302 -> /login into a false-green 200 login page!
    const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => labEnv[Symbol.dispose]())
    const verifyPath = `/protected?view=${'x'.repeat(300)}`

    const server = createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/login') {
        res.writeHead(200, { 'set-cookie': 'sid=fixture-expired; Path=/' })
        res.end('{}')
        return
      }
      if (req.url === '/') {
        res.writeHead(req.headers.cookie?.includes('sid=fixture-expired') ? 200 : 401)
        res.end()
        return
      }
      if (req.url === verifyPath) {
        res.writeHead(302, { location: '/login?next=/protected' })
        res.end()
        return
      }
      if (req.url?.startsWith('/login')) {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(`<html><body>Sign in ${randomUUID()}</body></html>`)
        return
      }
      const challenge = req.url === '/api/data' ? { 'www-authenticate': 'Bearer error="invalid_token"' } : {}
      res.writeHead(403, { 'content-type': 'application/json', ...challenge })
      res.end(JSON.stringify({ error: 'token_expired' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => new Promise<void>(r => server.close(() => r())))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

    const storage = makeTempStore(t, 'kovo-h23-expiry-')
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'Expiry Test App',
      seeds: [origin],
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'expired_user',
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'login',
      loginConfig: { adapter: 'json', email: 'fixture@example.test', loginUrl: `${origin}/login` },
      secret: 'fixture-password',
      canaryMarkers: [],
    })
    const broker = new RequestBroker({
      killSwitch: new GlobalKillSwitch(),
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })

    const redirRes = await testPersonaAuth(storage, broker, { projectId: project.id, personaId: persona.id, origin, path: verifyPath })
    assert.equal(redirRes.ok, false)
    assert.equal(redirRes.status, 302)
    assert.equal(redirRes.outcome, 'expired')
    assert.match(redirRes.authHint, /Session expired \(redirected to login\)/)

    const forbiddenRes = await testPersonaAuth(storage, broker, { projectId: project.id, personaId: persona.id, origin, path: '/api/data' })
    assert.equal(forbiddenRes.ok, false)
    assert.equal(forbiddenRes.status, 403)
    assert.equal(forbiddenRes.outcome, 'expired')
    assert.match(forbiddenRes.authHint, /Session expired \(HTTP 403\)/)

    // The same body without the challenge is the app's own denial, never an expired session.
    const bodyOnly = await testPersonaAuth(storage, broker, { projectId: project.id, personaId: persona.id, origin, path: '/api/invite' })
    assert.equal(bodyOnly.outcome, 'rejected')
  })
})
