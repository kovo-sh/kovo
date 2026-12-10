import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { runCommand } from '../src/domain.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, Transport } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  evaluateScopeRequest,
  isVerifiedReadOnlyGraphqlQuery,
  tenantTagForRun,
} from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { Store } from '../src/server/store.ts'
import type { Assignment } from '../src/server/store.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

// ============================================================================
// CLAUDE_AUDIT Tier 2 — H-3 (GraphQL read-only & JSON key parity) + H-4
// (Batch/race approval smuggling prevention)
// ============================================================================

const APP_ORIGIN = 'https://app.example.com'
const PUBLIC_ADDRESS = { address: '93.184.216.34', family: 4 }

function makeScopePolicy(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
  return {
    mode: 'prod_readonly',
    targetOrigins: [APP_ORIGIN],
    authOrigins: [],
    assetOrigins: [],
    routeDenylist: [],
    tenantTag: tenantTagForRun('run-t2-sec'),
    ...overrides,
  }
}

function makeRecordingBroker(calls: Array<{ method: string; url: string }>): RequestBroker {
  return new RequestBroker({
    resolve: async () => [PUBLIC_ADDRESS],
    transport: async (url: URL, _address: unknown, _signal: AbortSignal, options?: { method?: string }) => {
      calls.push({ method: options?.method ?? 'GET', url: url.href })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
}

function makeScopeGrant(scope: ScopePolicy): Grant {
  return {
    tier: 3,
    canRead: origin => scope.targetOrigins.includes(origin),
    scopePolicy: scope,
    audit: () => {},
  }
}

function fixtureTransport(): Transport {
  return (url, _address, signal, options) => new Promise((resolve, reject) => {
    const req = httpRequest(url, { method: options?.method ?? 'GET', headers: options?.headers }, res => {
      const chunks: Buffer[] = []
      res.on('data', chunk => chunks.push(Buffer.from(chunk)))
      res.on('end', () => resolve({
        status: res.statusCode ?? 0,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }))
    })
    req.on('error', reject)
    const onAbort = () => req.destroy(new Error('aborted'))
    signal.addEventListener('abort', onAbort, { once: true })
    req.on('close', () => signal.removeEventListener('abort', onAbort))
    if (options?.body !== undefined) req.write(options.body)
    req.end()
  })
}

async function waitForPendingCard(storage: Store, runId: string, timeoutMs = 8_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const card = storage.listApprovalRequests(runId, 'pending')[0]
    if (card) return card
    await delay(20)
  }
  throw new Error('Timed out waiting for a Tier-3 approval card')
}

async function makeExecutionHarness(
  t: Parameters<typeof startHttpFixture>[0],
  opts: { environment?: 'public' | 'local-lab'; approvalPolicy?: 'auto_review' | 'strict' | 'yolo' } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-t2-broker-approvals-'))
  const storage = new Store(dir)
  const fixture = await startHttpFixture(t, (_req, _body, res) => {
    res.setHeader('Content-Type', 'application/json')
    res.end('{"ok":true}')
  })
  const environment = opts.environment ?? 'public'
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: environment === 'local-lab' ? '1' : undefined })

  // Use a virtual public origin so public-target auto_review rules apply while the custom
  // transport forwards directly to the local HTTP fixture.
  const targetOrigin = environment === 'public' ? APP_ORIGIN : fixture.origin
  const transportToFixture: Transport = (url, address, signal, options) => {
    const rewritten = new URL(`${url.pathname}${url.search}`, fixture.origin)
    return fixtureTransport()(rewritten, address, signal, options)
  }
  const publicBroker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDRESS],
    transport: transportToFixture,
  })
  const execWithBroker = new Execution(storage, { broker: publicBroker })
  t.after(async () => {
    await execWithBroker.stop()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })

  const { runId } = await setupApprovedRun(storage, {
    seeds: [targetOrigin],
    tier: 3,
    environment,
  })
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  if (opts.approvalPolicy) {
    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'set_approval_policy',
      approvalPolicy: opts.approvalPolicy,
    }))
  }
  const run = storage.run(runId)
  const created = storage.makeWorker(
    run,
    'investigation',
    undefined,
    'T2 approvals verification',
    'Verify per-target Tier-3 approval evaluation',
    { sourceOrigins: [targetOrigin] },
  )
  storage.updateWorker(created.id, { status: 'running' })
  const assignment = storage.worker(created.id) as Assignment
  const job = { assignment, origins: new Set([targetOrigin]), controller: new AbortController() }
  const priv = execWithBroker as unknown as Record<string, any>
  // Keep this unit harness deterministic: don't spin up background recon/floor probes on resume.
  priv.scheduleWake = () => undefined
  const { grant } = priv.buildGrant(job, storage.run(runId), new Set([targetOrigin])) as { grant: Grant }
  const signal = () => AbortSignal.timeout(15_000)

  return {
    storage,
    execution: execWithBroker,
    priv,
    fixture,
    targetOrigin,
    runId,
    job,
    grant,
    broker: publicBroker,
    signal,
  }
}

// ---------------------------------------------------------------------------
// H-3: Non-GraphQL POST with GraphQL-shaped JSON is NOT read-only
// ---------------------------------------------------------------------------

test('H-3: non-GraphQL POST with { query: "query { ok }" } is NOT read-only in prod_readonly or staging', async () => {
  // Host-confirmed GraphQL mounts (H-3): the ONLY evidence of a GraphQL endpoint; path names never are.
  const confirmedGraphqlEndpoints = ['/graphql', '/api/graphql', '/v1/graphql']
  const prodScope = makeScopePolicy({ mode: 'prod_readonly', confirmedGraphqlEndpoints })
  const stagingScope = makeScopePolicy({ mode: 'staging_isolated', confirmedGraphqlEndpoints })
  const confirmed = { confirmedEndpoints: confirmedGraphqlEndpoints }
  const gqlShapedBody = JSON.stringify({ query: 'query { ok }' })

  const nonGraphqlPaths = [
    '/api/users/delete',
    '/api/items',
    '/api/search',
    '/api/users/delete?next=/graphql',
    '/graphql/delete',
    '/graphql/../admin/delete',
    '/graphql/%2e%2e/admin/delete',
  ]

  for (const pathAndQuery of nonGraphqlPaths) {
    assert.equal(
      isVerifiedReadOnlyGraphqlQuery(pathAndQuery, gqlShapedBody, { 'Content-Type': 'application/json' }, confirmed),
      false,
      `${pathAndQuery} must NOT be classified as a read-only GraphQL route`,
    )
    assert.equal(
      isVerifiedReadOnlyGraphqlQuery(pathAndQuery, 'query { ok }', { 'Content-Type': 'application/graphql' }, confirmed),
      false,
      `${pathAndQuery} with spoofed application/graphql header must NOT bypass route check`,
    )

    const prodDecision = evaluateScopeRequest(prodScope, {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery,
      headers: { 'Content-Type': 'application/json' },
      body: gqlShapedBody,
    })
    assert.equal(prodDecision.allowed, false, `prod_readonly must refuse POST ${pathAndQuery}`)
    assert.equal(prodDecision.code, 'readonly_environment')

    const stagingDecision = evaluateScopeRequest(stagingScope, {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery,
      headers: { 'Content-Type': 'application/json' },
      body: gqlShapedBody,
    })
    assert.equal(stagingDecision.allowed, false, `staging_isolated must refuse untagged POST ${pathAndQuery}`)
    assert.equal(stagingDecision.code, 'staging_untagged_mutation')
  }

  // End-to-end through RequestBroker under prod_readonly: blocked before hitting wire
  const calls: Array<{ method: string; url: string }> = []
  const broker = makeRecordingBroker(calls)
  const grant = makeScopeGrant(prodScope)

  await assert.rejects(
    broker.executeHttp({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/users/delete',
      headers: { 'Content-Type': 'application/json' },
      body: gqlShapedBody,
    }, grant, AbortSignal.timeout(5_000)),
    (err: unknown) => err instanceof BrokerDenied && /prod_readonly/.test(err.message),
  )
  assert.equal(calls.length, 0, 'blocked non-GraphQL POST must never hit the wire')

  // Contrast: genuine GraphQL endpoints with a strict read-only query ARE permitted
  for (const validPath of ['/graphql', '/api/graphql', '/v1/graphql?op=Viewer']) {
    const res = await broker.executeHttp({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: validPath,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'query Viewer { viewer { id } }', operationName: 'Viewer', variables: {} }),
    }, grant, AbortSignal.timeout(5_000))
    assert.equal(res.status, 200)
  }
  assert.equal(calls.length, 3)

  // Cold start: without a host-confirmed endpoint even `/graphql` + a valid read is a write (fail closed).
  for (const validPath of ['/graphql', '/api/graphql']) {
    const read = JSON.stringify({ query: '{ viewer { id } }' })
    assert.equal(isVerifiedReadOnlyGraphqlQuery(validPath, read, { 'Content-Type': 'application/json' }), false)
    const cold = evaluateScopeRequest(makeScopePolicy({ mode: 'prod_readonly' }), {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: validPath,
      headers: { 'Content-Type': 'application/json' },
      body: read,
    })
    assert.equal(cold.allowed, false, `cold-start POST ${validPath} must fail closed`)
  }
})

// ---------------------------------------------------------------------------
// H-3: Escaped/duplicate JSON key smuggling, multi-op, & alias tricks fail closed
// ---------------------------------------------------------------------------

test('H-3: escaped/duplicate GraphQL JSON keys, mutation smuggling, and ambiguous multi-op documents fail closed', async () => {
  const confirmed = { confirmedEndpoints: ['/graphql'] }
  const prodScope = makeScopePolicy({ mode: 'prod_readonly', confirmedGraphqlEndpoints: confirmed.confirmedEndpoints })
  const calls: Array<{ method: string; url: string }> = []
  const broker = makeRecordingBroker(calls)
  const grant = makeScopeGrant(prodScope)

  const bypassBodies: Array<{ label: string; body: string; headers?: Record<string, string> }> = [
    {
      label: 'unicode-escaped second query key with mutation',
      body: '{"query":"query { x }","\\u0071uery":"mutation { del }"}',
    },
    {
      label: 'unicode-escaped first query key with mutation (first-key-wins parity attack)',
      body: '{"\\u0071uery":"mutation { del }","query":"query { x }"}',
    },
    {
      label: 'sole unicode-escaped query key',
      body: '{"\\u0071uery":"query { ok }"}',
    },
    {
      label: 'duplicate exact query key (mutation first, query last)',
      body: '{"query":"mutation { del }","query":"query { x }"}',
    },
    {
      label: 'duplicate exact query key (query first, mutation last)',
      body: '{"query":"query { x }","query":"mutation { del }"}',
    },
    {
      label: 'case-variant duplicate query key',
      body: '{"query":"query { x }","Query":"mutation { del }"}',
    },
    {
      label: 'nested duplicate key in variables',
      body: '{"query":"query($id: ID!) { user(id: $id) { id } }","variables":{"id":"1","id":"2"}}',
    },
    {
      label: 'multi-operation smuggling (query + mutation)',
      body: JSON.stringify({ query: 'query Safe { viewer { id } } mutation Evil { deleteAll { ok } }', operationName: 'Safe' }),
    },
    {
      label: 'ambiguous multi-operation document (two queries, no operationName)',
      body: JSON.stringify({ query: 'query A { viewer { id } } query B { secrets { value } }' }),
    },
    {
      label: 'stray top-level name before a shorthand selection',
      body: JSON.stringify({ query: 'reset { cache }' }),
    },
    {
      label: 'subscription operation',
      body: JSON.stringify({ query: 'subscription { auditEvents { id } }' }),
    },
    {
      label: 'operation-keyword alias confusion',
      body: JSON.stringify({ query: 'query: mutation { deleteAll }' }),
    },
    {
      label: 'non-GraphQL arbitrary string inside query key',
      body: JSON.stringify({ query: 'delete all users' }),
    },
    {
      label: 'mismatched operationName',
      body: JSON.stringify({ query: 'query Viewer { viewer { id } }', operationName: 'AdminDelete' }),
    },
    {
      label: 'persistedQuery APQ extension smuggling',
      body: JSON.stringify({
        query: 'query { ok }',
        extensions: { persistedQuery: { version: 1, sha256Hash: 'deadbeef' } },
      }),
    },
    {
      label: 'compressed Content-Encoding on GraphQL route',
      body: JSON.stringify({ query: 'query { ok }' }),
      headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
    },
    {
      label: 'raw GraphQL multi-op smuggling via application/graphql',
      body: 'query Safe { viewer { id } }\nmutation Evil { nuke }',
      headers: { 'Content-Type': 'application/graphql' },
    },
  ]

  for (const tc of bypassBodies) {
    const headers = tc.headers ?? { 'Content-Type': 'application/json' }
    assert.equal(
      isVerifiedReadOnlyGraphqlQuery('/graphql', tc.body, headers, confirmed),
      false,
      `${tc.label} must fail closed (NOT read-only)`,
    )
    const decision = evaluateScopeRequest(prodScope, {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      headers,
      body: tc.body,
    })
    assert.equal(decision.allowed, false, `prod_readonly must refuse: ${tc.label}`)
    assert.equal(decision.code, 'readonly_environment')

    await assert.rejects(
      broker.executeHttp({
        origin: APP_ORIGIN,
        method: 'POST',
        pathAndQuery: '/graphql',
        headers,
        body: tc.body,
      }, grant, AbortSignal.timeout(5_000)),
      (err: unknown) => err instanceof BrokerDenied && /prod_readonly/.test(err.message),
      `broker must deny in prod_readonly: ${tc.label}`,
    )
  }
  assert.equal(calls.length, 0, 'none of the smuggled GraphQL requests may reach the wire')

  // Controls: spec-valid read-only documents work cleanly — fragments, aliases (ordinary GraphQL, no blanket ban), a query
  // NAMED `mutation`, and a named query selected out of an all-query document.
  const readBodies = [
    { query: 'query Viewer { viewer { ...UserFields } } fragment UserFields on User { id email }', operationName: 'Viewer' },
    { query: 'query { a: viewer { id } }' },
    { query: '{ a1: viewer { id } a2: viewer { id } }' },
    { query: 'query mutation { viewer { id } }' },
    { query: 'query A { viewer { id } } query B { me { id } }', operationName: 'A' },
  ]
  for (const read of readBodies) {
    const body = JSON.stringify(read)
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', body, { 'Content-Type': 'application/json' }, confirmed), true, body)
    const ok = await broker.executeHttp({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: { 'Content-Type': 'application/json' },
      body,
    }, grant, AbortSignal.timeout(5_000))
    assert.equal(ok.status, 200)
  }
  assert.equal(calls.length, readBodies.length)
})

// ---------------------------------------------------------------------------
// H-4: a single Tier 3 decision never lets a benign request smuggle a
// destructive sibling DELETE.
// ---------------------------------------------------------------------------

test('H-4: direct waitForTier3Approval refuses unjudged additionalApprovalTargets', async t => {
  const h = await makeExecutionHarness(t, { environment: 'public', approvalPolicy: 'auto_review' })
  const decision = await h.priv.waitForTier3Approval(h.job, {
    origin: h.targetOrigin,
    method: 'POST',
    pathAndQuery: '/search',
    rationale: 'Attempt to smuggle DELETE via additionalApprovalTargets',
    requestPreview: 'POST /search',
    bodyPreview: '{"q":"ok"}',
    additionalApprovalTargets: [{
      origin: h.targetOrigin,
      method: 'DELETE',
      pathAndQuery: '/api/users/1',
      instances: 1,
    }],
    secrets: [],
  }, h.signal())
  assert.equal(decision.approved, false, 'non-empty additionalApprovalTargets must fail closed')
  assert.equal(
    h.grant.isStateChangeApproved!(h.targetOrigin, 'DELETE', '/api/users/1', {
      personaHandle: null, body: null, hasMultipart: false,
    }),
    false,
    'smuggled DELETE target must never receive a grant',
  )
})

test('H-4: a human-approved direct Tier 3 decision authorizes only that target and returns no grant payload', async t => {
  const h = await makeExecutionHarness(t, { environment: 'public', approvalPolicy: 'strict' })
  const context = { personaHandle: null, body: '{"id":1}', hasMultipart: false }
  const pending = h.priv.waitForTier3Approval(h.job, {
    origin: h.targetOrigin,
    method: 'POST',
    pathAndQuery: '/api/items',
    rationale: 'Operator-approved single state change',
    requestPreview: 'POST /api/items',
    bodyPreview: context.body,
    secrets: [],
  }, h.signal())
  const card = await waitForPendingCard(h.storage, h.runId)
  assert.equal(card.method, 'POST')
  assert.equal(card.pathAndQuery, '/api/items')
  h.storage.decideApproval(h.storage.run(h.runId), card.id, 'approved')
  assert.deepEqual(await pending, { approved: true })

  const approve = h.grant.isStateChangeApproved!
  assert.equal(approve(h.targetOrigin, 'DELETE', '/api/items', context), false, 'sibling verb is never granted')
  assert.equal(approve(h.targetOrigin, 'POST', '/api/items', context), true, 'exact target is authorized')
})
