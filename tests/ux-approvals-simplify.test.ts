import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCommand } from '../src/domain.ts'
import type { StateChangeApprovalLedger } from '../src/server/boundary/transport/approval-judge.ts'
import { BrokerApprovalRequired, BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { computeApprovalHeadersDigest } from '../src/server/approval-pattern.ts'
import { Execution } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const APP_ORIGIN = requireCanonicalOrigin('https://app.example.test')
const LAB_ORIGIN = requireCanonicalOrigin('http://localhost:3000')

function makeStorage(t: { after(fn: () => void): void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ux-approvals-'))
  const storage = new Store(dir)
  t.after(() => {
    try { storage.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

function makeBroker(calls: Array<{ method: string; url: string }>, address = '93.184.216.34'): RequestBroker {
  return new RequestBroker({
    resolve: async () => [{ address, family: 4 }],
    transport: async (url: URL, _address: unknown, _signal: AbortSignal, options?: { method?: string }) => {
      calls.push({ method: options?.method ?? 'GET', url: url.href })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
}

interface RunOpts {
  tier: 0 | 1 | 2 | 3
  approvalPolicy?: 'auto_review' | 'yolo' | 'strict'
  sandboxWriteAllowlist?: Array<{ origin: string; method: string; pathPattern: string }>
}

function createPublicRun(storage: Store, opts: RunOpts) {
  return createRunOf(storage, 'public', APP_ORIGIN, opts)
}

function createRunOf(
  storage: Store,
  environment: 'public' | 'local-lab',
  origin: string,
  opts: RunOpts,
) {
  const project = storage.createProject({
    requestId: randomUUID(),
    name: `UX Approvals ${randomUUID().slice(0, 6)}`,
    seeds: [origin],
    environment,
    ...(opts.sandboxWriteAllowlist ? { sandboxWriteAllowlist: opts.sandboxWriteAllowlist } : {}),
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify simplified Tier + Approval Policy behavior',
    sourceMode: opts.tier === 0 ? 'prepared' : 'public',
    capabilityTier: opts.tier,
    ...(opts.approvalPolicy ? { approvalPolicy: opts.approvalPolicy } : {}),
  } as Parameters<Store['createRun']>[0])
  return { projectId: project.id, runId }
}

function approveScopeForRun(
  storage: Store,
  runId: string,
  overrides: { capabilityTier?: 0 | 1 | 2 | 3; approvalPolicy?: 'auto_review' | 'yolo' | 'strict' } = {},
) {
  storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
  const discovered = storage.run(runId)
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    ...overrides,
  }))
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })
  return storage.run(runId)
}

function buildExecutionGrant(execution: Execution, storage: Store, runId: string): Grant {
  return buildScopedExecutionGrant(execution, storage, runId).grant
}

/** Grant plus the host-attested worker assignment that a scoped Tier-3 grant must bind (DA R2 L11 P0-1). */
function buildScopedExecutionGrant(
  execution: Execution,
  storage: Store,
  runId: string,
  origin = APP_ORIGIN,
): { grant: Grant; assignmentId: string } {
  const run = storage.run(runId)
  const created = storage.makeWorker(run, 'investigation', run.candidates[0], 'Approvals worker', 'Verify broker gate', {
    sourceOrigins: [origin],
  })
  const assignment = placeWorker(storage, created.id, { status: 'running', lease: randomUUID() })!
  const job = { assignment, origins: new Set([origin]), controller: new AbortController() }
  const priv = execution as unknown as Record<string, any>
  const { grant } = priv.buildGrant(job, run, new Set([origin])) as { grant: Grant }
  return { grant, assignmentId: assignment.id }
}

// ---------------------------------------------------------------------------
// 1. Default environmentMode derivation & explicit lock preservation
// ---------------------------------------------------------------------------

test('Tier 0/1/2 public runs remain prod_readonly and refuse writes', async t => {
  const storage = makeStorage(t)
  for (const tier of [0, 1, 2] as const) {
    const { runId } = createPublicRun(storage, { tier })
    assert.equal(storage.run(runId).environmentMode, 'prod_readonly', `Tier ${tier} public run must default to prod_readonly`)
    assert.equal(storage.scopePolicy(runId).mode, 'prod_readonly')
  }

  // Tier 2 public run still blocks state-changing POST with BrokerDenied
  const { runId } = createPublicRun(storage, { tier: 2 })
  approveScopeForRun(storage, runId)
  const calls: Array<{ method: string; url: string }> = []
  const execution = new Execution(storage, { broker: makeBroker(calls) })
  t.after(() => execution.stop())
  const grant = buildExecutionGrant(execution, storage, runId)

  await assert.rejects(
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"blocked"}',
    }, grant, AbortSignal.timeout(5_000)),
    (err: unknown) => err instanceof BrokerDenied && /prod_readonly/.test(err.message),
  )
  assert.equal(calls.length, 0)
})

test('Tier 3 (createRun, setScope upgrade, or setApprovalPolicy yolo) derives staging_isolated unless explicitly locked', t => {
  const storage = makeStorage(t)

  // A. createRun with Tier 3 -> staging_isolated
  const t3 = createPublicRun(storage, { tier: 3, approvalPolicy: 'auto_review' })
  assert.equal(storage.run(t3.runId).environmentMode, 'staging_isolated')
  assert.equal(storage.scopePolicy(t3.runId).mode, 'staging_isolated')

  // B. createRun with Tier 1 -> prod_readonly; upgrading via setScope to Tier 3 -> staging_isolated
  const upgraded = createPublicRun(storage, { tier: 1 })
  assert.equal(storage.run(upgraded.runId).environmentMode, 'prod_readonly')
  approveScopeForRun(storage, upgraded.runId, { capabilityTier: 3, approvalPolicy: 'auto_review' })
  assert.equal(storage.run(upgraded.runId).environmentMode, 'staging_isolated')

  // C. Switching approvalPolicy to yolo unlocks staging_isolated
  const switched = createPublicRun(storage, { tier: 2 })
  assert.equal(storage.run(switched.runId).environmentMode, 'prod_readonly')
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId: switched.runId,
    action: 'set_approval_policy',
    approvalPolicy: 'yolo',
  }))
  assert.equal(storage.run(switched.runId).environmentMode, 'staging_isolated')

  // D. Explicit setEnvironmentMode(run, 'prod_readonly') lock is NEVER overridden by setScope or yolo switch
  const locked = createPublicRun(storage, { tier: 1 })
  storage.setEnvironmentMode(storage.run(locked.runId), 'prod_readonly')
  approveScopeForRun(storage, locked.runId, { capabilityTier: 3, approvalPolicy: 'yolo' })
  assert.equal(storage.run(locked.runId).environmentMode, 'prod_readonly', 'explicit prod_readonly lock survives setScope')
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId: locked.runId,
    action: 'set_approval_policy',
    approvalPolicy: 'yolo',
  }))
  assert.equal(storage.run(locked.runId).environmentMode, 'prod_readonly', 'explicit prod_readonly lock survives setApprovalPolicy(yolo)')
})

// ---------------------------------------------------------------------------
// 2. Broker enforcement
// ---------------------------------------------------------------------------

test('a stored non-lab Tier 3 run is read-only under every policy, yolo included', async t => {
  const storage = makeStorage(t)
  for (const approvalPolicy of ['yolo', 'auto_review', 'strict'] as const) {
    const { runId } = createPublicRun(storage, { tier: 3, approvalPolicy })
    approveScopeForRun(storage, runId)
    const calls: Array<{ method: string; url: string }> = []
    const execution = new Execution(storage, { broker: makeBroker(calls) })
    t.after(() => execution.stop())
    const grant = buildExecutionGrant(execution, storage, runId)
    for (const [method, pathAndQuery] of [['POST', '/api/items'], ['DELETE', '/api/items/42']] as const)
      await assert.rejects(
        execution.broker.executeHttp({
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: APP_ORIGIN,
          method,
          pathAndQuery,
        }, grant, AbortSignal.timeout(5_000)),
        (err: unknown) => err instanceof BrokerDenied && /refuses state-changing/.test(err.message),
        `${approvalPolicy}: ${method}`,
      )
    assert.equal(calls.length, 0)
  }
})

test('Tier 3 + strict asks every write of a lab, and one recorded approval admits exactly one request', async t => {
  const storage = makeStorage(t)
  const { runId } = createRunOf(storage, 'local-lab', LAB_ORIGIN, { tier: 3, approvalPolicy: 'strict' })
  const run = approveScopeForRun(storage, runId)
  const calls: Array<{ method: string; url: string }> = []
  const execution = new Execution(storage, { broker: makeBroker(calls, '127.0.0.1') })
  t.after(() => execution.stop())
  const { grant, assignmentId } = buildScopedExecutionGrant(execution, storage, runId, LAB_ORIGIN)
  const headers = { 'Content-Type': 'application/json' }
  const send = (method: 'POST' | 'DELETE', pathAndQuery: string, body?: string) =>
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: LAB_ORIGIN,
      method,
      pathAndQuery,
      ...(body === undefined ? {} : { headers, body }),
    }, grant, AbortSignal.timeout(5_000))

  const body = '{"name":"safe"}'
  await assert.rejects(send('POST', '/api/items', body), BrokerApprovalRequired)
  assert.equal(calls.length, 0)
  const { stateChangeApprovals } = execution as unknown as { stateChangeApprovals: StateChangeApprovalLedger }
  stateChangeApprovals.grant(
    {
      ...{ runId, origin: LAB_ORIGIN, method: 'POST', pathAndQuery: '/api/items', body, headers },
      // Scoped grant (DA R2 L11 P0-1): bound to the consuming worker and its canonical header digest.
      ...{ headersDigest: computeApprovalHeadersDigest(headers), assignmentId, scopeRevision: run.scopeRevision },
    },
    { expiresAt: Date.now() + 60_000 },
  )
  assert.equal((await send('POST', '/api/items', body)).status, 200)
  await assert.rejects(send('POST', '/api/items', body), BrokerApprovalRequired, 'the approval is spent')
  await assert.rejects(send('DELETE', '/api/items/42'), BrokerApprovalRequired)
  assert.equal(calls.length, 1)
})

test('approveSimilarEndpoint creates consistent approved pattern + durable lease matching trailing-slash & ID variants', t => {
  const storage = makeStorage(t)
  const { runId } = createPublicRun(storage, { tier: 3, approvalPolicy: 'auto_review' })
  const run = approveScopeForRun(storage, runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'Delete probe', 'Test approve similar')
  const card = storage.createApprovalRequest(run, worker, {
    origin: APP_ORIGIN,
    method: 'DELETE',
    pathAndQuery: '/api/items/12345?dryRun=1',
    rationale: 'Verify DELETE authorization',
    requestPreview: 'DELETE /api/items/12345',
    riskLevel: 'high',
  })

  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'approve_similar_endpoint',
    approvalId: card.id,
  }))

  // Durable lease matches numeric IDs, UUIDs, Mongo IDs, query variants, and trailing slashes
  assert.equal(storage.leaseAuthorizes(runId, APP_ORIGIN, 'DELETE', '/api/items/67890'), true)
  assert.equal(storage.leaseAuthorizes(runId, APP_ORIGIN, 'DELETE', '/api/items/67890/'), true)
  assert.equal(storage.leaseAuthorizes(runId, APP_ORIGIN, 'DELETE', '/api/items/507f1f77bcf86cd799439011?v=2'), true)
  // Different method or sibling literal verb never matches
  assert.equal(storage.leaseAuthorizes(runId, APP_ORIGIN, 'POST', '/api/items/67890'), false)
  assert.equal(storage.leaseAuthorizes(runId, APP_ORIGIN, 'DELETE', '/api/items/purge'), false)
})
