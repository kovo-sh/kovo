import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after } from 'node:test'
import { createPersona, runCommand } from '../src/domain.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerAuditMeta, Grant } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const APP_ORIGIN = 'http://app.localhost:3000'
const LAB_ADDRESS = { address: '127.0.0.1', family: 4 }

/**
 * One Store per file (opening one runs every migration): each test still creates its own project + run and reads only
 * its own run-scoped events, so tests never observe each other's rows.
 */
let sharedStorage: { readonly storage: Store; readonly dir: string } | null = null
after(() => {
  if (!sharedStorage) return
  try { sharedStorage.storage.close() } catch { /* already closed */ }
  rmSync(sharedStorage.dir, { recursive: true, force: true })
})
function makeStorage(): Store {
  if (!sharedStorage) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ux-exec-polish-'))
    sharedStorage = { storage: new Store(dir), dir }
  }
  return sharedStorage.storage
}

function makeStubBroker(calls: Array<{ method: string; url: string; ts: number }>): RequestBroker {
  return new RequestBroker({
    resolve: async () => [LAB_ADDRESS],
    transport: async (url: URL, _address: unknown, _signal: AbortSignal, options?: { method?: string }) => {
      calls.push({ method: options?.method ?? 'GET', url: url.href, ts: Date.now() })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
}

function createAndApproveRun(
  storage: Store,
  opts: {
    origin?: string
    tier?: 0 | 1 | 2 | 3
    maxRpsPerOrigin?: number
    approvedPersonaIds?: string[]
  } = {},
) {
  const origin = opts.origin ?? APP_ORIGIN
  const project = storage.createProject({
    requestId: randomUUID(),
    name: `UX Exec Polish ${randomUUID().slice(0, 6)}`,
    seeds: [origin],
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify live maxRpsPerOrigin and BrokerDenied diagnostic metadata',
    capabilityTier: opts.tier ?? 2,
    ...(opts.maxRpsPerOrigin !== undefined ? { maxRpsPerOrigin: opts.maxRpsPerOrigin } : {}),
  } as Parameters<Store['createRun']>[0])

  storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
  const discovered = storage.run(runId)
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    ...(opts.approvedPersonaIds ? { approvedPersonaIds: opts.approvedPersonaIds } : {}),
  }))
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })
  return { projectId: project.id, runId, origin }
}

function buildExecutionGrant(
  execution: Execution,
  storage: Store,
  runId: string,
  origin = APP_ORIGIN,
): { grant: Grant; assignmentId: string } {
  const run = storage.run(runId)
  const created = storage.makeWorker(run, 'investigation', run.candidates[0], 'Polish worker', 'Verify grant contract', {
    sourceOrigins: [origin],
  })
  const assignment = placeWorker(storage, created.id, { status: 'running', lease: randomUUID() })!
  const job = { assignment, origins: new Set([origin]), controller: new AbortController() }
  const priv = execution as unknown as Record<string, any>
  const built = priv.buildGrant(job, run, new Set([origin])) as { grant: Grant }
  return { grant: built.grant, assignmentId: assignment.id }
}

// ---------------------------------------------------------------------------
// 1. Live dynamic maxRpsPerOrigin on Grant
// ---------------------------------------------------------------------------

test('Live maxRpsPerOrigin: updating run.maxRpsPerOrigin mid-run updates an existing Grant and broker throttle immediately', async t => {
  const storage = makeStorage()
  const { runId } = createAndApproveRun(storage, { tier: 2, maxRpsPerOrigin: 10 })
  const calls: Array<{ method: string; url: string; ts: number }> = []
  const execution = new Execution(storage, { broker: makeStubBroker(calls) })
  t.after(() => execution.stop())

  // Build Grant once at worker admission (maxRpsPerOrigin = 10)
  const { grant } = buildExecutionGrant(execution, storage, runId)
  assert.equal(grant.maxRpsPerOrigin, 10)
  assert.equal(grant.getMaxRpsPerOrigin?.(), 10)

  // Spread clone (like ScopedBrowser does) must keep live lookup via getMaxRpsPerOrigin
  const spreadGrant: Grant = { ...grant }

  // Warm the origin bucket at 10 RPS
  await execution.broker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: APP_ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/ping-1',
  }, grant, AbortSignal.timeout(5_000))
  assert.equal(calls.length, 1)

  // Mid-run RPS slider change via raise_budget command: raise to 15 without rebuilding Grant
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'raise_budget',
    maxRpsPerOrigin: 15,
  }))
  assert.equal(grant.maxRpsPerOrigin, 15, 'existing Grant.maxRpsPerOrigin must immediately reflect raise_budget update')
  assert.equal(grant.getMaxRpsPerOrigin?.(), 15)
  assert.equal(spreadGrant.getMaxRpsPerOrigin?.(), 15, 'spread Grant must still observe live RPS via getMaxRpsPerOrigin')

  // Mid-run throttle DOWN to 2 RPS without rebuilding Grant (2, not 1: the same live-throttle proof at half the wait)
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'raise_budget',
    maxRpsPerOrigin: 2,
  }))
  assert.equal(grant.maxRpsPerOrigin, 2, 'existing Grant.maxRpsPerOrigin must immediately reflect lowered RPS')

  // First requests after the drop drain the clamped bucket; the next one must wait ~500ms (vs ~50ms at 20 RPS)
  await execution.broker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: APP_ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/slow-0',
  }, grant, AbortSignal.timeout(5_000))
  await execution.broker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: APP_ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/slow-1',
  }, grant, AbortSignal.timeout(5_000))
  const tStart = Date.now()
  await execution.broker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin: APP_ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/slow-2',
  }, grant, AbortSignal.timeout(5_000))
  const slowDeltaMs = Date.now() - tStart
  assert.ok(
    slowDeltaMs >= 375,
    `expected 2 RPS live throttle to delay the request by ~500ms, got ${slowDeltaMs}ms`,
  )

  // Mid-run throttle UP to 20 RPS without rebuilding Grant
  storage.updateRun(runId, { maxRpsPerOrigin: 20 })
  assert.equal(grant.maxRpsPerOrigin, 20)

  // Wait 200ms so at 20 RPS the bucket refills ~4 tokens (at 2 RPS it would still be < 1 token)
  await new Promise(resolve => setTimeout(resolve, 200))
  const fastStart = Date.now()
  await Promise.all([
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/api/fast-1' }, grant, AbortSignal.timeout(5_000)),
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/api/fast-2' }, grant, AbortSignal.timeout(5_000)),
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/api/fast-3' }, grant, AbortSignal.timeout(5_000)),
  ])
  const fastDeltaMs = Date.now() - fastStart
  checkPerfBudget({
    file: import.meta.filename,
    name: 'live-maxrpsperorigin-updating-run-maxrpsperorigin-mid',
    ms: fastDeltaMs,
    budgetMs: 400,
  })
})

// ---------------------------------------------------------------------------
// 2. Diagnostic BrokerDenied metadata (reason, method, path, persona) + redaction
// ---------------------------------------------------------------------------

test('BrokerDenied audit metadata: emits reason, method, path, persona in broker.denied event detail with secrets redacted', async t => {
  const storage = makeStorage()
  const secretToken = 'tok_live_99887766554433221100aabbcc'
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'UX Denied Meta Project',
    seeds: [APP_ORIGIN],
  })
  const createdPersona = createProjectPersona(storage, createPersona.parse({
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'alice',
    roleLabel: 'Standard Member',
    originAllowlist: [APP_ORIGIN],
    authKind: 'bearer',
    secret: secretToken,
  }))

  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify diagnostic BrokerDenied metadata',
    capabilityTier: 2,
  } as Parameters<Store['createRun']>[0])
  storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
  const discovered = storage.run(runId)
  storage.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    approvedPersonaIds: [createdPersona.id],
  }))
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })

  const calls: Array<{ method: string; url: string; ts: number }> = []
  const execution = new Execution(storage, { broker: makeStubBroker(calls) })
  t.after(() => execution.stop())

  const { grant, assignmentId } = buildExecutionGrant(execution, storage, runId)

  // Case 1: Tier-2 disallowed DELETE with approved persona + secret token echoed in query string
  await assert.rejects(
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: APP_ORIGIN,
      method: 'DELETE',
      pathAndQuery: `/api/admin/delete?token=${secretToken}`,
      persona: 'alice',
      headers: { 'Content-Type': 'application/json' },
      body: '{"id":42}',
    }, grant, AbortSignal.timeout(5_000)),
    BrokerDenied,
  )

  const deniedAfterDelete = storage.eventsAfter(runId, 0).filter(e => e.kind === 'broker.denied')
  assert.equal(deniedAfterDelete.length, 1)
  const deleteEv = deniedAfterDelete[0]!
  assert.equal(deleteEv.detail.assignmentId, assignmentId)
  assert.equal(deleteEv.detail.origin, APP_ORIGIN)
  assert.equal(deleteEv.detail.method, 'DELETE')
  assert.equal(deleteEv.detail.persona, 'alice')
  assert.equal(typeof deleteEv.detail.reason, 'string')
  assert.ok(
    /Tier 3|read-only|not permitted|DELETE/i.test(String(deleteEv.detail.reason)),
    `expected descriptive reason, got: ${deleteEv.detail.reason}`,
  )
  assert.ok(
    String(deleteEv.detail.path).startsWith('/api/admin/delete?'),
    `expected path to be recorded, got: ${deleteEv.detail.path}`,
  )
  assert.ok(
    String(deleteEv.detail.path).includes('[redacted]'),
    `expected secret query parameter to be redacted, got: ${deleteEv.detail.path}`,
  )
  assert.ok(
    !String(deleteEv.detail.path).includes(secretToken),
    'secret token in query string must be redacted from broker.denied detail.path',
  )
  assert.ok(
    !deleteEv.message.includes(secretToken),
    'secret token must be redacted from broker.denied message',
  )
  assert.ok(
    deleteEv.message.includes('Broker denied DELETE ') && deleteEv.message.includes('app.localhost'),
    `expected descriptive broker.denied message, got: ${deleteEv.message}`,
  )

  // Case 2: Out-of-scope anonymous GET
  await assert.rejects(
    execution.broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: 'https://out-of-scope.example.test',
      method: 'GET',
      pathAndQuery: '/private/data',
    }, grant, AbortSignal.timeout(5_000)),
    BrokerDenied,
  )

  const deniedAfterOos = storage.eventsAfter(runId, 0).filter(e => e.kind === 'broker.denied')
  assert.equal(deniedAfterOos.length, 2)
  const oosEv = deniedAfterOos[1]!
  assert.equal(oosEv.detail.origin, 'https://out-of-scope.example.test')
  assert.equal(oosEv.detail.method, 'GET')
  assert.equal(oosEv.detail.path, '/private/data')
  assert.equal(oosEv.detail.persona, undefined)
  assert.equal(oosEv.detail.reason, 'Destination is outside the current assignment scope.')
  assert.equal(
    oosEv.message,
    'Broker denied GET /private/data on out-of-scope.example.test (Destination is outside the current assignment scope.)',
  )

  // Case 3: Legacy 2-argument grant.audit('denied', origin) remains backwards-compatible
  grant.audit('denied', APP_ORIGIN)
  const deniedAfterLegacy = storage.eventsAfter(runId, 0).filter(e => e.kind === 'broker.denied')
  assert.equal(deniedAfterLegacy.length, 3)
  assert.equal(deniedAfterLegacy[2]!.message, 'Broker denied for app.localhost.')
})

test('RequestBroker passes diagnostic meta on WebSocket and forbidden-header denials', async () => {
  const origin = requireCanonicalOrigin('https://app.example.test')
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: {}, body: '' }),
  })
  const audits: Array<{ outcome: string; origin: string; meta?: BrokerAuditMeta }> = []
  const grant: Grant = {
    tier: 2,
    canRead: asked => asked === origin,
    audit: (outcome, auditedOrigin, _status, meta) => {
      audits.push({ outcome, origin: auditedOrigin, meta })
    },
  }

  // Forbidden Authorization header on HTTP request
  await assert.rejects(
    broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery: '/api/profile',
      headers: { Authorization: 'Bearer should-not-be-set' },
    }, grant, AbortSignal.timeout(5_000)),
    BrokerDenied,
  )
  const httpAudit = audits.at(-1)!
  assert.equal(httpAudit.outcome, 'denied')
  assert.equal(httpAudit.meta?.method, 'GET')
  assert.equal(httpAudit.meta?.path, '/api/profile')
  assert.match(httpAudit.meta?.reason ?? '', /Header "Authorization" cannot be set directly/)

  // Out-of-scope WebSocket probe
  await assert.rejects(
    broker.probeWebsocket({
      custody: { kind: 'grant' },
      origin: 'wss://other.example.test',
      pathAndQuery: '/ws/live',
      persona: 'bob',
    }, grant, AbortSignal.timeout(5_000)),
    BrokerDenied,
  )
  const wsAudit = audits.at(-1)!
  assert.equal(wsAudit.outcome, 'denied')
  assert.equal(wsAudit.meta?.method, 'WS')
  assert.equal(wsAudit.meta?.path, '/ws/live')
  assert.equal(wsAudit.meta?.persona, 'bob')
  assert.match(wsAudit.meta?.reason ?? '', /outside the current assignment scope/i)
})
