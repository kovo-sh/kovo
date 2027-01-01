/**
 * Contract: a `prod_readonly` scope-policy refusal travels the REAL path — request admission → broker
 * `auditDenied` → grant audit sink (execution grant + v9 live-seam grant) → persisted `broker.denied` event with a
 * structured `reasonCode` → `buildCoverageGapReport` → exactly one `prod_readonly_skipped` gap. A non-readonly denial
 * (out-of-scope host) persists its own `reasonCode` and yields no `prod_readonly_skipped` gap.
 */
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { runCommand } from '../src/domain.ts'
import { BrokerDenied, RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { buildCoverageGapReport } from '../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import { Execution } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { permitted } from '../src/server/orchestration/execution-grants.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { placeWorker } from './helpers/place-worker.ts'

const APP_ORIGIN = 'https://app.example.test'
const PUBLIC_ADDRESS = { address: '93.184.216.34', family: 4 }

type Ctx = { after(fn: () => unknown): void }

function makeBroker(): RequestBroker {
  return new RequestBroker({
    resolve: async () => [PUBLIC_ADDRESS],
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"ok":true}',
    }),
  })
}

function seedRun(
  t: Ctx,
  mode: 'prod_readonly' | 'staging_isolated',
): { storage: Store; runId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-prod-readonly-gap-'))
  const storage = new Store(dir)
  t.after(() => {
    try {
      storage.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: `Readonly gap ${randomUUID().slice(0, 6)}`,
    seeds: [APP_ORIGIN],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Coverage-honesty contract for prod_readonly refusals',
    sourceMode: 'public',
    capabilityTier: 2,
  } as Parameters<Store['createRun']>[0])
  storage.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
  )
  const discovered = storage.run(runId)
  storage.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
    }),
  )
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })
  storage.setEnvironmentMode(storage.run(runId), mode)
  return { storage, runId }
}

function workerFor(storage: Store, runId: string) {
  const run = storage.run(runId)
  const created = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Gap worker',
    'Readonly gap contract',
    {
      sourceOrigins: [APP_ORIGIN],
    },
  )
  return placeWorker(storage, created.id, { status: 'running', lease: randomUUID() })!
}

type Sink = {
  name: string
  build(t: Ctx, storage: Store, runId: string): { grant: Grant; broker: RequestBroker }
}

const SINKS: readonly Sink[] = [
  {
    name: 'execution grant audit hook',
    build(t, storage, runId) {
      const execution = new Execution(storage, { broker: makeBroker() })
      t.after(() => execution.stop())
      const assignment = workerFor(storage, runId)
      const job = { assignment, origins: new Set([APP_ORIGIN]), controller: new AbortController() }
      const priv = execution as unknown as {
        buildGrant(job: unknown, run: unknown, origins: Set<string>): { grant: Grant }
      }
      return {
        grant: priv.buildGrant(job, storage.run(runId), new Set([APP_ORIGIN])).grant,
        broker: execution.broker,
      }
    },
  },
  {
    name: 'v9 live-seam grant audit',
    build(t, storage, runId) {
      const assignment = workerFor(storage, runId)
      const broker = makeBroker()
      const canaryBroker = new CanaryBroker({ storage })
      t.after(() => {
        canaryBroker.closeOob()
        return disposeRunScope(runId)
      })
      const graph = composeRun(
        {
          ...{ storage, broker, canaryBroker, personaAuth: new PersonaAuthManager(), profiles: [] },
          ...{ signal: new AbortController().signal, maxDurationMs: 60_000, permitted },
        },
        storage.run(runId),
      )
      return {
        grant: buildV9Grant(
          graph,
          storage.run(runId),
          assignment.id,
          new Map(),
          [],
          'prove_only',
          UNTRACKED_DISPOSABLE_OBJECTS,
        ),
        broker,
      }
    },
  },
]

function deniedEvents(storage: Store, runId: string) {
  storage.flushNow()
  return storage.eventsAfter(runId, 0).filter(e => e.kind === 'broker.denied')
}

describe('prod_readonly refusal → broker.denied reasonCode → coverage gap (real path)', () => {
  for (const sink of SINKS) {
    test(`${sink.name}: prod_readonly mutation yields one prod_readonly_skipped gap`, async t => {
      const { storage, runId } = seedRun(t, 'prod_readonly')
      const { grant, broker } = sink.build(t, storage, runId)
      await assert.rejects(
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: APP_ORIGIN,
            method: 'POST',
            pathAndQuery: '/api/items',
            headers: { 'Content-Type': 'application/json' },
            body: '{"name":"benign-canary"}',
          },
          grant,
          AbortSignal.timeout(5_000),
        ),
        BrokerDenied,
      )
      const denied = deniedEvents(storage, runId)
      assert.equal(denied.length, 1)
      assert.equal(denied[0]!.detail?.reasonCode, 'readonly_environment')
      assert.equal(denied[0]!.detail?.method, 'POST')
      assert.equal(denied[0]!.detail?.path, '/api/items')
      const report = buildCoverageGapReport(storage, runId)
      assert.equal(report.countsByKind.prod_readonly_skipped, 1)
      const gap = report.gaps.find(g => g.kind === 'prod_readonly_skipped')
      assert.deepEqual([gap?.origin, gap?.eventIds], [APP_ORIGIN, [denied[0]!.id]])
    })

    test(`${sink.name}: out-of-scope denial persists its own reasonCode and yields no readonly gap`, async t => {
      const { storage, runId } = seedRun(t, 'prod_readonly')
      const { grant, broker } = sink.build(t, storage, runId)
      await assert.rejects(
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: 'https://elsewhere.example.test',
            method: 'GET',
            pathAndQuery: '/',
          },
          grant,
          AbortSignal.timeout(5_000),
        ),
        BrokerDenied,
      )
      const denied = deniedEvents(storage, runId)
      assert.equal(denied.length, 1)
      assert.equal(typeof denied[0]!.detail?.reasonCode, 'string')
      assert.notEqual(denied[0]!.detail?.reasonCode, 'readonly_environment')
      assert.equal(buildCoverageGapReport(storage, runId).countsByKind.prod_readonly_skipped, 0)
    })
  }
})

describe('coverage gaps come from host events, never from exchange statuses', () => {
  test('a tarpit quarantine is one host_skipped gap; a circuit event is one waf_blocked gap', t => {
    const { storage, runId } = seedRun(t, 'staging_isolated')
    const detail = { origin: APP_ORIGIN }
    storage.event(runId, 'broker.origin_quarantined', 'Tarpit quarantine: wire timeouts.', detail)
    storage.event(runId, 'broker.circuit_open', 'Circuit open.', detail)
    const { countsByKind, gaps } = buildCoverageGapReport(storage, runId)
    assert.equal(countsByKind.host_skipped, 1)
    assert.equal(countsByKind.waf_blocked, 1)
    assert.equal(countsByKind.auth_failed, 0)
    const skipped = gaps.find(g => g.kind === 'host_skipped')
    assert.equal(skipped?.origin, APP_ORIGIN)
    assert.match(skipped?.summary ?? '', /Tarpit quarantine: wire timeouts/)
  })

  test('a quarantined lab fork skipped nothing on the live origin: no host_skipped gap', t => {
    const { storage, runId } = seedRun(t, 'staging_isolated')
    storage.event(runId, 'broker.origin_quarantined', 'Tarpit quarantine for a fork lane.', {
      ...{ origin: APP_ORIGIN, forkLane: 'http://127.0.0.1:4101' },
    })
    assert.equal(buildCoverageGapReport(storage, runId).countsByKind.host_skipped, 0)
  })
})

test('a declared GraphQL operation with no known transport is covered by its decoded call on any path', t => {
  const { storage, runId } = seedRun(t, 'staging_isolated')
  const { scopeRevision } = storage.run(runId)
  for (const field of ['me', 'audit'])
    storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin: APP_ORIGIN,
      method: 'POST',
      pathTemplate: `#gql:query:${field}`,
      source: 'repo_ast',
    })
  const { id } = storage.recordExchange({
    runId,
    assignmentId: workerFor(storage, runId).id,
    scopeRevision,
    origin: APP_ORIGIN,
    finalOrigin: APP_ORIGIN,
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery: '/api/graphql',
    status: 200,
    mediaType: 'application/json',
    reqHeaders: { 'content-type': 'application/json' },
    respHeaders: {},
    body: '{}',
    extent: 'whole',
    durationMs: 1,
  })
  storage.recordExchangeRequestBody(runId, id, JSON.stringify({ query: '{ me { id } }' }))
  const uncovered = buildCoverageGapReport(storage, runId).gaps.filter(
    g => g.kind === 'uncovered_routes',
  )
  assert.deepEqual(
    uncovered.map(g => g.route),
    ['POST #gql:query:audit'],
  )
})
