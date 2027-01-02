/**
 * Contract: a refused request travels the REAL path: request admission, broker `auditDenied`, the grant's audit sink
 * (execution grant and v9 live-seam grant), and one stored `broker.denied` event with a structured `reasonCode`.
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

const APP_ORIGIN = 'http://127.0.0.1:41235'
const APP_ADDRESS = { address: '127.0.0.1', family: 4 }

type Ctx = { after(fn: () => unknown): void }

function makeBroker(): RequestBroker {
  return new RequestBroker({
    resolve: async () => [APP_ADDRESS],
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"ok":true}',
    }),
  })
}

function seedRun(t: Ctx): { storage: Store; runId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-denial-reason-'))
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
    name: `Denial reason ${randomUUID().slice(0, 6)}`,
    seeds: [APP_ORIGIN],
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Record why a request was refused',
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
  return { storage, runId }
}

function workerFor(storage: Store, runId: string) {
  const run = storage.run(runId)
  const created = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Denial worker',
    'Denial reason contract',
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

const REFUSED = [
  {
    name: 'a write below tier 3',
    reasonCode: 'tier_insufficient',
    request: { origin: APP_ORIGIN, method: 'DELETE', pathAndQuery: '/api/items/7' },
  },
  {
    name: 'an origin outside the scope',
    reasonCode: 'out_of_scope',
    request: { origin: 'http://127.0.0.1:41236', method: 'GET', pathAndQuery: '/' },
  },
] as const

describe('a refused request stores one broker.denied event with its reason code', () => {
  for (const sink of SINKS)
    for (const { name, reasonCode, request } of REFUSED)
      test(`${sink.name}: ${name}`, async t => {
        const { storage, runId } = seedRun(t)
        const { grant, broker } = sink.build(t, storage, runId)
        await assert.rejects(
          broker.executeHttp(
            {
              hopCustody: 'host_choreography',
              egress: { plane: 'script_http', roundId: null },
              ...request,
            },
            grant,
            AbortSignal.timeout(5_000),
          ),
          BrokerDenied,
        )
        const denied = deniedEvents(storage, runId)
        assert.equal(denied.length, 1)
        const { detail } = denied[0]!
        assert.deepEqual(
          [detail?.reasonCode, detail?.method, detail?.path],
          [reasonCode, request.method, request.pathAndQuery],
        )
      })
})
