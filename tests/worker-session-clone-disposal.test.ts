/**
 * Rung-1 hermetic guard (R7): per-assignment persona session clones tracked by `Execution.buildGrant` are released
 * deterministically — prior clones on re-grant, and every remaining clone of a run on `disposeRun(runId)` — while a
 * sibling run's clones stay live. No network: `personaAuth.cloneSession` is stubbed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { runCommand } from '../src/domain.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  commitPersonaSessionSnapshot,
} from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const ORIGIN = 'http://127.0.0.1:9'

type StubClone = { runId: string; disposals: number }
type PrivateExecution = {
  workerSessionClones: Map<string, Array<{ handle: string; runId: string }>>
  buildGrant: (job: unknown, run: ReturnType<Store['run']>, allowed: ReadonlySet<string>) => unknown
}

function createRunWithLoginPersona(store: Store, label: string): string {
  const project = store.createProject({
    requestId: randomUUID(),
    name: `Clone ${label}`,
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const persona = createProjectPersona(store, {
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'member',
    roleLabel: 'Member',
    originAllowlist: [ORIGIN],
    authKind: 'login',
    secret: 'unused',
    loginConfig: { adapter: 'json', loginUrl: `${ORIGIN}/login`, email: `${label}@example.test` },
    canaryMarkers: [],
  })
  const resolved = resolveRunPersonas(store, project.id, [persona.id]).get('member')!
  commitPersonaSessionSnapshot(resolved.sessionPath!, {
    headerType: 'bearer',
    value: `tok_${label}_0000000000`,
    adapterUsed: 'json_login',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify per-run clone disposal',
    sourceMode: 'public',
    capabilityTier: 2,
  } as Parameters<Store['createRun']>[0])
  store.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
  )
  const discovered = store.run(runId)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      approvedPersonaIds: [persona.id],
    }),
  )
  placeRun(store, runId, { phase: 'investigation', status: 'running' })
  return runId
}

function grantWorker(execution: Execution, store: Store, runId: string): string {
  const run = store.run(runId)
  const created = store.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'clone worker',
    'Verify disposal',
    {
      sourceOrigins: [ORIGIN],
    },
  )
  const assignment = placeWorker(store, created.id, { status: 'running', lease: randomUUID() })!
  const job = { assignment, origins: new Set([ORIGIN]), controller: new AbortController() }
  ;(execution as unknown as PrivateExecution).buildGrant(job, run, new Set([ORIGIN]))
  return assignment.id
}

test('disposeRun releases every tracked worker session clone for that run, once, and re-grant replaces prior clones', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-worker-clone-dispose-'))
  const store = new Store(dir)
  const execution = new Execution(store)
  t.after(async () => {
    await execution.stop()
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })

  const clones: StubClone[] = []
  execution.personaAuth.cloneSession = ((handle: string, _workerId?: string, runId?: string) => {
    if (!runId) return null
    const stub: StubClone = { runId, disposals: 0 }
    clones.push(stub)
    return {
      id: randomUUID(),
      handle,
      runId,
      generation: 1,
      servedGeneration: 1,
      poolGeneration: 1,
      syncServedGeneration: () => 1,
      isLoggedOut: () => false,
      headersFor: () => ({}),
      storageFor: () => null,
      cookiesFor: () => [],
      applySetCookie: () => undefined,
      reportUnauthorized: () => undefined,
      logout: () => undefined,
      dispose: () => {
        stub.disposals += 1
      },
    }
  }) as unknown as Execution['personaAuth']['cloneSession']

  const runA = createRunWithLoginPersona(store, 'a')
  const runB = createRunWithLoginPersona(store, 'b')
  const tracked = (execution as unknown as PrivateExecution).workerSessionClones
  const entriesFor = (runId: string) => [...tracked.values()].flat().filter(e => e.runId === runId)

  const reGranted = grantWorker(execution, store, runA)
  grantWorker(execution, store, runA)
  const siblingRun = grantWorker(execution, store, runB)
  assert.equal(entriesFor(runA).length, 2)
  assert.equal(entriesFor(runB).length, 1)

  // Phase-0 style re-grant of the same assignment disposes the prior clone instead of leaking it.
  const reGrantJob = store.worker(reGranted)
  ;(execution as unknown as PrivateExecution).buildGrant(
    { assignment: reGrantJob, origins: new Set([ORIGIN]), controller: new AbortController() },
    store.run(runA),
    new Set([ORIGIN]),
  )
  assert.equal(tracked.get(reGranted)?.length, 1)
  assert.equal(clones.filter(c => c.runId === runA && c.disposals === 1).length, 1)

  await execution.disposeRun(runA)

  assert.equal(
    entriesFor(runA).length,
    0,
    'no worker session clones remain tracked for the disposed run',
  )
  const runAClones = clones.filter(c => c.runId === runA)
  assert.equal(runAClones.length, 3)
  assert.deepEqual(
    runAClones.map(c => c.disposals),
    [1, 1, 1],
    'every run clone disposed exactly once',
  )
  assert.equal(tracked.get(siblingRun)?.length, 1, 'sibling run clones stay live')
  assert.deepEqual(
    clones.filter(c => c.runId === runB).map(c => c.disposals),
    [0],
  )
})
