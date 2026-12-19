/**
 * Composition-root contract (Council 15 C15-2A, blueprint G2/G3):
 *   1-2. `RunGraph` declares every required run service with ZERO optional `?` members, and the legacy dual paths
 *      stay deleted: `scripts/static-invariants/run-graph-composition-root.mts` (`check-repo-invariants`).
 *   3. `composeRun` builds ONE frozen graph per run: a canary registry bound to the
 *      run id, one breaker / ledger / frontier descriptor, a once-only `FindingSink` slot, and fail-fast composition.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { NOOP_FINDING_SINK_OBSERVERS } from './helpers/finding-sink-fake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const REQUIRED_SERVICES = [
  'config',
  'storage',
  'broker',
  'canaryRegistry',
  'originBudgetBreaker',
  'frontierStore',
  'findingSink',
  'exchangeRecorder',
  'scope',
  'trace',
]

test('composeRun builds one frozen graph per run and fails fast instead of detaching', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-graph-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://app.example.test'],
    tier: 2,
  })
  const deps = {
    storage,
    broker: new RequestBroker(),
    personaAuth: new PersonaAuthManager(),
    canaryBroker: new CanaryBroker({ storage }),
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs: 60_000,
    permitted: () => true,
  }
  const graph = composeRun(deps, run)
  t.after(() => disposeRunScope(run.id))
  assert.ok(Object.isFrozen(graph), 'RunGraph is frozen')
  for (const name of REQUIRED_SERVICES)
    assert.notEqual(
      (graph as unknown as Record<string, unknown>)[name],
      undefined,
      `${name} composed`,
    )
  assert.equal(
    graph.canaryRegistry.runId,
    run.id,
    'canary registry bound to the run id (never detached)',
  )
  assert.equal(graph.frontierStore.runId, run.id)
  assert.equal(graph.frontierStore.db, storage.client, 'frontier persists on the run DB handle')
  assert.equal(graph.backend, null, 'absent backend is an explicit null, not an optional field')
  assert.equal(graph.trace.get('seam.compose.run'), 1)
  assert.equal(graph.trace.get('seam.canary.detached'), 0)
  assert.notEqual(
    composeRun(deps, run).personaLedger,
    graph.personaLedger,
    'each composed run owns its own persona ledger',
  )

  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'graph', 'test')
  const sink = graph.findingSink.bind({
    assignment,
    secrets: [],
    observers: NOOP_FINDING_SINK_OBSERVERS,
  })
  assert.equal(graph.findingSink.bound, sink)
  assert.throws(
    () =>
      graph.findingSink.bind({ assignment, secrets: [], observers: NOOP_FINDING_SINK_OBSERVERS }),
    /already bound/,
    'a second FindingSink fails fast',
  )

  let disposed = 0
  graph.scope.defer('probe', () => {
    disposed += 1
  })
  const report = await graph.scope.drainAndDispose()
  assert.deepEqual(
    { registered: report.registered, disposed: report.disposed, errors: report.errors.length },
    { registered: 1, disposed: 1, errors: 0 },
  )
  assert.equal(disposed, 1)
  assert.equal(graph.trace.get('seam.scope.disposed'), graph.trace.get('seam.scope.registered'))

  assert.throws(
    () => composeRun(deps, { ...run, id: '  ' }),
    /non-empty id/,
    'a blank run id never composes a detached graph',
  )
})
