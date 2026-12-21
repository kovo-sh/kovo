/**
 * Session close with a failing attach-fork teardown (`--local-lab --origin` + `kovo.fork()`): the run's scope is
 * still drained, and a turn source that settled cleanly keeps its own result (the teardown fault never replaces it).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import type { TurnSource } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

test('a failing attach-fork teardown still drains the session scope and keeps the drive result', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dispose-attach-fork-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://app-a.example.test'],
    tier: 2,
    budgetRequests: 10,
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })

  // The shape LabAttachForkRouter.disposeRun throws when a fork reap is retained AND universe.disposeRun fails.
  const labRunner = getSharedLabRunner()
  const disposeCalls: string[] = []
  t.mock.method(labRunner, 'disposeAttachForks', async (id: string) => {
    disposeCalls.push(id)
    throw new AggregateError(
      [new Error('fork container reap retained'), new Error('universe disposeRun failed')],
      `lab attach fork teardown of run ${id} failed`,
    )
  })

  const graph = composeRun(
    {
      storage,
      broker: { executeHttp: async () => Promise.reject(new Error('no network')) } as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  // A session-scope resource the drain must dispose (browser context / vault slot / timer stand-in).
  let scopeResourceDisposed = false
  graph.scope.defer('probe.session_resource', () => {
    scopeResourceDisposed = true
  })

  const source: TurnSource<string> = {
    kind: 'null',
    worker: { title: 'dispose probe', objective: 'settle cleanly' },
    prepare: (_g, run) => run,
    drive: async () => 'drive-settled',
  }

  let outcome: { kind: 'resolved'; value: string } | { kind: 'rejected'; error: unknown }
  try {
    outcome = { kind: 'resolved', value: await runRunSession(graph, storage.run(runId), source) }
  } catch (error) {
    outcome = { kind: 'rejected', error }
  }

  assert.deepEqual(disposeCalls, [runId], 'session close tears down the run attach forks')
  assert.equal(
    scopeResourceDisposed,
    true,
    'graph.scope.drainAndDispose() still runs after a failing attach-fork teardown',
  )
  assert.deepEqual(
    outcome,
    { kind: 'resolved', value: 'drive-settled' },
    'a clean drive result is not replaced by the attach-fork teardown fault',
  )
})
