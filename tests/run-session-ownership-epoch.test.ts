/**
 * Rung-1 (<5s, no network): only the session that currently owns a run may settle it. A session pins the run row's
 * `sessionEpoch` when it opens; every ownership-revoking transition (pause, revise, scope edit, terminal settle) bumps
 * it in the store trigger. A paused-then-resumed session that is still unwinding must not settle the resumed run
 * `complete`: it records `run.session.superseded`, and the successor session owns and later settles the run. Only the
 * owning session stops the run-keyed persona refreshers: a superseded one never tears down its successor's.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { openRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://ownership.example.test'

async function runningRun(t: TestContext): Promise<{ storage: Store; runId: string }> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ownership-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 10,
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { storage, runId }
}

function openSession(
  storage: Store,
  runId: string,
  personaAuth: PersonaAuthManager = new PersonaAuthManager(),
): RunSession {
  const graph = composeRun(
    {
      storage,
      broker: {
        executeHttp: async () => {
          throw new Error('no network in ownership test')
        },
      } as never,
      personaAuth,
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  return openRunSession(graph, storage.run(runId), createLlmTurnSource())
}

/** A fake engine that unwinds slowly: it requests `complete` only once `release()` is called. */
function slowEngine(session: RunSession): {
  readonly release: () => void
  readonly done: Promise<void>
} {
  let release!: () => void
  const unwound = new Promise<void>(resolve => {
    release = resolve
  })
  const done = unwound.then(async () => {
    await closeRunSession(
      session,
      {
        workerStatus: 'complete',
        workerOutcome: 'done',
        turnsUsed: 0,
        partialReport: false,
        runStatus: 'complete',
        threatModel: null,
        sweep: null,
      },
      () => {},
      null,
      () => null,
    )
  })
  return { release, done }
}

const command = (storage: Store, runId: string, action: 'pause' | 'resume') =>
  storage.command({ requestId: randomUUID(), runId, action })

const kinds = (storage: Store, runId: string, kind: string) =>
  storage.eventsAfter(runId, 0).filter(e => e.kind === kind)

const reports = (storage: Store, runId: string) =>
  storage
    .eventsAfter(runId, 0)
    .filter(e => e.kind === 'report.partial' || e.kind === 'report.complete')
    .map(e => e.kind)

describe('run settlement ownership fence', () => {
  test('pause -> resume while the old session unwinds: its complete is refused, the successor settles', async t => {
    const { storage, runId } = await runningRun(t)
    const old = openSession(storage, runId)
    const engine = slowEngine(old)

    command(storage, runId, 'pause') // the wake aborts the task; its engine is still unwinding
    command(storage, runId, 'resume')
    assert.equal(storage.run(runId).status, 'running')
    engine.release()
    await engine.done

    const resumed = storage.run(runId)
    assert.equal(resumed.status, 'running', 'the resumed run stays open for its successor')
    assert.notEqual(resumed.phase, 'complete')
    assert.deepEqual(reports(storage, runId), [], 'the aborted session writes no report')
    const superseded = kinds(storage, runId, 'run.session.superseded')
    assert.equal(superseded.length, 1)
    assert.equal(superseded[0]!.detail?.assignmentId, old.assignment.id)
    assert.equal(superseded[0]!.detail?.requestedStatus, 'complete')
    assert.equal(superseded[0]!.detail?.pinnedSessionEpoch, old.run.sessionEpoch)
    assert.equal(superseded[0]!.detail?.runSessionEpoch, resumed.sessionEpoch)

    // The wake handoff: once the old task unwound, the successor session opens on the resumed run and owns it.
    const successor = slowEngine(openSession(storage, runId))
    successor.release()
    await successor.done
    const settled = storage.run(runId)
    assert.equal(settled.status, 'complete')
    assert.equal(settled.phase, 'complete')
    assert.deepEqual(reports(storage, runId), ['report.complete'])
    assert.equal(kinds(storage, runId, 'run.session.superseded').length, 1)
  })

  test('a session closing while its run is still paused settles nothing and records no supersede', async t => {
    const { storage, runId } = await runningRun(t)
    const engine = slowEngine(openSession(storage, runId))
    command(storage, runId, 'pause')
    engine.release()
    await engine.done

    assert.equal(storage.run(runId).status, 'paused', 'a paused run stays resumable')
    assert.deepEqual(reports(storage, runId), [])
    assert.equal(kinds(storage, runId, 'run.session.superseded').length, 0)
  })

  test('clean twin: an un-paused session that unwinds slowly still settles complete', async t => {
    const { storage, runId } = await runningRun(t)
    const engine = slowEngine(openSession(storage, runId))
    engine.release()
    await engine.done

    const after = storage.run(runId)
    assert.equal(after.status, 'complete')
    assert.equal(after.phase, 'complete')
    assert.deepEqual(reports(storage, runId), ['report.complete'])
    assert.equal(kinds(storage, runId, 'run.session.superseded').length, 0)
  })

  test('the epoch moves only on ownership-revoking transitions', async t => {
    const { storage, runId } = await runningRun(t)
    const epoch = () => storage.run(runId).sessionEpoch
    const start = epoch()

    storage.updateRun(runId, { phase: 'investigation', roundNo: 3 })
    storage.updateRun(runId, { status: 'running' })
    assert.equal(epoch(), start, 'phase/progress writes and running -> running keep ownership')

    command(storage, runId, 'pause')
    assert.equal(epoch(), start + 1, 'pause revokes')
    command(storage, runId, 'resume')
    assert.equal(epoch(), start + 1, 'resume alone does not revoke again')

    storage.updateRun(runId, { goalRevision: storage.run(runId).goalRevision + 1 })
    assert.equal(epoch(), start + 2, 'revise revokes')
    storage.updateRun(runId, { scopeRevision: storage.run(runId).scopeRevision + 1 })
    assert.equal(epoch(), start + 3, 'scope edit revokes')
  })

  test('only the owning session stops the run-keyed persona refreshers', async t => {
    const { storage, runId } = await runningRun(t)
    // One process-wide manager, as in production: refreshers are keyed by run id, not by session.
    const personaAuth = new PersonaAuthManager()
    const stops: string[] = []
    personaAuth.stopRunRefreshers = (id, scope) => {
      assert.equal(scope, 'run')
      stops.push(id)
    }
    const old = slowEngine(openSession(storage, runId, personaAuth))
    command(storage, runId, 'pause')
    command(storage, runId, 'resume') // the lane restarts refreshers for the successor
    old.release()
    await old.done
    assert.deepEqual(stops, [], "a superseded session never stops its successor's refreshers")

    const successor = slowEngine(openSession(storage, runId, personaAuth))
    successor.release()
    await successor.done
    assert.deepEqual(stops, [runId], 'the owning session stops them as it settles the run')
  })

  test('a session closing while its run is paused leaves refreshers to the wake reconcile', async t => {
    const { storage, runId } = await runningRun(t)
    const personaAuth = new PersonaAuthManager()
    let stops = 0
    personaAuth.stopRunRefreshers = () => void stops++
    const engine = slowEngine(openSession(storage, runId, personaAuth))
    command(storage, runId, 'pause')
    engine.release()
    await engine.done
    assert.equal(stops, 0)
  })
})
