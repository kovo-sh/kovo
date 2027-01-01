/**
 * Rung-1 (<5s, no Docker, no network, no LLM): a stop landing while Phase 2 pins the repo intake of a run its turn source
 * already settled (`runStatus: 'complete'`, the session still owns the run row).
 *
 * The real `Execution`, `Store`, composed run session, `closeRunSession` and `pinRepoIntake`; only the attorney (the
 * external model edge) is scripted. `startPostLoopReview` reaches the pin's first `git` child before it yields, so a stop
 * sent as soon as it returned always lands inside the pin.
 *   - past the run's deadline: the pin completes, the review argues and settles, and only then are run resources disposed;
 *   - past the deadline, a kill switch or a caller-bounded disposal still cuts the review;
 *   - before the deadline: a stop cuts the review, and one that came before the close skips Phase 2 without a trace.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { Store } from '../src/server/store.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'

/** Shorter than any repo pin: a drain nobody holds disposes the run's resources first. */
const DRAIN_MS = 1

interface Scan {
  readonly storage: Store
  readonly runtime: AppRuntime
  readonly engine: Execution
  readonly runId: string
  /** Close the session; resolves once the close started (its repo pin, if any, is in flight). */
  readonly close: () => Promise<void>
  /** Resolves once the close and its review settled. */
  readonly closed: Promise<void>
  /** What happened to the run, in order. */
  readonly log: readonly ('pinning' | 'pinned' | 'unpinned' | 'argued' | 'resources_disposed')[]
  readonly kinds: () => string[]
}

async function settledScan(t: TestContext, deadline: 'passed' | 'ahead'): Promise<Scan> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p47-pin-'))
  const storage = new Store(dir)
  const runtime = new AppRuntime({
    dataDir: dir,
    store: storage,
    maintenance: false,
    defaultDrainTimeoutMs: DRAIN_MS,
  })
  const broker = new RequestBroker({
    transport: async () => Promise.reject(new Error('no network')),
  })
  const engine = new Execution(storage, { runtime, broker })
  const closeNow = Promise.withResolvers<void>()
  t.after(async () => {
    closeNow.resolve()
    await engine.stop()
    await runtime.dispose()
    await broker.closeTransport()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), 'export const rotate = (req, res) => res.json({})\n')
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson)
  assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId }).saved)
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })

  const log: Scan['log'][number][] = []
  const binder: Tier2AttorneyBinder = () => ({
    kind: 'bound',
    model: 'scripted',
    port: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async () => {
        log.push('argued')
        return { kind: 'no_verdict', detail: 'scripted abstain' }
      },
    },
    close: async () => undefined,
    spendUsd: () => 0,
  })
  const opened = Promise.withResolvers<void>()
  const closing = Promise.withResolvers<void>()
  const closed = Promise.withResolvers<void>()
  engine.spawnRunTask(runId, 'run-session', async signal => {
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: engine.personaAuth,
        canaryBroker: engine.canaryBroker,
        profiles: [],
        signal,
        maxDurationMs: 60_000,
        permitted: () => true,
        // The CLI's wake-armed outer stop, already passed: it caps the session deadline.
        ...(deadline === 'passed'
          ? { hardStop: { hardStopMs: Date.now(), wrapReserveMs: 1_000 } }
          : {}),
      },
      storage.run(runId),
    )
    const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
    opened.resolve()
    await closeNow.promise
    try {
      const review = closeRunSession(
        session,
        {
          workerStatus: 'complete',
          workerOutcome: 'Turn source settled.',
          turnsUsed: 1,
          runStatus: 'complete',
          partialReport: true,
          threatModel: null,
          sweep: null,
        },
        () => undefined,
        null,
        (s, reviewed, parent, released) => {
          const pass = startPostLoopReview(
            s,
            reviewed,
            async (rs, plan, intake, wall) => {
              log.push(intake.kind)
              await startTier2JudgedPass(rs, plan, intake, wall, binder)
            },
            parent,
            released,
          )
          if (pass !== null) log.push('pinning')
          return pass
        },
      )
      closing.resolve()
      await review
    } finally {
      closed.resolve()
      await graph.scope.drainAndDispose()
    }
  })
  await opened.promise
  const context = runtime.getRunContext(runId)
  assert.ok(context, 'the run task runs under its own RunContext')
  context.registerResource('probe', () => void log.push('resources_disposed'))
  return {
    storage,
    runtime,
    engine,
    runId,
    close: () => {
      closeNow.resolve()
      return closing.promise
    },
    closed: closed.promise,
    log,
    kinds: () => storage.eventsAfter(runId, 0).map(e => e.kind),
  }
}

describe('a stop during the repo pin, past the deadline of a run its session settles', () => {
  it('leaves the pin and the review whole, on run resources nobody disposed yet', async t => {
    const s = await settledScan(t, 'passed')
    await s.close()
    assert.deepEqual(s.log, ['pinning'], 'the stop lands inside the pin')
    await s.engine.stop()
    assert.deepEqual(s.log, ['pinning', 'pinned', 'argued', 'resources_disposed'])
    const kinds = s.kinds()
    assert.ok(kinds.includes(TIER2_JUDGED_EVENT.started))
    assert.ok(kinds.includes(TIER2_JUDGED_EVENT.settled))
    assert.ok(!kinds.includes('seam.close.review_cut_short'))
    assert.doesNotMatch(JSON.stringify(s.storage.eventsAfter(s.runId, 0)), /repo_unpinned/)
    assert.equal(s.storage.run(s.runId).status, 'complete', 'the close still settles its run row')
  })

  it('that already moved the run row to `stopped` keeps the review too', async t => {
    const s = await settledScan(t, 'passed')
    await s.close()
    s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
    await s.engine.stop()
    assert.deepEqual(s.log, ['pinning', 'pinned', 'argued', 'resources_disposed'])
    assert.ok(s.kinds().includes(TIER2_JUDGED_EVENT.settled))
    assert.equal(s.storage.run(s.runId).status, 'stopped')
  })

  it('by the kill switch cuts the review', async t => {
    const s = await settledScan(t, 'passed')
    await s.close()
    s.runtime.killSwitch.trigger('kill switch drill')
    await s.closed
    assert.ok(!s.log.includes('argued'))
    assert.ok(s.kinds().includes('seam.close.review_cut_short'))
    assert.ok(s.kinds().includes('seam.session.closed'))
  })

  it('by a caller-bounded disposal (run delete) cuts the review at that bound', async t => {
    const s = await settledScan(t, 'passed')
    await s.close()
    await s.engine.disposeRun(s.runId, { timeoutMs: 0 })
    await s.closed
    assert.ok(!s.log.includes('argued'))
    assert.ok(s.kinds().includes('seam.close.review_cut_short'))
  })
})

describe('an operator cancel before the deadline', () => {
  it('during the pin cuts the review', async t => {
    const s = await settledScan(t, 'ahead')
    await s.close()
    assert.deepEqual(s.log, ['pinning'])
    s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
    await s.engine.stop()
    assert.ok(s.log.includes('unpinned'))
    assert.ok(!s.log.includes('argued'))
  })

  for (const row of ['stopped', 'running'] as const)
    it(`before the close (run row ${row}) skips Phase 2 cleanly`, async t => {
      const s = await settledScan(t, 'ahead')
      if (row === 'stopped')
        s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
      const stopped = s.engine.stop()
      await s.close()
      await stopped
      await s.closed
      assert.deepEqual(s.log, ['resources_disposed'], 'nothing was pinned or argued')
      const kinds = s.kinds()
      assert.ok(!kinds.some(k => k.startsWith('policy.tier2_judged.')))
      assert.ok(!kinds.includes('seam.close.step_failed'))
      assert.ok(kinds.includes('seam.session.closed'))
    })
})
