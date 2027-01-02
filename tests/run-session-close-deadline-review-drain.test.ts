/**
 * Rung-1 proof (<5s, no Docker, no network, no LLM): a `deadline_stop` post-loop review vs. the stop path's drain.
 *
 * The CLI sends `stop` past its poll deadline (row `stopped` at epoch+1), then `engine.stop()` drains the run's
 * `RunContext` for a bounded window (`DEFAULT_DRAIN_TIMEOUT_MS`). The run task awaits `closeRunSession`; on a deadline
 * stop its mandate opens Phase 2 under a fresh `AbortController().signal`, so the drain abort never reaches the review.
 * Correct behavior: once the drain returned and disposed the run's resources, the review is no longer running on them
 * (its signal aborted) and the close teardown (`seam.session.closed`) has landed.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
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
import { RunContext } from '../src/server/run-context.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

test('stop-path drain on a deadline_stop review: review aborted and close teardown landed', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-close-drain-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({
    transport: async () => Promise.reject(new Error('no network')),
  })
  // The scripted attorney (the external model edge) stays busy until its signal aborts, like a live model turn.
  const release = new AbortController()
  let pending: Promise<void> | null = null
  let drainGraph: (() => Promise<unknown>) | null = null
  t.after(async () => {
    release.abort()
    await pending?.catch(() => undefined)
    await drainGraph?.()
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), 'export const rotate = (req, res) => res.json({})\n')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  assert.ok(
    saveKernelInputSnapshot(storage, JSON.parse(strippedSnapshotRow().snapshotJson), { runId })
      .saved,
  )
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })

  // The run's RunContext: its signal is the Phase-1 run signal; a shorter drain stands in for the 5s production default.
  // The review starts inside it, and only once `git` pinned the repo: it must outlast that on a loaded host.
  const runContext = new RunContext({ runId, defaultDrainTimeoutMs: 2_000 })
  const graph = composeRun(
    {
      storage,
      broker,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: runContext.signal,
      maxDurationMs: 60_000,
      permitted: () => true,
      hardStop: { hardStopMs: Date.now(), wrapReserveMs: 1_000 }, // the CLI's wake-armed stop, already passed
    },
    storage.run(runId),
  )
  const session = openRunSession(
    graph,
    storage.run(runId),
    createLlmTurnSource(),
    sourceDirOf(storage, runId),
  )
  drainGraph = () => graph.scope.drainAndDispose()
  assert.ok(session.repoDir !== null)
  assert.ok(session.graph.runtime.wallNow() >= session.deadlineMs, 'Phase 1 ran out its deadline')

  const bound: AbortSignal[] = []
  const port: AttorneyPort = {
    argue: (_brief, signal) =>
      new Promise(resolve => {
        const done = () => resolve({ kind: 'no_verdict', detail: 'aborted' })
        if (signal.aborted) return done()
        signal.addEventListener('abort', done, { once: true })
        release.signal.addEventListener('abort', done, { once: true })
      }),
  }
  const binder: Tier2AttorneyBinder = input => {
    bound.push(input.signal)
    return {
      kind: 'bound',
      model: 'scripted',
      port,
      close: async () => undefined,
      spendUsd: () => 0,
    }
  }

  // scripts/cli.ts past its poll deadline: `stop` (row -> stopped at epoch+1), then `engine.stop()` drains the run.
  storage.command({ requestId: randomUUID(), runId, action: 'stop' })
  assert.equal(storage.run(runId).status, 'stopped')
  const runTask = (async () => {
    // The run task's `finally session.dispose()`: the close exactly as dispose calls it, awaited before the scope drain.
    await new Promise<void>(resolve =>
      runContext.signal.addEventListener('abort', () => resolve(), { once: true }),
    )
    pending = closeRunSession(
      session,
      {
        workerStatus: 'failed',
        workerOutcome: 'Run session ended before its turn source settled it.',
        turnsUsed: 0,
        runStatus: null,
        partialReport: true,
        threatModel: null,
        sweep: null,
      },
      () => undefined,
      null,
      (s, leads, parent, released) =>
        startPostLoopReview(
          s,
          leads,
          (rs, plan, intake, wall) => startTier2JudgedPass(rs, plan, intake, wall, binder),
          parent,
          released,
        ),
    )
    if (pending !== null) await pending
  })()
  runContext.trackTask('run-session', runTask)

  const report = await runContext.drainAndDispose()
  // Let any settled-on-abort review finish its microtask tail before reading the store.
  await new Promise(resolve => setImmediate(resolve))
  const kinds = storage.eventsAfter(runId, 0).map(e => e.kind)
  assert.ok(kinds.includes(TIER2_JUDGED_EVENT.started), 'the deadline_stop mandate started Phase 2')
  assert.ok(
    kinds.includes('seam.session.closed'),
    `close teardown landed before the stop drain disposed the run (tasksTimedOut=${report.tasksTimedOut}, ` +
      `review signal aborted=${bound.map(s => s.aborted).join(',')})`,
  )
  assert.ok(kinds.includes('seam.close.review_cut_short'))
  const [final, early, ...others] = storage.runDetail(runId).reports
  assert.ok(final?.body.coverageSummary, 'the report is written again with what is there')
  assert.ok(early && early.body.coverageSummary === undefined)
  assert.deepEqual([final.partial, others.length], [true, 0])
})
