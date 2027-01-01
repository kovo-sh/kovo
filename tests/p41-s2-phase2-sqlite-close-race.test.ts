/**
 * Rung-1 (<5s, no Docker, no network, no LLM): the store never closes under a run session that is still closing.
 *
 * The CLI shutdown order over the real `Execution`, `Store`, `composeRun` session, `closeRunSession` and Phase 2
 * coordinator: `stop` past the deadline, `engine.stop()`, `storage.close()`. Only the attorney (the external model edge) is
 * scripted, and it takes far longer than the run's drain window (`DRAIN_MS`, standing in for the 5s default).
 *   - a deadline review keeps its own budget: `started`, `settled`, `seam.session.closed` persist and nothing is cut;
 *   - a close tail that outlives the drain (slow attorney teardown after an abort) still settles its run row in time;
 *   - a caller with its own bound (run delete) and a tripped kill switch still end the review at once.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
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

const DRAIN_MS = 40

interface Scan {
  readonly dir: string
  readonly storage: Store
  readonly runtime: AppRuntime
  readonly engine: Execution
  readonly runId: string
  readonly warnings: string[]
  /** Resolves once the attorney is arguing. */
  readonly arguing: Promise<void>
  /** How the attorney's conversation ended (`null`: never argued). */
  readonly ended: () => 'replied' | 'aborted' | null
}

/** A run session (its deadline passed unless `deadline: 'ahead'`) closing as a supervised engine task, under an attorney with the given latencies. */
async function closingScan(
  t: TestContext,
  opts: {
    readonly runStatus: 'complete' | null
    readonly deadline?: 'ahead'
    readonly argueMs: number
    readonly attorneyCloseMs: number
  },
): Promise<Scan> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p41-s2-'))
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
  const warnings: string[] = []
  const onWarning = (w: Error): void => {
    warnings.push(`${w.name}: ${w.message}`)
  }
  process.on('warning', onWarning)
  t.after(async () => {
    await engine.stop()
    await runtime.dispose()
    await broker.closeTransport()
    storage.close()
    process.off('warning', onWarning)
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), 'export const rotate = (req, res) => res.json({})\n')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  assert.ok(
    saveKernelInputSnapshot(storage, JSON.parse(strippedSnapshotRow().snapshotJson), { runId })
      .saved,
  )
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })

  let ended: 'replied' | 'aborted' | null = null
  let onArguing = (): void => undefined
  const arguing = new Promise<void>(resolve => {
    onArguing = resolve
  })
  const binder: Tier2AttorneyBinder = () => ({
    kind: 'bound',
    model: 'scripted',
    port: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async (_brief, signal) => {
        onArguing()
        ended = await delay(opts.argueMs, 'replied' as const, { signal }).catch(
          () => 'aborted' as const,
        )
        return { kind: 'no_verdict', detail: ended }
      },
    },
    close: () => delay(opts.attorneyCloseMs),
    spendUsd: () => 0,
  })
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
        // the CLI's wake-armed stop, already passed
        ...(opts.deadline === 'ahead'
          ? {}
          : { hardStop: { hardStopMs: Date.now(), wrapReserveMs: 1_000 } }),
      },
      storage.run(runId),
    )
    const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
    try {
      await closeRunSession(
        session,
        {
          workerStatus: 'complete',
          workerOutcome: 'Deadline reached.',
          turnsUsed: 1,
          runStatus: opts.runStatus,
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
    } finally {
      await graph.scope.drainAndDispose()
    }
  })
  return { dir, storage, runtime, engine, runId, warnings, arguing, ended: () => ended }
}

/** What the shutdown left on disk: the closed store is reopened, so only persisted rows count. */
async function persisted(s: Scan) {
  await delay(20) // a write after the close would surface as a warning by now
  assert.throws(() => s.storage.run(s.runId), 'the store under the session is closed')
  assert.deepEqual(
    s.warnings.filter(w => /Drizzle|ERR_INVALID_STATE|event sink unavailable/.test(w)),
    [],
  )
  const reopened = new Store(s.dir, { autoRecover: false })
  try {
    const events = reopened.eventsAfter(s.runId, 0)
    const kinds = events.map(e => e.kind)
    assert.ok(!kinds.includes('seam.close.step_failed'), 'every close step persisted')
    const closed = events.find(e => e.kind === 'seam.session.closed')
    assert.ok(closed, 'the close teardown landed before the store closed')
    assert.deepEqual(closed.detail['stepsFailed'], [])
    return { kinds, status: reopened.run(s.runId).status }
  } finally {
    reopened.close()
  }
}

test('deadline review slower than the drain window finishes before engine.stop() resolves', async t => {
  const s = await closingScan(t, { runStatus: null, argueMs: 400, attorneyCloseMs: 0 })
  await s.arguing
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  await s.engine.stop()
  s.storage.close()

  const { kinds, status } = await persisted(s)
  assert.equal(s.ended(), 'replied', 'the review was never cut short')
  assert.ok(kinds.includes(TIER2_JUDGED_EVENT.started))
  assert.ok(kinds.includes(TIER2_JUDGED_EVENT.leadAbstained))
  assert.ok(kinds.includes(TIER2_JUDGED_EVENT.settled))
  assert.ok(!kinds.includes('seam.close.review_cut_short'))
  assert.equal(status, 'stopped')
})

test('the scheduler disposing the stopped run first keeps the review budget too', async t => {
  const s = await closingScan(t, { runStatus: null, argueMs: 400, attorneyCloseMs: 0 })
  await s.arguing
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  void s.engine.scheduleRunDisposal(s.runId, 'canceled', 'run stopped')
  await s.engine.stop()
  s.storage.close()

  const { kinds } = await persisted(s)
  assert.equal(s.ended(), 'replied')
  assert.ok(kinds.includes(TIER2_JUDGED_EVENT.settled))
})

test('a close tail outliving the drain still settles its run row before engine.stop() resolves', async t => {
  // Settled before its deadline: the stop aborts its review, whose attorney teardown outlives every drain window.
  const s = await closingScan(t, {
    runStatus: 'complete',
    deadline: 'ahead',
    argueMs: 60_000,
    attorneyCloseMs: 400,
  })
  await s.arguing
  await s.engine.stop()
  s.storage.close()

  const { kinds, status } = await persisted(s)
  assert.equal(s.ended(), 'aborted')
  assert.ok(kinds.includes('run.stop.awaiting_unwind'))
  assert.ok(!kinds.includes('run.stop.unwind_timed_out'))
  assert.equal(status, 'complete', 'settle_run_status persisted')
})

test('a caller-bounded disposal (run delete) cuts a review an unbounded drain is waiting for', async t => {
  const s = await closingScan(t, { runStatus: null, argueMs: 60_000, attorneyCloseMs: 0 })
  await s.arguing
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  void s.engine.disposeRun(s.runId)
  await delay(DRAIN_MS * 2)
  assert.equal(s.ended(), null, 'the unbounded drain waits for the review')
  await s.engine.disposeRun(s.runId, { timeoutMs: DRAIN_MS })
  assert.equal(s.ended(), 'aborted')
  await s.engine.stop()
  s.storage.close()
  assert.ok((await persisted(s)).kinds.includes('seam.close.review_cut_short'))
})

test('a kill switch tripped while the drain waits ends the review at once', async t => {
  const s = await closingScan(t, { runStatus: null, argueMs: 60_000, attorneyCloseMs: 0 })
  await s.arguing
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  const stopping = s.engine.stop()
  await delay(DRAIN_MS * 2)
  assert.equal(s.ended(), null)
  s.runtime.killSwitch.trigger('kill switch drill')
  await stopping
  s.storage.close()
  assert.equal(s.ended(), 'aborted')
  assert.ok((await persisted(s)).kinds.includes('seam.close.review_cut_short'))
})
