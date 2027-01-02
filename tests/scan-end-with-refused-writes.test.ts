/**
 * The store refuses a write at the end of a scan. Real: `Execution`, the coding swarm, the run session, its close
 * and the store, whose database refuses the write. Stand-ins: the model and the target app, both on 127.0.0.1, and the
 * program that starts the worker containers, which counts the shells that are open. The last two tests run an engine of their own.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import { Execution } from '../src/server/execution.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import { coordinatorScriptReply } from './helpers/option7-live-harness.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { withEnv } from './helpers/with-env.ts'
import { stubWorkerBackend, stubWorkerSession } from './helpers/worker-backend-stub.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'

interface Refused {
  /** The kind of log event the database refuses. */
  readonly event: string
  /** It also refuses the list of operations that the scan saves as it ends. */
  readonly savedList: boolean
}

/** The whole scan of a loopback app, from its start to its report. Its one worker runs one shell command. */
async function scanToItsEnd(t: TestContext, refused: Refused) {
  const engines: Execution[] = []
  const { store, events, refuseEvents } = realRunStore(close =>
    t.after(async () => {
      for (const engine of engines) await engine.stop()
      close()
    }),
  )
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const policy = promptAwarePolicy(ctx => {
    const root = coordinatorScriptReply(ctx)
    if (root) return root
    const look = { name: 'bash', arguments: { command: 'ls /repos' } }
    const done = { name: 'end_task', arguments: { summary: 'done' } }
    return { kind: 'tool_calls', calls: [ctx.toolOutputs.length === 0 ? look : done] }
  })
  const model = await createSynthLlmServer({ seed: 'last-log-write', policy })
  t.after(() => model.close())
  await seedEnabledModelProfile(store, { endpoint: model.baseUrlFor(DEFAULT_SYNTH_SESSION) })
  const { runId } = await setupApprovedRun(store, { seeds: [app.origin], tier: 1 })

  const refusals = refuseEvents(refused.event)
  if (refused.savedList) {
    new FrontierStore({ runId, db: store.client }) // makes its table
    store.client.exec(`CREATE TRIGGER refuse_saved_list BEFORE INSERT ON frontier_items
      WHEN NEW.status = 'saved' BEGIN SELECT RAISE(FAIL, 'the database refuses this list'); END`)
  }
  const shells = { opened: 0, open: 0 }
  const backend = stubWorkerBackend({
    openSession: async () => {
      shells.opened += 1
      shells.open += 1
      return stubWorkerSession({
        shellExec: async () => inlineSandboxExecResult({ stdout: 'app' }),
        close: async () => void (shells.open -= 1),
      })
    },
  })
  const reported = new Promise<void>(resolve => {
    store.onRunEvent(runId, ({ kind }) => {
      if (kind.startsWith('report.')) resolve()
    })
  })
  const execution = new Execution(store, { backend })
  engines.push(execution)
  await execution.start()
  await reported
  await execution.stop() // whatever still wanted to close a shell has had its chance
  assert.equal(refusals(), 1, 'one log write was refused')
  assert.equal(shells.opened, 1, 'the worker had a shell')
  const report = store.runDetail(runId).reports.at(-1)
  assert.ok(report)
  return {
    unstored: store.unstoredEvents(runId),
    openShells: shells.open,
    /** What the operator has of the scan afterwards. */
    seen: {
      run: store.run(runId).status,
      isPartial: report.partial,
      ended: report.body.coverageSummary?.stopReason,
      failures: events('v9.option7.failed').length,
    },
  }
}

const FINISHED = { run: 'complete', isPartial: false, ended: 'completed', failures: 0 }

test('a finished scan is not reported as partial and failed because its last log write was refused', async t => {
  const { seen, unstored } = await scanToItsEnd(t, {
    event: 'v9.option7.completed',
    savedList: false,
  })
  assert.deepEqual(seen, FINISHED)
  assert.equal(unstored, 1, 'the store counted the refusal, for the report to name')
})

test('a scan that cannot save its results as it ends leaves no worker container running', async t => {
  const event = 'v9.option7.surface_checkpoint_failed'
  const { openShells } = await scanToItsEnd(t, { event, savedList: true })
  assert.equal(openShells, 0)
})

test('works: with another log write refused, the scan is reported as finished and its container is closed', async t => {
  const event = 'v9.option7.llm_telemetry'
  const { openShells, seen } = await scanToItsEnd(t, { event, savedList: false })
  assert.deepEqual({ openShells, seen }, { openShells: 0, seen: FINISHED })
})

test('a failed scan is still settled as failed when its last log write is refused', async t => {
  const { seam, run, stored, session } = realScanSeam(t, { origins: ['http://app.localhost:8080'] })
  const refusals = stored.refuseEvents('v9.option7.failed')
  const breaks = { id: 'breaks', run: () => Promise.reject(new Error('the engine broke')) }
  assert.equal(await runCodingSwarmOnSeam(seam, run, breaks), false)
  await session.dispose()
  assert.equal(refusals(), 1)
  assert.equal(stored.store.run(run.id).status, 'failed')
})

test('a scan whose containers fail to close is still finished when the log of that is refused', async t => {
  const { seam, run, stored, session } = realScanSeam(t, { origins: ['http://app.localhost:8080'] })
  assert.ok(seam.swarmRuntime)
  const refusals = stored.refuseEvents('v9.worker_shell_pool.error')
  const closeWorkerShellPool = () => Promise.reject(new Error('the container program is gone'))
  const unclosable = { ...seam, swarmRuntime: { ...seam.swarmRuntime, closeWorkerShellPool } }
  const ends: KovoEngine = {
    id: 'ends',
    run: async (_runtime, { target }) => ({
      ...{ engineId: 'ends', target, confirmedCount: 0, nonAuthzConfirmedCount: 0 },
      ...{ confirmedByOracle: {}, distinct2xxOps: 0, twoXxRate: 0, turnsUsed: 0 },
      ...{ spendUsd: 0, elapsedSec: 0 },
    }),
  }
  assert.equal(await runCodingSwarmOnSeam(unclosable, run, ends), true)
  await session.dispose()
  assert.equal(refusals(), 1)
  assert.equal(stored.store.run(run.id).status, 'complete')
})
