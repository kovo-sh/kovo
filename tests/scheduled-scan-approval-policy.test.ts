/**
 * A scheduled scan repeats the latest run's approval policy unless that policy is Autonomous (`yolo`). Real store,
 * scheduler, RPC handlers and approval judge on a local-lab project; the engine is stopped, so no scan traffic is sent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import type { ApprovalPolicy } from '../src/domain/approval.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { runControlsRpc } from '../src/server/app/rpc/run-controls.ts'
import { schedulesRpc } from '../src/server/app/rpc/schedules.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { evaluateTier3Approval } from '../src/server/boundary/transport/approval-judge.ts'
import { tier3ApprovalInput } from './helpers/tier3-approval-input.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { Execution } from '../src/server/execution.ts'
import { activateLicense } from '../src/server/license.ts'
import { tier3JudgeRunBindings } from '../src/server/orchestration/run-actor-approvals.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { licensePublicKeys, mintLicense } from './helpers/license-keys.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'

const LAB_ORIGIN = 'http://127.0.0.1:4010'

/** A project whose latest run was supervised with `policy`, ready for "Run now"; the engine is stopped. */
async function projectWithRun(t: TestContext, policy: ApprovalPolicy) {
  const env = withEnv({
    KOVO_OFFLINE: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_ALLOW_LOCAL_LAB: '1',
  })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-schedule-policy-'))
  const runtime = new AppRuntime({ dataDir, maintenance: false, licensePublicKeys })
  const db = runtime.store
  const execution = new Execution(db, { runtime, backend: new LocalJqBackend() })
  t.after(async () => {
    await execution.stop()
    await runtime.dispose()
    rmSync(dataDir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const ctx = createActionContext({ store: () => db, execution: () => execution })
  activateLicense(db, mintLicense(Math.floor(Date.now() / 1000)), { publicKeys: licensePublicKeys })
  await saveModelProfile(
    {
      ...{ name: 'local', model: 'test/model', key: 'not-a-key', protocol: 'responses' },
      ...{ endpoint: 'http://127.0.0.1:9/v1', contextWindow: 128_000 },
      ...{ inputCostPerMtok: 1, cachedInputCostPerMtok: 0.1, outputCostPerMtok: 2 },
    },
    db,
    { skipConnectionCheck: true },
  )
  const { id: projectId } = db.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', environment: 'local-lab', seeds: [LAB_ORIGIN] },
  })
  mountSourceRepo(dataDir, projectId)
  const { id: latestRunId } = db.createRun(
    newRun.parse({
      ...{ requestId: randomUUID(), projectId, goal: 'Check the order routes.' },
      ...{ capabilityTier: 3, approvalPolicy: policy },
    }),
  )
  const preset = runControlsRpc.getRunRerunPreset(ctx, { runId: latestRunId })
  assert.equal(
    preset.approvalPolicy,
    policy,
    'the rerun preset carries the policy of the latest run',
  )

  await execution.stop()
  return { ctx, db, projectId, latestRunId }
}

/** Runs "Run now" after a supervised run with `policy`; returns the new run's policy and its verdict on one write. */
async function scheduledAfter(t: TestContext, policy: ApprovalPolicy) {
  const { ctx, db, projectId, latestRunId } = await projectWithRun(t, policy)
  const { runId } = await schedulesRpc.runScheduleNow(ctx, { projectId })
  assert.notEqual(runId, latestRunId)
  const run = db.run(runId)
  assert.equal(run.status, 'running')
  assert.equal(run.capabilityTier, 3)

  const origin = toCanonicalOrigin(LAB_ORIGIN)
  assert.ok(origin)
  const write = evaluateTier3Approval(
    tier3ApprovalInput({
      ...{ policy: run.approvalPolicy ?? 'auto_review', origin, environment: 'local-lab' },
      ...{ pathAndQuery: '/api/orders', bodyPreview: '{"note":"qa"}' },
      ...tier3JudgeRunBindings(db, run, 'local-lab'),
    }),
  )
  return { approvalPolicy: run.approvalPolicy, decision: write.decision }
}

describe('approval policy of a scheduled scan', () => {
  it('keeps Manual Approval, so every write still waits for the operator', async t => {
    assert.deepEqual(await scheduledAfter(t, 'strict'), {
      approvalPolicy: 'strict',
      decision: 'escalate_human',
    })
  })

  for (const policy of ['yolo', 'auto_review'] as const) {
    it(`uses Auto-Review after a run with ${policy}`, async t => {
      assert.deepEqual(await scheduledAfter(t, policy), {
        approvalPolicy: 'auto_review',
        decision: 'approve',
      })
    })
  }
})

it('a scheduled scan that cannot open its scope review fails with the reason', async t => {
  const { ctx, db, projectId } = await projectWithRun(t, 'auto_review')
  db.client.exec(`CREATE TRIGGER full_disk BEFORE INSERT ON events
    WHEN NEW.kind = 'discovery.consented' BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
  await assert.rejects(
    schedulesRpc.runScheduleNow(ctx, { projectId }),
    /did not reach scope review: database or disk is full/,
  )
})
