/**
 * Re-run of a run that an older Kovo stored: the preset the Runs tab reads goes through the same schema and handler as its
 * click (real store and RPC handlers, <5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { runControlsRpc } from '../src/server/app/rpc/run-controls.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { Execution } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'

async function storedRun(
  t: TestContext,
  column: 'approval_policy' | 'capability_tier',
  value: string | number,
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rerun-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  await seedEnabledModelProfile(store)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(() => execution.stop())
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const projectId = store.createProject({
    requestId: randomUUID(),
    name: 'App A',
    seeds: ['http://127.0.0.1:9'],
  }).id
  mountSourceRepo(dir, projectId)
  const { id } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId,
      goal: 'Check tenant isolation',
      budgetUsd: 7,
    }),
  )
  // As an older Kovo stored it: today's commands do not accept the value.
  store.client.prepare(`UPDATE runs SET ${column} = ? WHERE id = ?`).run(value, id)
  const rerun = async () => {
    const preset = runControlsRpc.getRunRerunPreset(ctx, { runId: id })
    return runsRpc.createRun(ctx, newRun.parse({ requestId: randomUUID(), ...preset }))
  }
  const runs = () => store.client.prepare('SELECT count(*) AS n FROM runs').get()!.n
  return { store, rerun, runs }
}

test("a stored yolo run re-runs under today's approval policy", async t => {
  const { store, rerun } = await storedRun(t, 'approval_policy', 'yolo')
  const created = store.run((await rerun()).id)
  assert.equal(created.approvalPolicy, 'auto_review')
  assert.equal(created.goal, 'Check tenant isolation')
  assert.equal(created.budgetUsd, 7)
})

for (const [column, value, mode] of [
  ['approval_policy', 'strict', 'strict'],
  ['capability_tier', 0, 'offline'],
] as const)
  test(`a stored ${mode} run is not re-run under a less careful mode`, async t => {
    const { rerun, runs } = await storedRun(t, column, value)
    await assert.rejects(rerun(), {
      code: 'mode_retired',
      message: new RegExp(`created in the ${mode} mode`),
    })
    assert.equal(runs(), 1)
  })
