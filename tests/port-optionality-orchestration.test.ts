import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'

import { scanRepo } from '../scripts/check-port-optionality.mts'
import { awaitTier3ApprovalDecision } from '../src/server/orchestration/run-actor-approvals.ts'
import type { ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner-state.ts'
import type { Tier3ApprovalCoordinatorHost } from '../src/server/orchestration/run-actor-types.ts'

const ROOT = resolve(import.meta.dirname, '..')

describe('orchestration host seams: required supervision members', () => {
  test('omitting the supervised spawner or the run timer registrar is a compile error', () => {
    // @ts-expect-error spawnRunTask is a required ExecReconPlannerHost member
    const missingSpawn: Pick<ExecReconPlannerHost, 'spawnRunTask'> = {}
    // @ts-expect-error registerTimer is a required Tier3ApprovalCoordinatorHost member
    const missingTimer: Pick<Tier3ApprovalCoordinatorHost, 'registerTimer'> = {}
    assert.deepEqual([missingSpawn, missingTimer], [{}, {}])
  })

  test('the port-optionality scan no longer reports either member', () => {
    const fingerprints = new Set(scanRepo(ROOT).violations.map(v => v.fingerprint))
    for (const fp of [
      'src/server/orchestration/planner/exec-recon-planner-state.ts:ExecReconPlannerHost.spawnRunTask',
      'src/server/orchestration/run-actor-types.ts:Tier3ApprovalCoordinatorHost.registerTimer',
    ]) {
      assert.equal(fingerprints.has(fp), false, `${fp} must stay required`)
    }
  })

  test('the approval poll timer is registered with the run and unregistered on decision', async () => {
    let status: 'pending' | 'approved' = 'pending'
    let onEvent: (() => void) | null = null
    let unsubscribed = 0
    const registered: Array<{ runId: string; name: string }> = []
    let unregistered = 0
    const storage = {
      getApprovalRequest: () => ({ status, expiresAt: Date.now() + 60_000 }),
      onRunEvent: (_runId: string, cb: () => void) => {
        onEvent = cb
        return () => {
          unsubscribed += 1
        }
      },
    } as unknown as Tier3ApprovalCoordinatorHost['storage']
    const host: Pick<Tier3ApprovalCoordinatorHost, 'storage' | 'registerTimer'> = {
      storage,
      registerTimer: (runId, name) => {
        registered.push({ runId, name })
        return () => {
          unregistered += 1
        }
      },
    }
    const decision = awaitTier3ApprovalDecision(
      host,
      'run-1',
      'approval-1',
      new AbortController().signal,
      () => {
        throw new Error('approval must not expire in this test')
      },
    )
    assert.deepEqual(registered, [{ runId: 'run-1', name: 'tier3-approval-poll' }])
    assert.equal(unregistered, 0)
    status = 'approved'
    assert.ok(onEvent, 'run-event subscription must be installed')
    ;(onEvent as () => void)()
    assert.equal(await decision, 'approved')
    assert.equal(unregistered, 1)
    assert.equal(unsubscribed, 1)
  })
})
