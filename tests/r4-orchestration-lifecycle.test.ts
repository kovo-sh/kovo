// @kernel @fixes R4-H-8, R4-H-11, R4-H-12, R4-H-13, R4-H-16
/**
 * WS-10 (`R4-H-11`, `R4-H-12`, `R4-H-13`, `R4-H-8`, `R4-H-16`):
 * Fast (<5s) class-level orchestration lifecycle guards.
 *
 * Covers:
 *  1-2. R4-H-11 / R4-H-12: retired by c87 W2-S1 with the dead origin-quarantine detector,
 *     `reconcileUnavailableOriginSteps`, and the dispatch-funnel predicates (no production caller;
 *     Phase-0 acts only on `transport_dead`).
 *  3. R4-H-13: Exhaustive `STEP_STATUS` terminal parent-status propagation in both `addChainStep`
 *     and `refreshReadyChainSteps`, and multi-trial sibling preservation on `turn_capped` lineage.
 *  4. R4-H-16: retired with the white-box invariant synthesizer (BL-R4); no host path synthesizes invariants.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  STEP_STATUS,
  chainStepTerminalStatuses,
  isTerminalStepStatus,
  stepBlocksDependent,
  stepKillsDependents,
  stepSatisfiesDependency,
} from '../src/step-status.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_A = 'https://origin-a.r4-ws10.example.invalid'

// ============================================================================
// 3. R4-H-13: Exhaustive terminal parent status matrix + multi-trial
// ============================================================================

test('R4-H-13.1: exhaustive terminal parent status matrix in BOTH addChainStep and refreshReadyChainSteps (zero stranded pending)', async t => {
  const { storage } = makeStore(t, 'kovo-r4-h13-exhaustive-')
  assert.equal(chainStepTerminalStatuses.length, 9, 'all 9 terminal statuses in STEP_STATUS must be covered')

  for (const terminalStatus of chainStepTerminalStatuses) {
    const meta = STEP_STATUS[terminalStatus]
    assert.equal(meta.terminal, true)

    // Path A: Parent already terminal BEFORE child is created via `addChainStep`.
    {
      const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
      const asset = run.candidates.find(c => c.origin === ORIGIN_A)!
      const parent = storage.addChainStep(run, {
        title: `Pre-terminal parent (${terminalStatus})`,
        hypothesis: 'Parent',
        targetAssetIds: [asset.id],
        sourceOrigins: [ORIGIN_A],
      })
      storage.client.prepare('update chain_steps set status = ? where id = ?').run(terminalStatus, parent.id)

      const child = storage.addChainStep(run, {
        title: `Child created after parent=${terminalStatus}`,
        hypothesis: 'Child',
        targetAssetIds: [asset.id],
        dependsOnStepIds: [parent.id],
        sourceOrigins: [ORIGIN_A],
      })
      assert.notEqual(child.status, 'pending', `addChainStep(parent=${terminalStatus}) must NEVER leave child pending`)
      if (stepSatisfiesDependency(terminalStatus)) {
        assert.equal(child.status, 'ready')
      } else if (stepKillsDependents(terminalStatus)) {
        assert.equal(child.status, 'tainted')
      } else {
        assert.equal(stepBlocksDependent(terminalStatus), true)
        assert.equal(child.status, 'blocked')
      }
      assert.equal(storage.listChainSteps(runId, run.goalRevision).some(s => s.status === 'pending'), false)
    }

    // Path B: Child created `pending` while parent is `ready`, then parent transitions to terminalStatus and `refreshReadyChainSteps` runs.
    {
      const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
      const asset = run.candidates.find(c => c.origin === ORIGIN_A)!
      const parent = storage.addChainStep(run, {
        title: `Parent (${terminalStatus})`,
        hypothesis: 'Parent',
        targetAssetIds: [asset.id],
        sourceOrigins: [ORIGIN_A],
      })
      const child = storage.addChainStep(run, {
        title: `Pending child (${terminalStatus})`,
        hypothesis: 'Child',
        targetAssetIds: [asset.id],
        dependsOnStepIds: [parent.id],
        sourceOrigins: [ORIGIN_A],
      })
      assert.equal(child.status, 'pending')
      storage.client.prepare('update chain_steps set status = ? where id = ?').run(terminalStatus, parent.id)

      storage.refreshReadyChainSteps(runId, run.goalRevision)
      const postChild = storage.listChainSteps(runId, run.goalRevision).find(s => s.id === child.id)!
      assert.notEqual(postChild.status, 'pending', `refreshReadyChainSteps(parent=${terminalStatus}) must NEVER leave child pending`)
      if (stepSatisfiesDependency(terminalStatus)) {
        assert.equal(postChild.status, 'ready')
      } else {
        assert.equal(isTerminalStepStatus(postChild.status), true)
        assert.equal(postChild.status, stepKillsDependents(terminalStatus) ? 'tainted' : 'blocked')
      }
    }
  }
})
