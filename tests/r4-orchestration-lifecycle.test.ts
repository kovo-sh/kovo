// @kernel @fixes R4-H-13
/**
 * R4-H-13: no step is left open. Whatever a step is when its run ends, and however the run ends, no step of it waits
 * afterwards, and one that was closed before keeps its end.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OnStep } from '../src/server/storage/step-machine.ts'
import { type ChainStepStatus, isOpenStep, STEP_STATUS } from '../src/step-status.ts'
import { placeRun } from './helpers/place-run.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_A = 'https://origin-a.r4-ws10.localhost'

/** How a step gets each word. The type makes a new word fail to compile until it is listed. */
const REACHED_BY: Readonly<Record<ChainStepStatus, readonly OnStep[]>> = {
  ready: [],
  complete: [OnStep.Answer()],
  model_failure: [OnStep.Fail()],
  canceled: [OnStep.Cancel()],
  tainted: [OnStep.RevokeScope()],
}

test('R4-H-13.1: every status of a step x every end of a run (zero stranded open steps)', async t => {
  const { storage } = makeStore(t, 'kovo-r4-h13-exhaustive-')
  for (const end of ['stopped', 'failed', 'complete'] as const) {
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
    const asset = run.candidates.find(c => c.origin === ORIGIN_A)!
    const ids = (Object.keys(STEP_STATUS) as ChainStepStatus[]).map(status => {
      const { id } = storage.addChainStep(run, {
        title: `A step that is ${status}`,
        hypothesis: 'Follow up',
        targetAssetIds: [asset.id],
      })
      for (const event of REACHED_BY[status]) assert.ok(storage.sendStep(id, event).ok)
      return { id, status }
    })
    const now = (id: string) => storage.listChainSteps(runId).find(s => s.id === id)!.status
    for (const { id, status } of ids) assert.equal(now(id), status)
    placeRun(storage, runId, { status: end })
    for (const { id, status } of ids)
      assert.equal(now(id), isOpenStep({ status }) ? 'canceled' : status, `${status} at ${end}`)
  }
})
