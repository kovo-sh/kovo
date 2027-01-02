/**
 * `kovo scan --fix` starts the lab under its own id and the scan adopts it. The patch must be tried on that lab, and the
 * scan must never end it.
 *
 * Real `Execution.runPatchWorkflow`, Verify Fix, `LabRunner`, broker, prove host, kernel and run store. Scripted: the
 * model's answer, the container program, and the target app in its containers.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { confirmedOnLab, runId } from './helpers/confirmed-on-lab.ts'

const LAB = 'lab-of-the-command-line'
const OLD_APP = { patched: false, state: 'up' }

test('a patch is tried on the lab the scan adopted, and the lab outlives the scan', async t => {
  const { execution, runner, containers, findingId } = await confirmedOnLab(t, LAB)
  const booted = runner.getTarget(LAB)?.containerName
  // The run has ended, and its clean-up is over, before the command line asks for the patch.
  await execution.disposeRun(runId)

  const patch = await execution.runPatchWorkflow(runId, findingId)
  assert.equal(patch.dynamicRetestVerdict, 'fixed', patch.reviewNotes ?? '')
  assert.notEqual(runner.getTarget(LAB)?.containerName, booted, 'the app was swapped')
  assert.deepEqual(containers.serving(), OLD_APP, 'the patch is rolled back')

  await execution.disposeRun(runId)
  assert.ok(runner.getTarget(LAB), 'the lab is not the scan’s to stop')
  assert.deepEqual(containers.serving(), OLD_APP)
})

test('Verify Fix of the adopting scan waits until the patch is rolled back', async t => {
  const { patchWithVerifyFixQueued } = await confirmedOnLab(t, LAB)
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {})
  assert.equal(patch.dynamicRetestVerdict, 'fixed', patch.reviewNotes ?? '')
  assert.equal(verdict, 'reproduced')
})

test('an adopted lab that cannot be rolled back is really stopped, so no later retest reads the patched app', async t => {
  const { execution, runner, containers, findingId } = await confirmedOnLab(t, LAB)
  const { origin } = runner.getTarget(LAB) ?? assert.fail('the lab is up')
  containers.hooks.onBuild = async n => {
    if (n > 2) throw new Error('the old image does not build')
  }
  const patch = await execution.runPatchWorkflow(runId, findingId)
  assert.equal(patch.status, 'withheld')
  assert.equal(patch.dynamicRetestVerdict, 'skipped')
  assert.match(patch.reviewNotes ?? '', /lab target stopped \(quarantined\)/)
  assert.equal(runner.getTarget(LAB), undefined)
  await assert.rejects(fetch(`${origin}/health`), 'nothing answers there any more')
})
