/**
 * What the lab serves after a patch trial that failed: the old app, answering again, or nothing.
 *
 * Real `Execution.runPatchWorkflow`, Verify Fix command and retest, `LabRunner`, broker, prove host, kernel and run store.
 * Scripted: the model's answer, the container program, and the target app in its containers. Nobody merges the patch, so
 * every Verify Fix here must read `reproduced`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { confirmedOnLab, runId } from './helpers/confirmed-on-lab.ts'

test('a patch that builds is tried, rolled back, and Verify Fix still reproduces', async t => {
  const { patchWithVerifyFixQueued, containers } = await confirmedOnLab(t)
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {})
  assert.equal(patch.dynamicRetestVerdict, 'fixed', patch.reviewNotes ?? '')
  assert.deepEqual({ verdict, refused: containers.refused }, { verdict: 'reproduced', refused: [] })
})

test('after a patch that does not build, Verify Fix waits until the old app answers again', async t => {
  const { patchWithVerifyFixQueued, containers } = await confirmedOnLab(t)
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {
    throw new Error('the patched image does not build')
  })
  assert.match(patch.reviewNotes ?? '', /the patched image does not build/)
  assert.deepEqual({ verdict, refused: containers.refused }, { verdict: 'reproduced', refused: [] })
})

test('a lab whose old app could not be started again is not listed as running', async t => {
  const { execution, findingId, containers, runner } = await confirmedOnLab(t)
  containers.hooks.onBuild = async () => {
    throw new Error('the patched image does not build')
  }
  containers.hooks.onStart = () => {
    throw new Error('the container does not start')
  }
  const patch = await execution.runPatchWorkflow(runId, findingId)
  assert.match(patch.reviewNotes ?? '', /the container does not start/)
  const lab = runner.getTarget(runId) === undefined ? 'not listed' : containers.serving()?.state
  assert.notEqual(lab, 'down', 'the lab is listed as running, and its app is stopped')
})

test('when an event write fails after the swap, the patched app does not stay up', async t => {
  const { patchWithVerifyFixQueued, containers, store, refuseEvents } = await confirmedOnLab(t)
  const count = refuseEvents('lab.patch_rebuild.volume_cloned')
  let refusals = 0
  const { patch, verdict } = await patchWithVerifyFixQueued(() => {
    const { onBuild } = containers.hooks
    // The database takes events again as soon as a rollback builds the old source.
    containers.hooks.onBuild = async n => {
      refusals = count()
      store.client.exec('DROP TRIGGER test_refuse_events')
      await onBuild(n)
    }
  })
  assert.equal(refusals || count(), 1, 'one event write failed')
  assert.match(patch.reviewNotes ?? '', /refuses this event|Failed query/)
  assert.deepEqual(
    { verdict, serving: containers.serving() },
    { verdict: 'reproduced', serving: { patched: false, state: 'up' } },
  )
})
