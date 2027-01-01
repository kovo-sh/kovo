/**
 * PROOF BRANCH, never merged. Claim 3.3: a pause while the scan's findings are judged runs the whole scan again.
 *
 * The Root finishes; the case of one rejected proof is being judged when the operator pauses. The rejected proof is a
 * sealed capsule saved with the product's own `saveKernelInputSnapshot` while the Root is at work, in place of a real
 * proof round. What the resumed run asks the model is the evidence.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import {
  type KernelInputSnapshotV1,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { ACQUITS } from './helpers/close-scan.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { FINISH, held, startScan, type ModelAnswer } from './state-proof-scanend-rig.test.ts'

assert.ok(ACQUITS.kind === 'submitted')
const VERDICT: ModelAnswer = {
  calls: [{ name: 'submit_verdict', arguments: ACQUITS.args as Record<string, unknown> }],
}

async function judgedScan(t: TestContext) {
  const rootTurn = held<ModelAnswer>()
  const firstVerdict = held<ModelAnswer>()
  const s = await startScan(t, ({ from, nth }) => {
    if (from === 'root') return nth === 0 ? rootTurn.wait() : FINISH
    return nth === 0 ? firstVerdict.wait() : VERDICT
  })
  const judging = s.nextEvent(TIER2_JUDGED_EVENT.started)
  await s.start()
  await rootTurn.arrived
  const capsule = strippedSnapshotRow().snapshotJson.replaceAll(ORIGIN, s.origin)
  const snapshot = JSON.parse(capsule) as KernelInputSnapshotV1
  assert.ok(saveKernelInputSnapshot(s.store, snapshot, { runId: s.runId }).saved)
  rootTurn.release(FINISH)
  await judging
  await firstVerdict.arrived
  assert.equal(s.events('v9.option7.completed').length, 1, 'the main part is over')
  assert.equal(s.events('v9.option7.completed')[0]!.detail['stopReason'], 'finished')
  return { s, firstVerdict }
}

test('normal: a scan nobody pauses is judged after one main part', async t => {
  const { s, firstVerdict } = await judgedScan(t)
  const closed = s.nextEvent('seam.session.closed')
  firstVerdict.release(VERDICT)
  await closed
  assert.equal(s.store.run(s.runId).status, 'complete')
  assert.equal(s.mainSessions(), 1)
  assert.equal(s.events(TIER2_JUDGED_EVENT.settled).length, 1)
})

test('CLAIM: resumed after a pause in its judging, a scan goes on judging and runs no second main part', async t => {
  const { s } = await judgedScan(t)
  const asked = s.requestsOf('root').length
  const paused = s.nextEvent('seam.session.closed')
  s.command('pause')
  await paused
  assert.equal(s.events(TIER2_JUDGED_EVENT.leadAbstained).length, 0, 'nothing was judged yet')
  const closed = s.nextEvent('seam.session.closed')
  s.command('resume')
  await closed
  const again = s.requestsOf('root').slice(asked)
  t.diagnostic(
    `after the resume: ${again.length} Root request(s), ${s.mainSessions()} main sessions, ` +
      `${s.requestsOf('reviewer').length} reviewer request(s), run ${s.store.run(s.runId).status}`,
  )
  assert.equal(again.length, 0, 'the finished main part asks the model nothing again')
})
