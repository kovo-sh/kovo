/**
 * UI tier (real Chromium): a review of what a sign-in changes in the lab's Firestore while a scan goes on, by somebody who did not write
 * it. Ada signs in anew at an interval that the operator set, and her app writes her own record at each sign-in. Counted is what arrived
 * at the emulator behind Kovo's real Firestore server. The pages of the scan itself: `lab-firestore-buttons-review.test.ts`.
 *
 * A case with `todo` does not hold yet; the reason stands there. Defensive QA verification only: loopback-only benign lab.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import type { RefreshTrigger } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { pause, startReview, until } from '../helpers/lab-firestore-buttons-review.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

test('a sign-in in the middle of a scan', async t => {
  const { kovo, run, writesRecords, changes, lab, waitsToHold } = await startReview(t, 3_600)
  const ada = kovo.ids.get('ada') ?? assert.fail()
  await kovo.manager.startRunRefreshers(kovo.store, run.runId, kovo.projectId, [ada])
  writesRecords(true)
  const signIns = () => lab.arrived.filter(({ path }) => path.includes('signInWithPassword')).length
  const { sessions } = kovo.manager
  /** A renewal of a session that worked: one that nobody could use would be paced. */
  const asks = (trigger: RefreshTrigger) => {
    sessions.noteSuccess('ada', sessions.generation('ada', run.runId), run.runId)
    return sessions.refresh('ada', trigger, run.runId)
  }
  const byClock: RefreshTrigger = { kind: 'forced_remint', reason: 'periodic_cadence' }
  const byRequest = (): RefreshTrigger => ({
    ...{ kind: 'expiry', servedGeneration: sessions.generation('ada', run.runId) },
  })

  for (const [who, trigger] of [
    ['the clock', () => byClock],
    ['a request', byRequest],
  ] as const)
    await t.test(
      `that ${who} asked for is marked, and no proof stands in whose time it saved`,
      async () => {
        const [count, marks] = [changes().length, run.marks().length]
        assert.equal(await run.proves(() => asks(trigger())), 'foreign_mutations_in_window')
        assert.ok(changes().length > count)
        assert.equal(run.marks().length - marks, changes().length - count, 'a mark for each change')
        assert.equal(await run.proves(async () => {}), 'confirmed')
      },
    )

  await t.test('that belongs to no run marks nothing, and saves its own record', async t => {
    const [count, marks] = [changes().length, run.marks().length]
    const verdict = await run.proves(() =>
      kovo.manager.authenticatePersona(kovo.store, kovo.projectId, ada, undefined, undefined, {}),
    )
    assert.ok(changes().length > count)
    assert.ok(changes().every(({ body }) => JSON.stringify(body).includes('/kc_signed/ada')))
    assert.equal(run.marks().length, marks)
    t.diagnostic(`a proof of a run that goes on meanwhile: ${verdict}`)
  })

  await t.test(
    'a proof that holds the data and needs a session does not wait for a sign-in that waits for it',
    {
      todo:
        'the request joins the sign-in that the clock began (`refreshEntry` in `persona-auth-pool.ts`), and that one keeps the turns ' +
        'of the clock (`askerOf` in `persona-auth-refresh.ts`): both wait until the sign-in gives up',
    },
    async t => {
      const release = await run.holds()
      t.after(async () => {
        release()
        assert.ok((await waitsToHold(8_000)) !== null)
      })
      const [before, count] = [signIns(), changes().length]
      const clock = asks(byClock)
      assert.ok((await until(() => signIns() > before)) !== null, 'the clock signs in')
      await pause(200)
      assert.equal(changes().length, count, 'it waits for the proof')
      const from = performance.now()
      const outcome = await asks(byRequest())
      t.diagnostic(
        `the proof waited ${Math.round(performance.now() - from)} ms for a session, and got: ${outcome}`,
      )
      await clock
      assert.ok(['refreshed', 'already-fresh'].includes(outcome), outcome)
    },
  )
})
