/**
 * The devbox viewer's updater (helpers/devbox-updater-rig.ts): what it reports while the viewer is down or main cannot be
 * fetched.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, renameSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { assertLive, running } from './helpers/devbox-updater-rig.ts'

// Each has a devbox of its own, and mostly waits for other processes.
describe('the devbox viewer updater', { concurrency: 4 }, () => {
  test('a viewer that goes down is reported as down until an update brings it back', async t => {
    const { box } = await running(t)
    box.denyRestarts(true)
    const next = box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, box.status().isViewerDown], ['live', false])

    process.kill(Number(box.pid()))
    for (let i = 0; i < 2; i++) {
      assert.equal((await box.update()).code, 1)
      assert.deepEqual([box.status().stage, box.status().isViewerDown], ['live', true])
    }

    box.denyRestarts(false)
    assert.equal((await box.update()).code, 0)
    assert.equal(box.status().state, 'updated')
    await assertLive(box, next)
  })

  test('the time of the first failed fetch is kept until a fetch works, and nothing is posted', async t => {
    const { box } = await running(t)
    const notice = join(box.app, 'failure-notice.json')
    const state = () => JSON.parse(readFileSync(notice, 'utf8'))
    const away = `${box.origin}-away`
    const failFetch = async () => {
      if (existsSync(box.origin)) renameSync(box.origin, away)
      const { code, output } = await box.update()
      assert.equal(code, 1, output)
      assert.deepEqual([box.status().stage, box.status().main], ['fetch', null])
    }
    assert.equal(existsSync(notice), false)

    const before = Date.now()
    await failFetch()
    const first = state()
    assert.deepEqual(Object.keys(first), ['firstFetchFailureAt'])
    const at = Date.parse(first.firstFetchFailureAt)
    assert.ok(before <= at && at <= Date.now(), first.firstFetchFailureAt)
    await failFetch()
    assert.deepEqual(state(), first)
    // However long it goes on.
    const long = { firstFetchFailureAt: new Date(Date.now() - 61 * 60_000).toISOString() }
    writeFileSync(notice, JSON.stringify(long))
    await failFetch()
    assert.deepEqual(state(), long)

    renameSync(away, box.origin)
    assert.equal((await box.update()).code, 0)
    assert.deepEqual([box.status().state, existsSync(notice)], ['up_to_date', false])

    // What an older updater left there gives way to the time.
    writeFileSync(notice, JSON.stringify({ notifiedAt: 'x', main: null, isViewerDown: false }))
    await failFetch()
    assert.deepEqual(Object.keys(state()), ['firstFetchFailureAt'])

    // A build that fails had a fetch that worked, so the time starts anew.
    renameSync(away, box.origin)
    box.commit({ 'tools/run-viewer/ui/broken.ts': '(' })
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, existsSync(notice)], ['build', false])

    // The first release was checked over HTTP, so the requests were seen.
    assert.deepEqual([...new Set(box.requests())], ['GET'])
  })

  test('a viewer that is down is no mere failed fetch, even when the fetch fails too', async t => {
    const { box, first } = await running(t)
    // As an update leaves it that was cut short after the switch.
    symlinkSync(join('releases', first), join(box.app, 'fallback'))
    box.denyRestarts(true)
    process.kill(Number(box.pid()))
    renameSync(box.origin, `${box.origin}-away`)
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, box.status().isViewerDown], ['fetch', true])
    assert.equal(existsSync(join(box.app, 'failure-notice.json')), false)
  })
})
