/**
 * The devbox viewer's updater (helpers/devbox-updater-rig.ts): a release that fails leaves the running viewer alone, or is
 * taken back.
 */
import assert from 'node:assert/strict'
import { readdirSync, rmSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { assertLive, type Files, running, server } from './helpers/devbox-updater-rig.ts'

// Each has a devbox of its own, and mostly waits for other processes.
describe('the devbox viewer updater', { concurrency: 4 }, () => {
  test('a release that cannot be built or fails its check never touches the running viewer', async t => {
    const { box, first } = await running(t)
    const pid = box.pid()
    const restarts = box.restarts()
    const cases: readonly (readonly [Files, string, RegExp])[] = [
      [{ 'tools/run-viewer/ui/broken.ts': '(' }, 'build', /broken\.ts: Unexpected token/],
      [
        { 'tools/run-viewer/ui/broken.ts': null, 'tools/run-viewer/server.mts': server('500') },
        ...(['smoke', /\/api\/runs was answered with 500/] as const),
      ],
      [
        { 'tools/run-viewer/server.mts': server('bad_run') },
        ...(['smoke', /\/api\/runs\/r1 was answered with 500/] as const),
      ],
      [
        { 'tools/run-viewer/server.mts': server('other_pages') },
        ...(['smoke', /The pages were built from another commit, not/] as const),
      ],
      [
        { 'tools/run-viewer/server.mts': "throw new Error('will not start')" },
        ...(['smoke', /stopped by itself \(exit code 1\)[^]*will not start/] as const),
      ],
    ]
    for (const [files, stage, reason] of cases) {
      const main = box.commit(files)
      const { code, output } = await box.update()
      assert.equal(code, 1, output)
      assert.match(output, reason)
      const status = box.status()
      assert.match(status.error, reason)
      assert.deepEqual(
        [status.state, status.stage, status.main, status.running, status.isViewerDown],
        ['failed', stage, main, first, false],
      )
      assert.deepEqual([box.link('current'), box.link('fallback')], [first, null])
      assert.deepEqual([box.pid(), box.restarts()], [pid, restarts])
      await assertLive(box, first)
      assert.deepEqual(
        readdirSync(box.home).filter(name => name.startsWith('viewer-check-')),
        [],
      )
    }
    const fixed = box.commit({ 'tools/run-viewer/server.mts': `${server('ok')}// fixed` })
    assert.equal((await box.update()).code, 0)
    await assertLive(box, fixed)
  })

  test('a release that does not come up as the service is taken back, and not tried again as it is', async t => {
    const { box, first } = await running(t)
    const bad = box.commit({ 'tools/run-viewer/server.mts': server('down') })
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, box.status().isViewerDown], ['live', false])
    assert.deepEqual([box.link('current'), box.link('rejected')], [first, bad])
    await assertLive(box, first)

    const restarts = box.restarts()
    box.commit({ 'README.md': 'still broken' })
    const again = await box.update()
    assert.equal(again.code, 1)
    assert.match(again.output, /nothing in it has changed since/)
    assert.equal(box.restarts(), restarts)

    // Taken back on main, there is nothing to change to.
    box.commit({ 'tools/run-viewer/server.mts': server('ok') })
    assert.equal((await box.update()).code, 0)
    assert.deepEqual([box.status().state, box.restarts()], ['up_to_date', restarts])

    const fixed = box.commit({ 'tools/run-viewer/server.mts': `${server('ok')}// fixed` })
    assert.equal((await box.update()).code, 0)
    assert.equal(box.link('rejected'), null)
    await assertLive(box, fixed)
  })

  test('a restart that is not allowed leaves the old release running, and is tried again', async t => {
    const { box, first } = await running(t)
    const pid = box.pid()
    box.denyRestarts(true)
    const next = box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const { code, output } = await box.update()
    assert.equal(code, 1)
    assert.match(output, /could not be restarted:[^]*Access denied/)
    assert.deepEqual([box.link('current'), box.link('rejected'), box.pid()], [first, null, pid])
    await assertLive(box, first)
    box.denyRestarts(false)
    assert.equal((await box.update()).code, 0)
    await assertLive(box, next)
  })

  test('an update that was cut short after the switch is put right by the next one', async t => {
    const { box, first } = await running(t)
    const bad = box.commit({ 'tools/run-viewer/server.mts': server('down') })
    assert.equal((await box.update()).code, 1)
    // As if the machine had stopped between the switch and the way back.
    for (const [name, commit] of [
      ['current', bad],
      ['fallback', first],
    ] as const) {
      rmSync(join(box.app, name), { force: true })
      symlinkSync(join('releases', commit), join(box.app, name))
    }
    process.kill(Number(box.pid()))
    assert.equal((await box.update()).code, 1) // main is still the rejected release
    assert.deepEqual([box.link('current'), box.link('fallback')], [first, null])
    assert.equal(box.status().isViewerDown, false)
    await assertLive(box, first)
  })

  test('status.json has the whole error in plain text', async t => {
    const { box } = await running(t)
    const a = box.commit({ 'tools/run-viewer/ui/broken.ts': '(' })
    assert.equal((await box.update()).code, 1)
    const { error, main } = box.status()
    assert.equal(main, a)
    assert.match(error, /broken\.ts: Unexpected token NO_COLOR=1/)
    assert.ok(!error.includes('\u001b'), error)

    box.commit({
      'tools/run-viewer/ui/broken.ts': null,
      'tools/run-viewer/server.mts': `throw new Error('${'x'.repeat(5_000)}')`,
    })
    assert.equal((await box.update()).code, 1)
    assert.equal(box.status().stage, 'smoke')
    assert.ok(box.status().error.includes('x'.repeat(5_000)))
  })
})
