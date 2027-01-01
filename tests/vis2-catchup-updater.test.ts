/**
 * The devbox viewer's updater (helpers/devbox-updater-rig.ts): what it releases, who builds it, and how it is installed.
 * What it does when a release fails: tests/vis2-catchup-failures.test.ts and tests/vis2-catchup-outages.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import {
  assertLive,
  DEPLOY,
  type Files,
  HOST,
  REPO,
  running,
  WORKER,
} from './helpers/devbox-updater-rig.ts'
import { fakeBashTool } from './helpers/fake-tool.ts'

// Each has a devbox of its own, and mostly waits for other processes.
describe('the devbox viewer updater', { concurrency: 4 }, () => {
  test('a change to anything the viewer is made of is released, and nothing else is', async t => {
    const { box, first } = await running(t)
    let current = first
    const noop = async (files: Files) => {
      const main = box.commit(files)
      const before = [box.pid(), box.restarts()]
      const { code, output } = await box.update()
      assert.equal(code, 0, output)
      const { state, main: seen, running: kept } = box.status()
      assert.deepEqual([state, seen, kept], ['up_to_date', main, current])
      assert.deepEqual([box.pid(), box.restarts(), box.link('current')], [...before, current])
      assert.deepEqual(readdirSync(join(box.app, 'releases')).includes(main), false)
    }
    const releases = async (files: Files) => {
      const main = box.commit(files)
      const { code, output } = await box.update()
      assert.equal(code, 0, `${Object.keys(files).join()}: ${output}`)
      assert.equal(box.status().state, 'updated')
      assert.deepEqual([box.link('current'), box.link('previous')], [main, current])
      await assertLive(box, main)
      // Only the release in use and the one before it stay.
      assert.deepEqual(readdirSync(join(box.app, 'releases')).sort(), [main, current].sort())
      current = main
    }
    await noop({ 'README.md': 'new', 'src/server/unrelated.ts': 'export const a = 1' })
    await noop({
      'tests/some.test.ts': 'export const a = 1',
      'src/types-only.ts': 'export type Unused = 2',
    })
    await releases({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    await releases({ 'src/server/observability/new.ts': 'export {}' })
    await releases({ 'src/server/session-query/new.ts': 'export {}' })
    await releases({ 'src/components/shared-part.ts': 'export const a = 1' })
    await releases({ 'src/shared/deep.ts': 'export const a = 1' })
    await releases({ 'package-lock.json': '{"changed":true}' })
    assert.equal(readdirSync(join(box.app, 'packages')).length, 2)
    // Gone counts as changed.
    await releases({ 'src/shared/deep.ts': null, 'src/server/observability/used.ts': 'export {}' })
    assert.equal(readdirSync(join(box.app, 'packages')).length, 1)
    await noop({ 'src/shared/deep.ts': 'export {}' })
  })

  test('the first worker that can be reached builds, and its packages are fetched once for each lock file', async t => {
    const { box, first } = await running(t)
    const built = () => readdirSync(join(box.worker, 'build/releases'))
    assert.deepEqual(built(), [first])
    const [packages] = readdirSync(join(box.app, 'packages'))
    const { ino } = statSync(join(box.app, 'packages', packages!))

    const next = box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const none = await box.update(['--build-workers', 'away-1,away-2'])
    assert.equal(none.code, 1)
    assert.match(none.output, /No worker could be reached[^]*away-1: no route[^]*away-2: no route/)
    assert.deepEqual([box.status().stage, box.link('current')], ['build', first])

    const { code, output } = await box.update(['--build-workers', `away-1,${WORKER}`])
    assert.equal(code, 0, output)
    await assertLive(box, next)
    assert.deepEqual(built(), [next], 'the worker keeps its last build only')
    assert.equal(statSync(join(box.app, 'packages', packages!)).ino, ino)
    assert.deepEqual(
      readdirSync(box.app).filter(name => name.startsWith('.')),
      [],
    )
  })

  test('a worker that does not say what it built, or names another commit, changes nothing', async t => {
    const { box, first } = await running(t)
    box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const repo = join(box.home, 'old')
    mkdirSync(join(repo, DEPLOY), { recursive: true })
    const packages = 'a'.repeat(64)
    for (const [program, reason] of [
      ['', /did not say what it made; its checkout may be too old/],
      [`console.log('${JSON.stringify({ commit: first, packages })}')`, /it built [0-9a-f]+, not/],
      [
        `console.log(JSON.stringify({ commit: process.argv.at(-1), packages: '../../x' }))`,
        /its answer\.packages is not of the form/,
      ],
    ] as const) {
      writeFileSync(join(repo, DEPLOY, 'build-release.ts'), program)
      const { code, output } = await box.update(['--worker-repo', `${WORKER}=${repo}`])
      assert.equal(code, 1)
      assert.match(output, reason)
      assert.deepEqual([box.status().stage, box.link('current')], ['build', first])
    }
    for (const wrong of [
      ['--build-workers', '-oProxyCommand=x'],
      ['--build-workers='],
      ['--build-dir', '$(id)'],
      ['--remote-repo', 'a b'],
      ['--worker-repo', 'w1'],
    ])
      assert.equal((await box.update(wrong)).code, 2, wrong.join(' '))
  })

  test('each update writes who may open the known vulnerabilities, or takes the list away', async t => {
    const { box } = await running(t)
    const file = join(box.home, 'ips.json')
    const list = ['--allowed-client-ips-file', file, '--workers', 'w1']
    const program = (name: string, body: string) =>
      fakeBashTool(join(box.home, 'bin', name), `${body}\n`)
    const Peer = { a: { TailscaleIPs: ['100.64.0.7'], Tags: ['tag:employee'] } }
    const status = JSON.stringify({ Self: { TailscaleIPs: ['100.64.0.9'] }, Peer })
    program('tailscale', `echo '${status}'`)
    program('ssh', 'echo 0.000; exit 28')
    assert.equal((await box.update(list)).code, 0)
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).ips, ['100.64.0.7'])

    const Tags = ['tag:employee', 'tag:kovo-worker']
    const both = { ...Peer, b: { TailscaleIPs: ['100.64.0.8'], Tags } }
    const mixed = JSON.stringify({ Self: { TailscaleIPs: ['100.64.0.9'] }, Peer: both })
    program('tailscale', `echo '${mixed}'`)
    assert.equal((await box.update(list)).code, 0)
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).ips, ['100.64.0.7'])

    program('ssh', 'echo 0.012')
    const { code, output } = await box.update(list)
    assert.equal(code, 0)
    assert.match(output, /closed to everyone: w1 can connect to the viewer/)
    assert.equal(existsSync(file), false)

    for (const wrong of [
      list.slice(0, 2),
      list.slice(2),
      [...list.slice(0, 3), '-oProxyCommand=x'],
    ])
      assert.notEqual((await box.update(wrong)).code, 0, wrong.join(' '))
  })

  test('one update at a time', async t => {
    const { box } = await running(t)
    using lock = new DatabaseSync(join(box.app, 'lock.sqlite'))
    lock.exec('BEGIN EXCLUSIVE')
    box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const { code, output } = await box.update()
    assert.deepEqual([code, output], [0, 'Another update is under way.\n'])
  })

  test('the installer sets the updater apart from the viewer', t => {
    const home = mkdtempSync(join(tmpdir(), 'kvu-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
    delete env.XDG_CONFIG_HOME
    const auth = ['--auth', 'none', '--allowed-hosts', `${HOST}:4180,devbox`]
    const { status, stdout, stderr } = spawnSync(
      'bash',
      [join(REPO, DEPLOY, 'install-devbox.sh'), '--roots', '~/runs', '--dry-run', ...auth],
      { encoding: 'utf8', env },
    )
    assert.equal(status, 0, stderr)
    const units = new Map(
      stdout.split(/^--- /m).map(part => [basename(part.split('\n')[0]!), part] as const),
    )
    const app = join(home, '.local/share/kovo-run-viewer/app')
    const viewer = units.get('kovo-run-viewer-devbox.service')!.split('\n')
    assert.ok(viewer.includes(`WorkingDirectory=${app}/current`))
    assert.deepEqual(
      viewer.filter(line => /^(Bind|ReadWrite)/.test(line)).map(line => line.split('=')[0]),
      ['BindReadOnlyPaths', 'BindReadOnlyPaths', 'BindReadOnlyPaths'],
    )
    assert.ok(viewer.includes(`BindReadOnlyPaths=${app}`))
    assert.ok(!viewer.includes(`BindReadOnlyPaths=${REPO}`))
    const updater = units.get('kovo-run-viewer-update.service')!
    assert.ok(updater.includes(`--live "unix:/run/kovo-run-viewer/viewer.sock"`), updater)
    assert.ok(updater.includes(`--live-host "${HOST}:4180"`), updater)
    assert.match(updater, /--build-workers "kovo-worker-0,.*" --remote-repo "~\/guardian"$/m)
    const rule = units.get('49-kovo-run-viewer-update.rules')!
    assert.match(rule, /action\.lookup\('verb'\) === 'restart'/)
    assert.match(rule, /action\.lookup\('unit'\) === 'kovo-run-viewer-devbox\.service'/)
    assert.match(stdout, /^ {2}systemctl --user enable --now kovo-run-viewer-update\.timer$/m)
  })
})
