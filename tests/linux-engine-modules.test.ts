/**
 * `linux-engine.mjs` starts Kovo's Docker on Linux, and two siblings hold the parts: the systemd unit with its folders, and the
 * engine's state with the waits for its start and stop. Each part runs here over fakes (no systemd, no Docker, a temp home), and
 * no sibling imports the entry point back.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsPromises from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'

const engine: any = await import('../packages/cli/src/runtime/linux-engine.mjs' as string)
const unit: any = await import('../packages/cli/src/runtime/linux-engine-unit.mjs' as string)
const state: any = await import('../packages/cli/src/runtime/linux-engine-state.mjs' as string)
const { linuxPaths }: any = await import('../packages/cli/src/runtime/linux-host.mjs' as string)
const RUNTIME = resolve(import.meta.dirname, '../packages/cli/src/runtime')

interface Answer {
  code: number
  stdout: string
  stderr: string
}
const says = (stdout: string, code = 0): Answer => ({ code, stdout, stderr: '' })

/** A temp home with fake commands: `answer` is what each command line says. */
function computer(t: TestContext, answer: (line: string) => Answer = () => says('')) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-engine-modules-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const calls: { line: string; timeoutMs?: number }[] = []
  const slept: number[] = []
  const ctx = {
    homedir,
    env: {},
    exec: (cmd: string, args: string[], opts: { timeoutMs?: number }) => {
      const line = [cmd, ...args].join(' ')
      calls.push({ line, timeoutMs: opts.timeoutMs })
      return Promise.resolve(answer(line))
    },
    fs: fsPromises,
    sleep: (ms: number) => Promise.resolve(void slept.push(ms)),
    now: () => 0,
    log: () => {},
  }
  return { ctx, p: linuxPaths(homedir), calls, slept }
}

test('the entry point hands out the very functions of its parts, and no part imports it back', () => {
  for (const name of [
    'kovosUnitFolders',
    'removeUnit',
    'removeUnitFolders',
    'systemdUnit',
    'updateUnit',
  ])
    assert.equal(engine[name], unit[name], name)
  for (const name of [
    ...['endBegunStart', 'endBegunStop', 'engineEnded', 'isOurPid', 'longEngineWait'],
    ...['stopService', 'waitForEngine'],
  ])
    assert.equal(engine[name], state[name], name)
  for (const part of ['linux-engine-unit.mjs', 'linux-engine-state.mjs'])
    assert.doesNotMatch(readFileSync(join(RUNTIME, part), 'utf8'), /from '\.\/linux-engine\.mjs'/)
})

test('the folders made for the unit are noted, and an uninstall removes those and only when empty', async t => {
  const { ctx, p } = computer(t)
  const wants = dirname(p.unitLink)
  await unit.makeUnitFolders(ctx)
  const made: string[] = await unit.kovosUnitFolders(ctx)
  assert.equal(made[0], wants)
  const other = join(dirname(wants), 'other.service')
  writeFileSync(other, '')
  assert.deepEqual(await unit.removeUnitFolders(ctx, made), [wants])
  assert.ok(existsSync(other) && existsSync(p.unitFoldersMade))
  rmSync(other)
  assert.deepEqual(await unit.removeUnitFolders(ctx, made), made.slice(1))
  assert.equal(existsSync(p.unitFoldersMade), false)
})

test('a service between two automatic restarts does not run, and one that starts does', async t => {
  const during = (sub: string) =>
    computer(t, line => (line.includes('is-active') ? says('activating\n', 3) : says(`${sub}\n`)))
      .ctx
  assert.equal(await state.serviceState(during('auto-restart')), 'not_running')
  assert.equal(await state.serviceState(during('start-post')), 'starting')
  assert.equal(
    await state.serviceState(computer(t, () => says('deactivating\n', 3)).ctx),
    'stopping',
  )
})

test('an engine that never answers is asked 60 times, a second apart; one that ended only once', async t => {
  const silent = computer(t, line =>
    line.startsWith('systemctl') ? says('running\n') : says('', 1),
  )
  assert.equal(await state.waitForEngine(silent.ctx, 'unix:///x/docker.sock', 'systemd'), false)
  assert.deepEqual(silent.slept, Array(60).fill(1_000))
  const ended = computer(t, line => (line.startsWith('systemctl') ? says('failed\n') : says('', 1)))
  assert.equal(await state.waitForEngine(ended.ctx, 'unix:///x/docker.sock', 'systemd'), false)
  assert.deepEqual(ended.slept, [])
})

test('turning the service off notes it first, and gives systemctl a minute', async t => {
  const { ctx, p, calls } = computer(t, line =>
    line.includes('is-active') ? says('active\n') : says(''),
  )
  assert.deepEqual(await state.stopService(ctx, 'disable'), { kind: 'stopped' })
  assert.ok(existsSync(p.serviceOff))
  const last = calls.at(-1)!
  assert.match(last.line, /^systemctl --user disable --now /)
  assert.equal(last.timeoutMs, 60_000)
})
