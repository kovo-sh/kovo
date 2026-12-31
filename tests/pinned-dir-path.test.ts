/**
 * The path of an open folder (`pinned-dir-path.ts`) on the system this runs on, Linux or macOS: after the folder is
 * renamed and a symlink takes its place, a write and a socket still land in the folder that was opened.
 */
import assert from 'node:assert/strict'
import {
  closeSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { unixSocketPathOverflow } from '../src/server/core/config/unix-socket-path.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { pinnedDirPath, pinnedSocketPath } from '../src/server/runtime/pinned-dir-path.ts'

/** Opens `<root>/<name>`, then moves it away and puts a symlink to another folder in its place. */
function swappedFolder(t: TestContext, name: string) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pin-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [opened, moved, victim] = [join(root, name), join(root, 'moved'), join(root, 'victim')]
  mkdirSync(opened)
  mkdirSync(victim)
  const fd = openSync(opened, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  t.after(() => closeSync(fd))
  renameSync(opened, moved)
  symlinkSync(victim, opened)
  return { fd, opened, moved, victim }
}

test('a write through the path lands in the renamed folder, not behind the symlink', t => {
  const { fd, opened, moved, victim } = swappedFolder(t, 'd')
  const pinned = pinnedDirPath(fd)
  writeFileSync(join(pinned, 'file'), 'x', { flag: 'wx' })
  mkdirSync(join(pinned, 'sub'))
  assert.equal(readFileSync(join(moved, 'file'), 'utf8'), 'x')
  assert.deepEqual(readdirSync(pinned).sort(), ['file', 'sub'])
  assert.deepEqual(readdirSync(victim), [])
  // The attack is real: the plain path does follow the symlink.
  writeFileSync(join(opened, 'plain'), 'x')
  assert.deepEqual(readdirSync(victim), ['plain'])
})

test('a socket whose plain path is over the limit binds in the renamed folder', async t => {
  const { fd, opened, moved, victim } = swappedFolder(t, 'd'.repeat(120))
  assert.ok(unixSocketPathOverflow(join(opened, 's.sock')))
  const scope = new RunScope()
  t.after(() => scope.dispose())
  await listenDisposable(scope, (_req, res) => res.end(), {
    socketPath: pinnedSocketPath(fd, 's.sock'),
  })
  assert.equal(existsSync(join(moved, 's.sock')), true)
  assert.deepEqual(readdirSync(victim), [])
  // A name that breaks the limit even below the short path is refused, never cut.
  assert.throws(() => pinnedSocketPath(fd, 's'.repeat(120)), /socket path .* the limit is 10[37]/)
})

test('each system gets its own form, and an unknown one is named', t => {
  const { fd } = swappedFolder(t, 'd')
  assert.equal(pinnedDirPath(fd, 'linux'), `/proc/self/fd/${fd}`)
  assert.match(pinnedDirPath(fd, 'darwin'), /^\/\.vol\/\d+\/\d+$/)
  assert.throws(() => pinnedDirPath(fd, 'freebsd'), /unsupported_system_freebsd/)
})
