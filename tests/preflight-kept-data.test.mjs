// The disk check of `kovo setup` asks only for what is still missing: after a plain uninstall the sandbox with its images and
// data is still there. Also here: the pkexec text says where to type the command, and an uninstall removes the systemd folders
// Kovo made. Commands are stubs, folders are real, and disk sizes are sparse files or the answer of a stubbed `du`.
import assert from 'node:assert/strict'
import fs, {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { MIN_DISK_BYTES, preflight, REQUIRED_DISK_BYTES } = await load('preflight.mjs')
const { sandboxOnDisk, SERVER_IMAGE_BYTES, WORKER_IMAGE_BYTES } = await load('sandbox-disk.mjs')
const { createContext } = await load('util.mjs')
const { recordPulledImage, resolveStackConfig } = await load('stack.mjs')
const { initialSetupState, saveSetupState } = await load('setup-state.mjs')
const { linuxPaths } = await load('runtime/linux-host.mjs')
const { rootRunner } = await load('runtime/linux-root-runner.mjs')
const { startEngine } = await load('runtime/linux-engine.mjs')
const { retireEngine } = await load('runtime/linux.mjs')

const GIB = 1024 ** 3
const KEPT = 8.6e9
const OLD_SERVER = 'ghcr.io/kovo-sh/kovo:v0.0.1'
const OLD_WORKER = 'ghcr.io/kovo-sh/kovo-worker:v0.0.1'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

function tempHome(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kept-data-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/**
 * A computer with `free` bytes left. `du`: the size it prints for a folder; `images`: those of a Docker that answers (null:
 * none does); `disks`: free bytes by folder, where they are not those of the home folder.
 */
function computer(
  t,
  { platform = 'linux', engine = 'native', free, du = KEPT, duCode = 0, images = null, disks = {} },
) {
  const homedir = tempHome(t)
  const home = join(homedir, '.kovo')
  mkdirSync(home)
  const state = initialSetupState(0)
  saveSetupState(
    home,
    platform === 'linux' ? { ...state, runtime: { setting: engine, engine } } : state,
  )
  const calls = []
  const runner = async (cmd, args) => {
    calls.push([cmd, ...args].join(' '))
    if (cmd === 'du')
      return { code: duCode, stdout: `${Math.round(du / 1024)}\t${args.at(-1)}\n`, stderr: '' }
    if (cmd !== 'docker' || images === null) return failed('no such command')
    if (args[0] === 'info') return ok('/var/lib/docker\n')
    if (args[1] === 'inspect')
      return images.includes(args.at(-1)) ? ok('sha256:1\n') : failed('No such image')
    if (args[1] === 'ls')
      return ok(images.some(ref => ref.startsWith(`${args.at(-1)}:`)) ? 'abc\n' : '')
    return failed(`unexpected docker ${args.join(' ')}`)
  }
  const ctx = createContext({ homedir, platform, runner, env: { PATH: '/usr/bin' } })
  const { kovoImage, workerImage } = resolveStackConfig(ctx, home, {}, { forUp: true })
  const check = async () => {
    const report = await preflight({
      platform,
      arch: 'x64',
      osRelease: platform === 'win32' ? '10.0.22631' : '6.12.0',
      totalMemBytes: 16 * GIB,
      kovoHome: home,
      env: {},
      exec: async cmd => (cmd === 'sw_vers' ? ok('15.1\n') : failed()),
      fetch: async () => ({ status: 200 }),
      statfs: async path => ({ bavail: disks[path] ?? free, bsize: 1 }),
      sandbox: () => sandboxOnDisk(ctx, home),
    })
    return report.checks.find(({ id }) => id === 'disk')
  }
  return { ctx, home, homedir, calls, check, current: [kovoImage, workerImage] }
}

/** An empty disk image: `bytes` long, and it takes nothing. */
async function sparse(path, bytes) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, '')
  await fsp.truncate(path, bytes)
}

/** From now on `path` is said to take `bytes`: a test must not really fill the disk. */
function fill(t, path, bytes) {
  const real = fs.statSync
  t.mock.method(fs, 'statSync', (file, ...rest) => {
    const stat = real(file, ...rest)
    if (file === path) stat.blocks = Math.ceil(bytes / 512)
    return stat
  })
  syncBuiltinESMExports()
}

const pull = (pc, images) => images.forEach(image => recordPulledImage(pc.home, image))
const dataFolder = pc => {
  const { dataRoot } = linuxPaths(pc.homedir)
  mkdirSync(dataRoot, { recursive: true })
  return dataRoot
}

test('a new install with too little space stops, and says how much it needs', async t => {
  const pc = computer(t, { free: 4 * GIB })
  const disk = await pc.check()
  assert.equal(disk.kind, 'blocked')
  assert.match(disk.reason, /needs about 12\.0 GB free in your home folder/)
  assert.match(disk.remediation[0].text, /at least 8\.0 GB/)
})

test('with room for a new install nothing is looked at', async t => {
  const pc = computer(t, { free: REQUIRED_DISK_BYTES })
  assert.equal((await pc.check()).kind, 'ok')
  assert.deepEqual(pc.calls, [])
})

test("a reinstall on the kept data of Kovo's Docker goes on with 4 GB free", async t => {
  // du ends with 1 when containers' users closed some folders; its number still counts.
  for (const duCode of [0, 1]) {
    const pc = computer(t, { free: 4e9, duCode })
    dataFolder(pc)
    pull(pc, pc.current)
    const disk = await pc.check()
    assert.notEqual(disk.kind, 'blocked', JSON.stringify(disk))
  }
})

test('a reinstall whose kept data covers everything asks for nothing more', async t => {
  const pc = computer(t, { free: 2 * GIB, du: 11 * GIB })
  dataFolder(pc)
  pull(pc, pc.current)
  assert.equal((await pc.check()).kind, 'ok')
})

test('an update asks for the images it has to download', async t => {
  const both = SERVER_IMAGE_BYTES + WORKER_IMAGE_BYTES
  const check = async (free, pulled) => {
    const pc = computer(t, { free, du: 11 * GIB })
    dataFolder(pc)
    pull(pc, pulled(pc))
    return pc.check()
  }
  const older = () => [OLD_SERVER, OLD_WORKER]
  const tight = await check(4 * GIB, older)
  assert.equal(tight.kind, 'blocked')
  assert.match(tight.reason, /needs about 6\.4 GB/)
  assert.equal((await check(MIN_DISK_BYTES + both, older)).kind, 'ok')
  // Only the worker is new.
  assert.equal(
    (await check(MIN_DISK_BYTES + WORKER_IMAGE_BYTES, pc => [pc.current[0], OLD_WORKER])).kind,
    'ok',
  )
})

test('what cannot be read gives a warning, and stops setup only when nothing could work', async t => {
  const closed = async free => {
    const pc = computer(t, { free })
    const folder = dataFolder(pc)
    chmodSync(folder, 0o000)
    try {
      return await pc.check()
    } finally {
      chmodSync(folder, 0o700)
    }
  }
  const disk = await closed(4 * GIB)
  assert.equal(disk.kind, 'warn')
  assert.match(disk.reason, /could not tell how much .*could not read .*data \(EACCES\)/)
  const full = await closed(MIN_DISK_BYTES / 2)
  assert.equal(full.kind, 'blocked')
  assert.match(full.reason, /needs about 1\.0 GB/)

  // The data can be read, but nothing says which images are in it.
  const unlisted = computer(t, { free: 4 * GIB })
  dataFolder(unlisted)
  const unsure = await unlisted.check()
  assert.equal(unsure.kind, 'warn')
  assert.match(unsure.reason, /which of its images/)
})

test('an install that was cut short needs the rest of a new install', async t => {
  const pc = computer(t, { free: 4 * GIB, du: GIB })
  dataFolder(pc)
  // The list is of another sandbox: this one is too small to have them.
  pull(pc, pc.current)
  const disk = await pc.check()
  assert.equal(disk.kind, 'blocked')
  assert.match(disk.reason, /needs about 11\.0 GB/)
})

test("the disk of each of Kovo's virtual machines counts by the space it takes, not by its length", async t => {
  const kinds = [
    { platform: 'linux', engine: 'vm', disk: ['.kovo', 'vm', 'disk.qcow2'] },
    { platform: 'win32', disk: ['.kovo', 'wsl', 'ext4.vhdx'] },
    { platform: 'darwin', disk: ['.colima', '_lima', '_disks', 'colima-kovo', 'datadisk'] },
  ]
  t.after(syncBuiltinESMExports)
  for (const { disk, ...kind } of kinds) {
    const pc = computer(t, { ...kind, free: 4 * GIB })
    const path = join(pc.homedir, ...disk)
    await sparse(path, 64 * GIB)
    pull(pc, pc.current)
    // An empty 64 GB disk holds nothing.
    assert.equal((await pc.check()).kind, 'blocked', kind.platform)
    assert.deepEqual(await sandboxOnDisk(pc.ctx, pc.home), { kind: 'new', bytes: 0, folder: path })
    fill(t, path, KEPT)
    const kept = await sandboxOnDisk(pc.ctx, pc.home)
    assert.equal(kept.kind, 'kept', kind.platform)
    assert.equal(kept.missingImageBytes, 0)
    assert.notEqual((await pc.check()).kind, 'blocked', kind.platform)
    t.mock.restoreAll()
    syncBuiltinESMExports()
  }
})

test('images in a Docker the user already had are not asked for again, and its own disk is the one that counts', async t => {
  const reused = (free, images, more = {}) => {
    const pc = computer(t, { free, images: [], ...more })
    const list = images(pc)
    const again = computer(t, { free, images: list, ...more })
    return again.check()
  }
  assert.notEqual((await reused(4 * GIB, pc => pc.current)).kind, 'blocked')
  assert.notEqual((await reused(4 * GIB, pc => pc.current, { platform: 'win32' })).kind, 'blocked')
  assert.notEqual((await reused(4 * GIB, pc => pc.current, { platform: 'darwin' })).kind, 'blocked')
  const update = await reused(4 * GIB, () => [OLD_SERVER, OLD_WORKER])
  assert.equal(update.kind, 'blocked')
  assert.match(update.reason, /6\.4 GB/)
  assert.match((await reused(4 * GIB, () => ['postgres:17'])).reason, /12\.0 GB/)

  const elsewhere = bytes => ({ disks: { '/var/lib/docker': bytes } })
  assert.equal((await reused(4 * GIB, () => [], elsewhere(50 * GIB))).kind, 'ok')
  assert.match(
    (await reused(4 * GIB, () => [], elsewhere(3 * GIB))).reason,
    /free in \/var\/lib\/docker/,
  )
})

test('the pkexec text says to type the command in a terminal, like the others', async () => {
  const runner = programs =>
    rootRunner({
      env: { PATH: '/usr/bin', DISPLAY: ':0' },
      fs: {
        readFile: async path => {
          if (path === '/proc/self/cgroup') return '0::/user.slice/session-2.scope\n'
          throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
        },
      },
      exec: async (cmd, args) => {
        if (cmd === 'sh')
          return programs.includes(args.at(-1)) ? ok(`/usr/bin/${args.at(-1)}\n`) : failed()
        if (cmd === 'loginctl')
          return ok('Remote=no\nActive=yes\nLockedHint=no\nIdleHint=no\nSeat=seat0\n')
        if (cmd === 'busctl')
          return failed('An authentication agent already exists for the given subject')
        return failed()
      },
    })
  const pkexec = await runner(['pkexec', 'sudo'])
  assert.equal(pkexec.command('sh x'), 'pkexec sh x')
  for (const { how } of [pkexec, await runner(['sudo']), await runner(['doas']), await runner([])])
    assert.match(how, /in a terminal/)
})

/** Start Kovo's engine as a systemd service in a real home folder, then uninstall it. `before`: runs on the home first. */
async function startAndRetire(t, { before = () => {}, between = () => {} }) {
  const homedir = tempHome(t)
  before(homedir)
  const p = linuxPaths(homedir)
  const ctx = {
    homedir,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: join(homedir, 'xdg') },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: fsp,
    exec: async (cmd, args) => {
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'sh') return ok(`/usr/bin/${args.at(-1)}\n`)
      return ok()
    },
  }
  assert.equal((await startEngine(ctx, { user: 'ana', uid: '1000' })).mode, 'systemd')
  assert.ok(existsSync(p.unit))
  between(homedir)
  assert.deepEqual(await retireEngine(ctx), { kind: 'stopped' })
  assert.ok(!existsSync(p.unit))
  return { homedir, note: p.unitFoldersMade, again: () => retireEngine(ctx) }
}

test('an uninstall removes the systemd folders Kovo made', async t => {
  const all = await startAndRetire(t, {})
  assert.ok(!existsSync(join(all.homedir, '.config')))
  assert.ok(!existsSync(all.note))

  const some = await startAndRetire(t, { before: home => mkdirSync(join(home, '.config')) })
  assert.ok(existsSync(join(some.homedir, '.config')))
  assert.ok(!existsSync(join(some.homedir, '.config', 'systemd')))
})

test("an uninstall leaves the user's own systemd folders, also an empty one, and one of Kovo's that is in use", async t => {
  const user = home => join(home, '.config', 'systemd', 'user')
  const theirs = await startAndRetire(t, {
    before: home => mkdirSync(user(home), { recursive: true }),
  })
  assert.ok(existsSync(user(theirs.homedir)))
  assert.ok(!existsSync(join(user(theirs.homedir), 'default.target.wants')))

  const unit = home => join(user(home), 'mine.service')
  const used = await startAndRetire(t, { between: home => writeFileSync(unit(home), '[Unit]\n') })
  assert.ok(existsSync(unit(used.homedir)))
  // Once it is empty, a later uninstall still knows that Kovo made it.
  rmSync(unit(used.homedir))
  await used.again()
  assert.ok(!existsSync(join(used.homedir, '.config')))
})
