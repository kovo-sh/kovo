// Kovo inside a WSL 2 distro of the user (Ubuntu on Windows). WSL stops a distro soon after its last window closes, so one
// small process keeps it up while Kovo's engine is on: it starts with the engine, once, and ends with it. The KVM and memory
// advice and an app on a Windows drive also fit that computer.
// Commands, /proc and Windows are fakes over temp homes: no WSL, Docker, systemd, browser or network.
// @linux-only: the real keeper script needs `setsid`, and Kovo finds it in /proc
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import fs, {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { runCli } from '../packages/cli/src/cli.mjs'
import { outOfMemoryHint, sandboxHost } from '../packages/cli/src/lab-boot-diagnostics.mjs'
import { repoTar } from '../packages/cli/src/lab-repo-copy.mjs'
import { appDriveNote, runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { probeKvm } from '../packages/cli/src/runtime/linux-kvm.mjs'
import { linuxPaths, SERVICE_NAME } from '../packages/cli/src/runtime/linux.mjs'
import {
  insideWsl2,
  isWsl2,
  keeperState,
  keepWslUp,
} from '../packages/cli/src/runtime/wsl-guest.mjs'
import { setupDeps } from '../packages/cli/src/setup-deps.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { stackPaths } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const errno = (code, text = code) => Object.assign(new Error(text), { code })

const WSL_EXE = '/mnt/c/Windows/System32/wsl.exe'
const INTEROP = '/run/WSL/1_interop'
const ROOT_MOUNT = '75 60 8:48 / / rw,relatime - ext4 /dev/sdd rw,discard'
const DRIVE_9P =
  '90 75 0:58 / /mnt/c rw,noatime - 9p C:\\134 rw,aname=drvfs;path=C:\\;uid=1000;gid=1000,msize=262144,trans=fd'
const DRIVE_VIRTIOFS = '90 75 0:58 / /mnt/c rw,noatime - virtiofs drvfsaC0 rw'
/** The mount table of Ubuntu in WSL 2. */
const UBUNTU = [ROOT_MOUNT, '80 75 0:2 /init /init ro - rootfs rootfs rw', DRIVE_9P].join('\n')
/** A container in WSL 2, and Linux on a computer of its own. */
const NOT_WSL =
  '700 600 0:90 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n'

/** Files outside the temp homes, as this computer has them; `null` is a folder or a device without text. */
function virtualFiles(t, files, processes) {
  const real = {
    readFile: fsp.readFile,
    readdir: fsp.readdir,
    access: fsp.access,
    open: fsp.open,
    sync: fs.readFileSync,
  }
  const own = path => /^\/(proc|run|dev|etc|mnt|sys)(\/|$)/.test(String(path))
  const read = path => {
    const pid = /^\/proc\/(\d+)\/cmdline$/.exec(path)?.[1]
    if (pid !== undefined && processes.has(pid)) return processes.get(pid)
    if (typeof files[path] === 'string') return files[path]
    throw errno('ENOENT', `ENOENT ${path}`)
  }
  fsp.readFile = async (path, ...rest) => (own(path) ? read(path) : real.readFile(path, ...rest))
  fsp.access = async (path, ...rest) =>
    own(path) ? path in files || read(path) : real.access(path, ...rest)
  fsp.readdir = async (path, ...rest) => {
    if (path === '/proc') return ['self', 'mounts', ...processes.keys()]
    return own(path) ? Promise.reject(errno('ENOENT')) : real.readdir(path, ...rest)
  }
  fsp.open = async (path, ...rest) => (own(path) ? read(path) : real.open(path, ...rest))
  fs.readFileSync = (path, ...rest) =>
    path === '/proc/self/mountinfo' ? read(path) : real.sync(path, ...rest)
  syncBuiltinESMExports()
  t.after(() => {
    Object.assign(fsp, {
      readFile: real.readFile,
      readdir: real.readdir,
      access: real.access,
      open: real.open,
    })
    fs.readFileSync = real.sync
    syncBuiltinESMExports()
  })
}

function put(file, text) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/**
 * Ubuntu in WSL 2 with Kovo's own Docker installed and stopped. `mounts`: its mount table; `interop`: can it start Windows
 * programs; `starts`: does the engine start; `stays`: does a new keeper stay.
 */
function computer(
  t,
  { mounts = UBUNTU, interop = true, starts = true, stays = true, env = {} } = {},
) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-inside-wsl-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  const p = linuxPaths(homedir, {})
  put(p.manifest, '{}\n')
  for (const program of [
    p.docker,
    p.compose,
    p.buildx,
    p.dockerd,
    p.dockerdRootless,
    p.rootlesskit,
  ])
    put(program, '')
  put(p.unit, `"--data-root" "${p.dataRoot}"\n`)
  put(stackPaths(home).compose, 'services: {}\n')
  saveSetupState(home, {
    ...initialSetupState(0),
    runtime: { setting: 'native', engine: 'native' },
  })

  const processes = new Map([
    ['1', '/sbin/init\0'],
    ['77', `tail\0-f\0${homedir}/app.log\0`],
  ])
  const files = {
    '/proc/self/mountinfo': mounts,
    '/run/systemd/system': null,
    '/dev/net/tun': null,
    '/etc/subuid': 'ana:100000:65536\n',
    '/etc/subgid': 'ana:100000:65536\n',
    [INTEROP]: null,
    [WSL_EXE]: null,
  }
  virtualFiles(t, files, processes)

  const world = {
    running: false,
    starts,
    interop,
    windows: [],
    commands: [],
    order: [],
    nextPid: 4000,
  }
  const keepers = () =>
    [...processes].filter(([, line]) => line.includes('wsl-keeper.sh')).map(([pid]) => pid)
  const windowsCall = (cmd, args, options) => {
    world.windows.push({ cmd, args, env: options.env })
    if (!world.interop) return failed('')
    world.order.push('keeper')
    const script = args.at(-1)
    assert.match(readFileSync(script, 'utf8'), /setsid tail -f "\$0"/)
    if (stays) processes.set(String(world.nextPid++), `tail\0-f\0${script}\0`)
    return ok()
  }
  const systemctl = args => {
    if (!args.includes(SERVICE_NAME)) return ok()
    if (args.includes('is-active')) return world.running ? ok() : failed()
    if (args.includes('disable') || args.includes('stop')) world.running = false
    if (args.includes('enable') || args.includes('start') || args.includes('restart')) {
      world.order.push('engine')
      if (!world.starts) return failed('the unit failed')
      world.running = true
    }
    return ok()
  }
  const runner = async (cmd, args, options = {}) => {
    world.commands.push([cmd, ...args].join(' '))
    if (cmd === WSL_EXE) return windowsCall(cmd, args, options)
    if (cmd === 'wslpath') {
      if (args[0] === '-w') return ok('\\\\wsl.localhost\\Ubuntu-24.04\\\n')
      const path = args[1].replace('C:\\', '/mnt/c/').replaceAll('\\', '/')
      return ok(`${path}\n`)
    }
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname')
      return ok(args[0] === '-r' ? '6.6.87.2-microsoft-standard-WSL2\n' : 'x86_64\n')
    if (cmd === 'loginctl') return ok('yes\n')
    if (cmd === 'systemctl') return systemctl(args)
    if (cmd === 'kill') {
      for (const pid of args.slice(1)) processes.delete(pid)
      return ok()
    }
    if (cmd === 'sh' && args[1] === 'command -v "$1"')
      return /\.exe$/.test(args.at(-1)) ? failed() : ok('/usr/bin/x\n')
    if (cmd === p.rootlesskit) {
      rmSync(args.at(-1), { recursive: true, force: true })
      return ok()
    }
    if ([cmd, ...args].includes(p.docker) || cmd === 'docker') {
      if (args.includes('--version')) return ok('Docker version 29.0.0\n')
      if (!world.running) return failed('not running')
      return args.includes('info') || args.includes('version') ? ok('29.0.0\n') : ok()
    }
    return failed()
  }
  const host = {
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: join(homedir, 'xdg'), ...env },
    homedir,
    cwd: homedir,
    platform: 'linux',
    runner,
    sleep: async () => {},
    request: async () => {
      throw errno('ECONNREFUSED')
    },
  }
  const ctx = createContext(host)
  const kovo = async (...args) => {
    let stdout = ''
    await runCli([...args, '--json'], {
      ...host,
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    return JSON.parse(stdout)
  }
  const down = async () => {
    assert.equal(await runCli(['down'], { ...host, stdout: () => {}, stderr: () => {} }), 0)
  }
  const keeperCalls = () => world.windows.filter(({ cmd }) => cmd === WSL_EXE)
  return {
    homedir,
    home,
    p,
    ctx,
    host,
    world,
    files,
    processes,
    keepers,
    keeperCalls,
    kovo,
    down,
    engine: () => runtimeFor(ctx, false),
  }
}

const doctorRow = async pc =>
  (await pc.kovo('doctor')).data.checks.find(({ id }) => id === 'wsl-keeper')

test('the keeper starts before the engine, once, in a call that ends by itself, and `kovo down` ends it', async t => {
  const pc = computer(t)
  const ready = await pc.engine().ensureRunning()
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.deepEqual(pc.world.order.slice(0, 2), ['keeper', 'engine'])
  assert.equal(pc.keepers().length, 1)
  const { args } = pc.keeperCalls()[0]
  assert.deepEqual(args, [
    '--distribution',
    'Ubuntu-24.04',
    '--user',
    'ana',
    '--exec',
    'sh',
    pc.p.wslKeeper,
  ])

  await pc.engine().ensureRunning()
  assert.equal(pc.keeperCalls().length, 1, 'a second call started another keeper')

  await pc.down()
  assert.deepEqual(pc.keepers(), [])
  assert.ok(pc.processes.has('77'), 'another tail of the user was ended')
  // A later command that finds the engine does not undo what the user did.
  await pc.engine().ensureRunning()
  assert.deepEqual(pc.keepers(), [])
  assert.match((await doctorRow(pc)).detail, /off since `kovo down`/)
  // No global WSL setting, and nothing that stops the distro.
  assert.doesNotMatch(pc.world.commands.join('\n'), /wslconfig|wsl\.conf|--shutdown|--terminate/)
})

test('the keeper also starts from a systemd service or a background job, which have no window and no WSL variables', async t => {
  const service = computer(t)
  assert.equal(service.ctx.env.WSL_DISTRO_NAME, undefined)
  await service.engine().ensureRunning()
  assert.equal(service.keepers().length, 1)
  assert.equal(service.keeperCalls()[0].env.WSL_INTEROP, INTEROP)

  // The socket of a window that has closed since is not used.
  const job = computer(t, { env: { WSL_INTEROP: '/run/WSL/812_interop' } })
  await job.engine().ensureRunning()
  assert.equal(job.keeperCalls()[0].env.WSL_INTEROP, INTEROP)
})

/** The real process list of this computer: `computer` makes its /proc a fake. */
const realFs = { ...fsp }

/** Start the real keeper script; `find` asks `ps` for the keeper among the processes that run `tail`, and for nothing else. */
async function realKeeper(t) {
  const pc = computer(t)
  await keepWslUp({ ...pc.ctx, exec: pc.ctx.runner, fs: fsp, log: () => {} })
  execFileSync('sh', [pc.p.wslKeeper], { timeout: 10_000 })
  const find = () => {
    const ps = spawnSync('ps', ['-C', 'tail', '-o', 'pid=,ppid=,args='], { encoding: 'utf8' })
    // It exits 1 without a word when nothing runs `tail`.
    assert.ok(
      ps.status === 0 || (ps.status === 1 && ps.stderr === ''),
      String(ps.error ?? ps.stderr),
    )
    return ps.stdout
      .split('\n')
      .map(line => /^\s*(\d+)\s+(\d+)\s+(.*)$/.exec(line))
      .filter(found => found?.[3] === `tail -f ${pc.p.wslKeeper}`)
  }
  t.after(() => find().forEach(([, pid]) => process.kill(Number(pid))))
  for (let i = 0; i < 100 && find().length === 0; i++) await delay(20)
  return { pc, find }
}

test('the real keeper script leaves one process that Kovo finds, after the call that started it has ended', async t => {
  const found = (await realKeeper(t)).find()
  assert.equal(found.length, 1)
  assert.notEqual(Number(found[0][2]), process.pid)
})

test('Kovo finds its keeper in a process list of several megabytes', async t => {
  const long = 'x'.repeat(120_000)
  for (let i = 0; i < 30; i++) {
    const args = ['-c', 'sleep 60; :', 'sh', long]
    await once(startForTest(t, 'sh', args, { cwd: tmpdir(), env: process.env }).child, 'spawn')
  }
  const list = execFileSync('ps', ['-eo', 'args='], { encoding: 'utf8', maxBuffer: Infinity })
  assert.ok(list.length > 3_000_000, `${list.length}`)
  const { pc, find } = await realKeeper(t)
  const found = find()
  assert.equal(found.length, 1)
  const readFile = async (path, ...rest) =>
    path === '/proc/self/mountinfo' ? UBUNTU : realFs.readFile(path, ...rest)
  const kovos = await keeperState({ homedir: pc.homedir, env: {}, fs: { ...realFs, readFile } })
  assert.deepEqual(kovos, { kind: 'runs', pids: [found[0][1]] })
})

test('only a real WSL 2 distro has a keeper: not a container in it, WSL 1 or a kernel with that name', async t => {
  const pc = computer(t, { mounts: NOT_WSL })
  assert.equal((await pc.engine().ensureRunning()).kind, 'ready')
  assert.deepEqual([pc.keepers(), pc.world.windows], [[], []])
  assert.equal(await doctorRow(pc), undefined)
  await pc.down()
  assert.ok(!existsSync(pc.p.wslKeeperOff))

  assert.equal(await insideWsl2({ fs: fsp }), false)
  assert.equal(isWsl2(UBUNTU), true)
  const wsl1 =
    '2 2 0:2 / / rw,noatime - wslfs rootfs rw\n9 2 0:9 / /mnt/c rw,noatime - drvfs C:\\134 rw\n'
  assert.equal(isWsl2(wsl1), false)
  // Docker's `--init` and an image's own /init are not WSL's.
  assert.equal(
    isWsl2(`${NOT_WSL}9 2 8:1 /usr/bin/docker-init /sbin/docker-init ro - ext4 /dev/sda rw\n`),
    false,
  )
  assert.equal(isWsl2(''), false)
})

test('a keeper that ended is started again by the next call, and doctor says that it was missing', async t => {
  const pc = computer(t)
  await pc.engine().ensureRunning()
  const [first] = pc.keepers()
  let row = await doctorRow(pc)
  assert.equal(row.status, 'PASS')
  assert.match(row.detail, new RegExp(`pid ${first}\\b`))

  pc.processes.delete(first)
  await pc.engine().ensureRunning()
  assert.equal(pc.keepers().length, 1)

  pc.processes.delete(pc.keepers()[0])
  row = await doctorRow(pc)
  assert.equal(row.status, 'WARN')
  assert.match(row.detail, /was missing; this command started it again/)
  assert.equal(pc.keepers().length, 1)
  assert.equal((await doctorRow(pc)).status, 'PASS')
})

test('doctor names a keeper that cannot start, and why', async t => {
  const pc = computer(t, { interop: false })
  assert.equal(
    (await pc.engine().ensureRunning()).kind,
    'ready',
    'Kovo must work without the keeper',
  )
  const row = await doctorRow(pc)
  assert.equal(row.status, 'WARN')
  assert.match(
    row.detail,
    /is missing: wsl\.exe did not start it: .*Windows stops this Linux about 15 seconds after/,
  )
  assert.match(row.hint, /Keep a window of it open while Kovo runs.*\/etc\/wsl\.conf/)

  const short = computer(t, { stays: false })
  assert.equal((await short.engine().ensureRunning()).kind, 'ready')
  assert.match((await doctorRow(short)).detail, /it ended at once/)
})

test('an engine that does not start leaves no keeper, but never ends one that was there before', async t => {
  const pc = computer(t, { starts: false })
  const result = await pc.engine().ensureRunning()
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.equal(pc.keeperCalls().length, 1)
  assert.deepEqual(pc.keepers(), [])

  pc.world.starts = true
  await pc.engine().ensureRunning()
  const before = pc.keepers()
  assert.equal(before.length, 1)
  Object.assign(pc.world, { starts: false, running: false })
  await pc.engine().ensureRunning()
  assert.deepEqual(pc.keepers(), before)
})

test('a plain and a full uninstall end the keeper, and so does setup when it stops the engine', async t => {
  // Without a stack (setup stopped before it) there is no `kovo down` in between that ends the keeper too.
  for (const stack of [true, false]) {
    const started = async () => {
      const pc = computer(t)
      if (!stack) rmSync(stackPaths(pc.home).compose)
      await pc.engine().ensureRunning()
      assert.equal(pc.keepers().length, 1)
      return pc
    }
    for (const flags of [[], ['--purge']]) {
      const pc = await started()
      for (const file of ['runtime/node/bin/node', 'cli/src/cli.mjs', 'bin/kovo'])
        put(join(pc.home, file), '')
      const { status, data } = await pc.kovo('uninstall', ...flags)
      assert.equal(status, 'ok', JSON.stringify(data))
      assert.deepEqual(pc.keepers(), [], `uninstall ${flags}, stack: ${stack}`)
    }
    const pc = await started()
    await setupDeps.stopSandbox(pc.ctx, pc.home, 'native')
    assert.deepEqual(pc.keepers(), [])
  }
})

/** `kovo setup` with its real WSL steps on this computer; everything else is the setup harness. */
function setupOn(t, pc) {
  const h = harness(t)
  const { allowWslUp, wslNews, appDriveNote: note } = setupDeps
  const on =
    port =>
    (_ctx, ...rest) =>
      port(pc.ctx, ...rest)
  return { h, setup: { allowWslUp: on(allowWslUp), wslNews: on(wslNews), appDriveNote: on(note) } }
}

const SETUP = ['setup', '--json', '--app-current']
const AGAIN = ['setup', '--json']

test('setup says once that Ubuntu keeps running and how to stop it, and turns the keeper on after `kovo down`', async t => {
  const pc = computer(t)
  const { h, setup } = setupOn(t, pc)
  const news =
    /Ubuntu-24\.04 now keeps running, and using memory, while Kovo is on.*To stop it, run `kovo down`/
  const first = await h.cli(SETUP, { setup })
  assert.equal(first.data.complete, true, JSON.stringify(first.data))
  assert.match(first.stderr, news)
  assert.match(first.data.message, news)
  assert.equal(pc.keepers().length, 1)

  const second = await h.cli(AGAIN, { setup })
  assert.equal(second.data.complete, true, JSON.stringify(second.data))
  assert.doesNotMatch(second.stderr + second.data.message, /keeps running/)

  // `wsl --shutdown` or a restart of Windows ends every process; the engine step has passed before.
  for (const pid of pc.keepers()) pc.processes.delete(pid)
  const third = await h.cli(AGAIN, { setup })
  assert.equal(third.data.complete, true, JSON.stringify(third.data))
  assert.equal(pc.keepers().length, 1)

  await pc.down()
  await h.cli(AGAIN, { setup })
  assert.equal(pc.keepers().length, 1, 'setup after `kovo down` did not start the keeper')
})

test('setup is honest when Windows programs cannot be started from Ubuntu', async t => {
  const { h, setup } = setupOn(t, computer(t, { interop: false }))
  const { data } = await h.cli(SETUP, { setup })
  assert.equal(data.complete, true)
  assert.match(
    data.message,
    /Windows stops Ubuntu-24\.04 about 15 seconds after its last window closes/,
  )
  assert.match(data.message, /Keep a window of it open while Kovo runs/)
  assert.doesNotMatch(data.message, /now keeps running/)
})

test('setup says nothing about WSL on a Linux computer', async t => {
  const { h, setup } = setupOn(t, computer(t, { mounts: NOT_WSL }))
  const { data, stderr } = await h.cli(SETUP, { setup })
  assert.doesNotMatch(data.message + stderr, /WSL|Windows|keeps running/)
})

/** Why Kovo cannot use KVM, on a computer where opening /dev/kvm ends with `code`. */
async function kvmReason(t, { code, cpu = 'flags : fpu hypervisor', mounts }) {
  const pc = computer(t, { mounts })
  pc.files['/proc/cpuinfo'] = `${cpu}\n`
  const open = async () => {
    throw errno(code)
  }
  const result = await probeKvm({ env: pc.ctx.env, exec: pc.ctx.runner, fs: { ...fsp, open } })
  assert.equal(result.kind, 'no_kvm')
  return result.reason
}

test('inside WSL a missing /dev/kvm is about Windows, never the BIOS or a desktop session', async t => {
  const missing = await kvmReason(t, { code: 'ENOENT' })
  assert.match(missing, /Windows does not offer nested virtualization/)
  assert.match(missing, /nothing to do: Kovo uses Docker instead/)
  const reasons = [
    missing,
    await kvmReason(t, { code: 'ENOENT', cpu: 'flags : fpu vmx hypervisor' }),
    await kvmReason(t, { code: 'EACCES' }),
  ]
  for (const reason of reasons) assert.doesNotMatch(reason, /BIOS|firmware|desktop/, reason)
  // Everywhere else the advice is as before.
  assert.match(
    await kvmReason(t, { code: 'ENOENT', mounts: NOT_WSL }),
    /off in the firmware \(BIOS\/UEFI\)/,
  )
  assert.match(await kvmReason(t, { code: 'EACCES', mounts: NOT_WSL }), /desktop session/)
})

test("the low-memory advice names WSL's own limit and the file that sets it", t => {
  const pc = computer(t)
  const hint = () => {
    const evidence = { kind: 'build_output', line: 'cannot allocate memory' }
    return outOfMemoryHint(
      'The build',
      evidence,
      { kind: 'known', bytes: 8 * 1024 ** 3 },
      sandboxHost(pc.home),
    )
  }
  assert.match(
    hint(),
    /WSL's own limit.*`memory=` under `\[wsl2\]` in `%UserProfile%\\\.wslconfig`.*wsl --shutdown/s,
  )
  pc.files['/proc/self/mountinfo'] = NOT_WSL
  assert.doesNotMatch(hint(), /WSL|wslconfig/)
})

test('an app on a Windows drive is said to be slow, with the way out; one in the home folder is not', async t => {
  const pc = computer(t)
  const slow =
    /on a Windows drive \(\/mnt\/c\/src\/app\).*slowly.*much faster when the app is in Ubuntu-24\.04's own home folder/
  assert.match(await appDriveNote(pc.ctx, '/mnt/c/src/app'), slow)
  assert.equal(await appDriveNote(pc.ctx, join(pc.homedir, 'app')), null)
  assert.equal(await appDriveNote(pc.ctx, '/mnt/cache/app'), null)
  pc.files['/proc/self/mountinfo'] = UBUNTU.replace(DRIVE_9P, DRIVE_VIRTIOFS)
  assert.match(await appDriveNote(pc.ctx, '/mnt/c/src/app'), slow)
  // Another 9p share, such as one of a VM host, is not a Windows drive.
  pc.files['/proc/self/mountinfo'] = UBUNTU.replace('aname=drvfs', 'aname=share')
  assert.equal(await appDriveNote(pc.ctx, '/mnt/c/src/app'), null)
})

test('setup says it once, when the app is chosen', async t => {
  const { h, setup } = setupOn(t, computer(t))
  const asked = []
  const slow = async (_ctx, folder) => asked.push(folder) && 'The app is on a Windows drive.'
  const first = await h.cli(SETUP, { setup: { ...setup, appDriveNote: slow } })
  assert.match(first.data.message, /The app is on a Windows drive\./)
  const second = await h.cli(AGAIN, { setup: { ...setup, appDriveNote: slow } })
  assert.equal(second.data.complete, true)
  assert.doesNotMatch(second.data.message, /Windows drive/)
  assert.deepEqual(asked, [h.repo])
})

test('the code copy reads a large file in pieces, and a failed read names the file', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-wsl-copy-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const large = Buffer.alloc(3 * 1024 * 1024 + 17, 'kovo')
  writeFileSync(join(repo, 'large.bin'), large)
  writeFileSync(join(repo, 'empty.txt'), '')
  const real = fs.readSync
  t.after(() => {
    fs.readSync = real
    syncBuiltinESMExports()
  })
  // A Windows drive under memory pressure: a read of more than 1 MiB fails.
  let limit = 1024 * 1024
  fs.readSync = (fd, buffer, offset, length, position) => {
    if (length > limit) throw errno('ENOMEM', 'ENOMEM: not enough memory, read')
    return real(fd, buffer, offset, length, position)
  }
  syncBuiltinESMExports()
  const copy = files => repoTar(repo, files, { prefix: 'app', uid: 1000, gid: 1000 })
  const tar = copy(['large.bin', 'empty.txt'])
  assert.ok(tar.includes(large))
  limit = 0
  assert.throws(
    () => copy(['large.bin']),
    /could not read large\.bin to copy the app: ENOMEM: not enough memory, read/,
  )
})
