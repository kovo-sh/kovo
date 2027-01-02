// `kovo uninstall` without --purge on macOS, on Windows and inside a WSL distro of the user: Kovo's sandbox stops, nothing
// starts it again, its data stays and is named, and a later install starts the same sandbox on it. A sandbox that does not
// stop keeps the `kovo` command for a retry. (`linux-stopped-docker.test.mjs` has the same for Linux.)
// The real CLI and the real runtimes over temp homes; every command is a stub: no Colima, WSL, Docker, systemd or network.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { allowWslUp, runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { linuxPaths, SERVICE_NAME } from '../packages/cli/src/runtime/linux.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { PINNED_ASSETS } from '../packages/cli/src/runtime/macos-programs.mjs'
import { RESUME_TASK } from '../packages/cli/src/runtime/windows.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { cmdUninstall } from '../packages/cli/src/setup-uninstall.mjs'
import { stackPaths } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { runScheduledRemoval } from './helpers/windows-scheduled-removal.mjs'
import { userPathRegistry } from './helpers/windows-user-path.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const DATA = 'the database'
/** A docker command on Kovo's own engine, which has no containers, volumes or networks. */
const onEngine = args => ok(args.includes('ps') || args.includes('ls') ? '' : '29.0.0\n')

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/** An installed Kovo whose sandbox runs. `commands(world)` answers this system's programs. */
function computer(t, platform, { files, commands, state = {} }) {
  // The runtimes download with the global `fetch`. A plain uninstall keeps every program, so a reinstall asks for nothing.
  t.mock.method(globalThis, 'fetch', async url => assert.fail(`no download expected: ${url}`))
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-plain-uninstall-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  for (const file of ['runtime/node/bin/node', 'cli/src/cli.mjs', 'bin/kovo']) put(join(home, file))
  put(stackPaths(home).compose, 'services: {}\n')
  saveSetupState(home, { ...initialSetupState(0), ...state })
  const world = { running: true, stops: true, calls: [] }
  const data = files(homedir, world)
  const answer = commands(homedir, world)
  const host = {
    env: { PATH: join(homedir, 'no-programs') },
    homedir,
    cwd: homedir,
    platform,
    sleep: async () => {},
    request: async url => assert.fail(`unexpected request: ${url}`),
    runner: async (cmd, args, options) => {
      world.calls.push([cmd, ...args].join(' '))
      return answer(cmd, args, options)
    },
  }
  const uninstall = async (...flags) => {
    let stdout = ''
    await runCli(['uninstall', '--json', ...flags], {
      ...host,
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    return JSON.parse(stdout)
  }
  /** Typed by a person. `answer`: what they type at the question; null: Ctrl+C. */
  const typed = async (answer, flags = {}) => {
    const said = { out: '', err: '', asked: [] }
    const output = { stdout: text => (said.out += text), stderr: text => (said.err += text) }
    const ask = async (question, onLeft) => {
      said.asked.push(question)
      said.before = existsSync(join(home, 'bin', 'kovo')) && world.running
      return answer === null ? (onLeft(), '') : answer
    }
    const code = await cmdUninstall(createContext({ ...host, ...output }), flags, {
      ...{ interactive: true, ask },
    })
    return { code, ...said }
  }
  const ctx = createContext(host)
  const install = async () => {
    await allowWslUp(ctx)
    return runtimeFor(ctx, false).install()
  }
  return {
    homedir,
    home,
    world,
    data,
    uninstall,
    typed,
    install,
    command: join(home, 'bin', 'kovo'),
  }
}

function mac(t) {
  const paths = homedir => macPaths({ homedir: () => homedir, env: {} })
  return computer(t, 'darwin', {
    files: homedir => {
      const p = paths(homedir)
      for (const file of [p.colima, p.limactl, p.docker, p.compose, p.buildx, p.kovoSocket])
        put(file)
      for (const { id, version, sha256 } of PINNED_ASSETS.arm64)
        put(join(p.downloads, `${id}-${version}-${sha256.slice(0, 12)}.ok`))
      put(join(p.colimaProfileDir, 'colima.yaml'))
      put(p.colimaRecord, '{"disk_formatted":true}')
      put(p.dataDisk, DATA)
      return p.dataDisk
    },
    commands: (homedir, world) => (cmd, args) => {
      const p = paths(homedir)
      if (cmd === 'sw_vers') return ok('15.1\n')
      if (cmd === 'sysctl') return ok('1\n')
      if (cmd === 'env') return world.running ? onEngine(args) : failed('no engine')
      if (cmd === p.limactl || cmd === p.docker) return ok('1.0\n')
      if (cmd !== p.colima) return failed('not found')
      if (args[0] !== 'version') assert.equal(args[args.indexOf('--profile') + 1], 'kovo')
      switch (args[0]) {
        case 'start':
          world.running = true
          put(p.kovoSocket)
          return ok()
        case 'stop':
          if (world.stops === 'refuses') return failed('level=info\nlevel=fatal msg="VM is busy"')
          if (world.stops === true) {
            world.running = false
            rmSync(p.kovoSocket, { force: true })
          }
          return ok()
        case 'status':
          return world.running ? ok() : failed('colima [profile=kovo] is not running')
        case 'delete':
          Object.assign(world, { running: false })
          rmSync(p.dataDisk)
          return ok()
        default:
          return ok('kovo-chromium-userns: unrestricted\n')
      }
    },
  })
}

function windows(t) {
  return computer(t, 'win32', {
    files: (homedir, world) => {
      Object.assign(world, { listed: true, task: true, taskStays: false, shortcut: true })
      const disk = join(homedir, '.kovo', 'wsl', 'ext4.vhdx')
      put(disk, DATA)
      return disk
    },
    commands: (homedir, world) => {
      const wsl = args => {
        if (args[0] === '--list') {
          const kovo = args.includes('--running') ? world.running : world.listed
          return ok([...'Ubuntu\r\n', ...(kovo ? 'kovo\r\n' : '')].join('\0'))
        }
        if (args[0] === '--version') return ok('WSL version: 2.6.1.0\n')
        if (!world.listed) return failed('There is no distribution with the supplied name.')
        if (args[0] === '--terminate') {
          assert.equal(args[1], 'kovo')
          if (world.stops === 'refuses') return failed('Error code: Wsl/Service/E_UNEXPECTED')
          if (world.stops === true) world.running = false
          return ok()
        }
        if (args[0] === '--unregister') {
          Object.assign(world, { listed: false, running: false })
          return ok()
        }
        assert.deepEqual(args.slice(0, 2), ['-d', 'kovo'])
        // Any command in the distro starts it.
        world.running = true
        return ok()
      }
      return (cmd, args, options) => {
        const line = args.join(' ')
        if (cmd === 'wsl') return wsl(args)
        if (cmd === 'schtasks') {
          assert.ok(args.includes(RESUME_TASK))
          if (!world.task) return failed('The system cannot find the file specified.')
          if (args[0] === '/query') return ok()
          if (world.taskStays) return failed('Access is denied.')
          world.task = false
          return ok()
        }
        if (cmd === 'powershell') {
          const onPath = userPathRegistry().run(cmd, args, options)
          if (onPath !== null) return onPath
          runScheduledRemoval(options)
          if (line.includes('KOVO_LISTED='))
            return ok(`KOVO_LISTED=Ubuntu\r\n${world.listed ? 'KOVO_LISTED=kovo\r\n' : ''}`)
          if (line.includes('KOVO_SHORTCUT_REMOVED')) {
            world.shortcut = false
            return ok('KOVO_SHORTCUT_REMOVED\r\n')
          }
          return ok()
        }
        return cmd === 'reg' ? ok() : failed('not found')
      }
    },
  })
}

/** Ubuntu in WSL 2 with Kovo's own Docker. `world.keepers`: the processes that keep the distro up. */
function insideWsl(t) {
  const wslExe = '/mnt/c/Windows/System32/wsl.exe'
  const virtual = {
    '/proc/self/mountinfo':
      '75 60 8:48 / / rw - ext4 /dev/sdd rw\n80 75 0:2 /init /init ro - rootfs rootfs rw\n',
    '/run/systemd/system': '',
    '/dev/net/tun': '',
    '/etc/subuid': 'ana:100000:65536\n',
    '/etc/subgid': 'ana:100000:65536\n',
    [wslExe]: '',
  }
  const pc = computer(t, 'linux', {
    state: { runtime: { setting: 'native', engine: 'native' } },
    files: (homedir, world) => {
      const p = linuxPaths(homedir, {})
      put(p.manifest, '{}\n')
      for (const file of [
        p.docker,
        p.compose,
        p.buildx,
        p.dockerd,
        p.dockerdRootless,
        p.rootlesskit,
      ])
        put(file)
      put(p.unit, `"--data-root" "${p.dataRoot}"\n`)
      put(p.wslKeeper)
      put(join(p.dataRoot, 'volumes', 'scans'), DATA)
      Object.assign(world, { keepers: new Map([['4000', p.wslKeeper]]), keeperStays: false })
      return p.dataRoot
    },
    commands: (homedir, world) => (cmd, args) => {
      const p = linuxPaths(homedir, {})
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'wslpath')
        return ok(args[0] === '-w' ? '\\\\wsl.localhost\\Ubuntu\\\n' : `${wslExe}\n`)
      if (cmd === wslExe) {
        world.keepers.set('4001', args.at(-1))
        return ok()
      }
      if (cmd === 'kill') {
        if (!world.keeperStays) for (const pid of args.slice(1)) world.keepers.delete(pid)
        return ok()
      }
      if (cmd === 'systemctl') {
        if (!args.includes(SERVICE_NAME)) return ok()
        if (args.includes('is-active')) return world.running ? ok() : failed()
        if (args.includes('disable')) {
          if (world.stops !== true) return failed('Job timed out')
          world.running = false
        }
        if (args.includes('enable') || args.includes('start')) world.running = true
        return ok()
      }
      if (cmd === 'sh') return ok('/usr/bin/x\n')
      if (cmd === p.rootlesskit && args[0] === 'rm') {
        rmSync(args.at(-1), { recursive: true, force: true })
        return ok()
      }
      if (args.includes(p.docker) && args.includes('--version'))
        return ok('Docker version 29.0.0\n')
      if ([cmd, ...args].includes(p.docker)) return world.running ? onEngine(args) : failed()
      return failed()
    },
  })
  const real = { readFile: fsp.readFile, readdir: fsp.readdir, access: fsp.access }
  const read = path => {
    const keeper = pc.world.keepers.get(/^\/proc\/(\d+)\/cmdline$/.exec(path)?.[1])
    if (keeper !== undefined) return `tail\0-f\0${keeper}\0`
    if (path in virtual) return virtual[path]
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const own = path => /^\/(proc|run|dev|etc|mnt|sys)\//.test(`${path}/`)
  fsp.readFile = async (path, ...rest) => (own(path) ? read(path) : real.readFile(path, ...rest))
  fsp.access = async (path, ...rest) => (own(path) ? void read(path) : real.access(path, ...rest))
  fsp.readdir = async (path, ...rest) => {
    if (path === '/proc') return [...pc.world.keepers.keys()]
    return own(path) ? [] : real.readdir(path, ...rest)
  }
  syncBuiltinESMExports()
  t.after(() => {
    Object.assign(fsp, real)
    syncBuiltinESMExports()
  })
  return pc
}

const SYSTEMS = {
  macOS: { make: mac, name: 'the Kovo VM', file: data => data, refusal: /its VM: .*VM is busy/ },
  Windows: {
    make: windows,
    name: 'the Kovo WSL distro',
    file: data => data,
    refusal: /its WSL distro "kovo": .*E_UNEXPECTED/,
  },
  'inside WSL': {
    make: insideWsl,
    name: "Kovo's own Docker",
    file: data => join(data, 'volumes', 'scans'),
    refusal: /its Docker: .*Job timed out/,
  },
}

/** What deletes the data without Kovo, on each system. */
const BY_HAND = {
  macOS: ({ homedir, home }) => {
    const vm = ['_lima/_disks/colima-kovo', '_store/colima-kovo.json', 'kovo']
    return [`rm -rf ${[home, ...vm.map(rel => join(homedir, '.colima', rel))].join(' ')}`]
  },
  Windows: ({ home }) => [
    'wsl --unregister kovo',
    `Remove-Item -Recurse -Force ${/^[\w./-]+$/.test(home) ? home : `'${home}'`}`,
  ],
  'inside WSL': ({ home }) => [
    `${home}/runtime/docker/bin/rootlesskit rm -rf ${home}/runtime/docker`,
    `rm -rf ${home}`,
  ],
}

for (const [system, { make, name, file, refusal }] of Object.entries(SYSTEMS)) {
  test(`${system}: an uninstall typed by a person says what stays before it stops anything, and asks once`, async t => {
    const kept = make(t)
    // 3 MB of data, and 5 MB of a program that goes: only the data counts.
    const more = join(kept.home, 'apps', 'shop', 'seed.bin')
    put(more, 'x'.repeat(3e6))
    put(join(kept.home, 'cli', 'big.bin'), 'x'.repeat(5e6))
    const commands = BY_HAND[system](kept)
      .map(command => `\`${command}\``)
      .join(', then ')
    const no = await kept.typed('')
    assert.equal(no.code, 0, no.err)
    assert.equal(no.asked.length, 1)
    assert.ok(no.before, 'the question comes before anything stops')
    assert.match(no.asked[0], /^Delete the data now, too .* \[y\/N\]\n> $/)
    for (const text of [no.err, no.out]) {
      assert.match(text, /What stays in \S*\.kovo.* takes 3 MB\./)
      assert.ok(text.includes(`To delete it later without Kovo: ${commands}.`), text)
    }
    assert.equal(readFileSync(file(kept.data), 'utf8'), DATA)
    assert.ok(!existsSync(kept.command))

    const all = make(t)
    const yes = await all.typed('y')
    assert.equal(yes.code, 0, yes.err)
    assert.match(yes.out, /^Kovo was uninstalled\./)
    assert.doesNotMatch(yes.out, /To delete it later/)
    assert.ok(!existsSync(all.data) && !existsSync(all.home))

    const none = make(t)
    const left = await none.typed(null)
    assert.equal(left.code, 9)
    assert.match(left.err, /Nothing was removed: Kovo is still installed\.\n$/)
    assert.ok(existsSync(none.command) && none.world.running)

    // An agent is not asked: its answer has the same words, and `--purge` is its way to say yes.
    const agent = make(t)
    const json = await agent.typed('y', { json: true })
    assert.deepEqual(json.asked, [])
    const { data } = JSON.parse(json.out)
    assert.match(data.message, /What stays in .* To delete it later without Kovo: `/)
    assert.ok(existsSync(agent.data))
    assert.deepEqual((await make(t).typed('n', { purge: true })).asked, [])
  })

  test(`${system}: a plain uninstall stops the sandbox and names the data, and a reinstall starts it on that data`, async t => {
    const pc = make(t)
    const { status, data } = await pc.uninstall()
    assert.equal(status, 'ok', JSON.stringify(data))
    assert.equal(pc.world.running, false)
    assert.deepEqual(data.keptSandboxes, [{ name, data: pc.data }])
    assert.ok(data.message.includes(`Stopped and turned off: ${name}, which is not started again`))
    assert.ok(data.message.includes(pc.data), data.message)
    assert.equal(readFileSync(file(pc.data), 'utf8'), DATA)
    assert.ok(!existsSync(pc.command) && !existsSync(join(pc.home, 'cli')))

    const again = await pc.install()
    assert.equal(again.kind, 'ready', JSON.stringify(again))
    assert.equal(pc.world.running, true)
    assert.equal(readFileSync(file(pc.data), 'utf8'), DATA)
    assert.doesNotMatch(pc.world.calls.join('\n'), /--import|--unregister| delete /)
  })

  test(`${system}: a sandbox that does not stop is reported, and the command stays for a retry that works`, async t => {
    const pc = make(t)
    pc.world.stops = 'refuses'
    const { status, data, remediation } = await pc.uninstall()
    assert.equal(status, 'error')
    assert.match(data.message, refusal)
    assert.doesNotMatch(data.message, /turned off/)
    assert.equal(remediation[0].command, 'kovo uninstall --json')
    assert.ok(existsSync(pc.command))

    pc.world.stops = true
    assert.equal((await pc.uninstall()).status, 'ok')
    assert.equal(pc.world.running, false)
    assert.ok(!existsSync(pc.command))
  })
}

for (const make of [mac, windows]) {
  test(`${make.name}: a stop that reports success while the sandbox runs on is not believed`, async t => {
    const pc = make(t)
    pc.world.stops = 'ignores'
    const { status, data } = await pc.uninstall()
    assert.equal(status, 'error')
    assert.match(data.message, /it is still running/)
    assert.ok(existsSync(pc.command))
  })
}

test('Windows: the logon task and the shortcut that open setup are removed; a task that stays fails the uninstall', async t => {
  const pc = windows(t)
  assert.equal((await pc.uninstall()).status, 'ok')
  assert.deepEqual([pc.world.task, pc.world.shortcut], [false, false])

  const stuck = windows(t)
  stuck.world.taskStays = true
  const { status, data } = await stuck.uninstall()
  assert.equal(status, 'error')
  assert.match(data.message, /could not delete its scheduled task "Kovo setup"/)
  assert.ok(existsSync(stuck.command))
})

test('Windows: a distro that WSL no longer lists does not run, and its disk is kept and named', async t => {
  const pc = windows(t)
  Object.assign(pc.world, { listed: false, running: false })
  rmSync(stackPaths(pc.home).compose)
  const { status, data } = await pc.uninstall()
  assert.equal(status, 'ok', JSON.stringify(data))
  assert.ok(data.message.includes(pc.data), data.message)
  assert.equal(readFileSync(pc.data, 'utf8'), DATA)
})

test('inside WSL the process that keeps the distro up ends too, and one that stays fails the uninstall', async t => {
  // Without a stack there is no `kovo down` in between that ends it.
  for (const stack of [true, false]) {
    const pc = insideWsl(t)
    if (!stack) rmSync(stackPaths(pc.home).compose)
    pc.world.keeperStays = true
    const { status, data } = await pc.uninstall()
    assert.equal(status, 'error')
    assert.match(data.message, /could not end its process that keeps this Linux running in WSL/)
    assert.ok(existsSync(pc.command))

    pc.world.keeperStays = false
    const retried = await pc.uninstall()
    assert.equal(retried.status, 'ok', JSON.stringify(retried))
    assert.equal(pc.world.keepers.size, 0)
    assert.equal((await pc.install()).kind, 'ready')
    assert.equal(pc.world.keepers.size, 1, 'a later install keeps the distro up again')
  }
})

test('--purge still deletes the sandbox with its data', async t => {
  const removal = [
    [mac, / delete --profile kovo -f --data$/m],
    [windows, /^wsl --unregister kovo$/m],
  ]
  for (const [make, command] of removal) {
    const pc = make(t)
    const { status, data } = await pc.uninstall('--purge')
    assert.equal(status, 'ok', JSON.stringify(data))
    assert.match(pc.world.calls.join('\n'), command)
    assert.deepEqual(data.keptSandboxes, [])
    assert.ok(!existsSync(pc.data) && !existsSync(pc.home))
  }
})
