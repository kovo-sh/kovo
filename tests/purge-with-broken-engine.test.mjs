// `kovo uninstall --purge` when the engine does not start. Kovo's own sandbox (WSL distro, VMs, rootless Docker) is deleted all
// the same, with everything in it; a Docker of the user's may still hold Kovo's data, so there no success is claimed. And the
// systemd folders of the user: without Kovo's note that it made them, they stay.
// The real CLI and runtimes over temp homes; every command is a stub: no Colima, WSL, Docker, QEMU, systemd or network.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { startEngine } from '../packages/cli/src/runtime/linux-engine.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { linuxPaths, retireEngine, SERVICE_NAME } from '../packages/cli/src/runtime/linux.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { stackPaths } from '../packages/cli/src/stack.mjs'
import { startedPath } from '../packages/cli/src/stack-started.mjs'
import { runScheduledRemoval } from './helpers/windows-scheduled-removal.mjs'
import { userPathRegistry } from './helpers/windows-user-path.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const PURGE = 'kovo uninstall --purge'

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

function tempHome(t) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-broken-purge-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  return homedir
}

/**
 * An installed Kovo that was started once in `engine` (null: no record of which), on a computer where no engine starts.
 * `world.deletes`: Kovo's sandbox can be deleted. `world.docker`: a Docker of the user's that answers.
 */
function computer(t, system, engine) {
  const { platform, runtime, files, commands } = SYSTEMS[system]
  const homedir = tempHome(t)
  const home = join(homedir, '.kovo')
  for (const file of ['runtime/node/bin/node', 'cli/src/cli.mjs', 'bin/kovo']) put(join(home, file))
  put(stackPaths(home).compose, 'services: {}\n')
  saveSetupState(home, { ...initialSetupState(0), ...(runtime && { runtime }) })
  if (engine !== null) put(startedPath(home), JSON.stringify({ fingerprint: 'x', engine }))
  const world = { deletes: true, docker: null }
  const data = files(homedir, world)
  const answer = commands(homedir, world)
  const purge = async () => {
    let stdout = ''
    await runCli(['uninstall', '--purge', '--json'], {
      env: { PATH: join(homedir, 'no-programs') },
      homedir,
      cwd: homedir,
      platform,
      sleep: async () => {},
      request: async url => assert.fail(`unexpected request: ${url}`),
      runner: async (cmd, args, options) => {
        if (cmd === 'docker' && world.docker) return world.docker(args)
        return answer(cmd, args, options)
      },
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    return JSON.parse(stdout)
  }
  return { home, world, data, purge, command: join(home, 'bin', 'kovo') }
}

const SYSTEMS = {
  Windows: {
    platform: 'win32',
    own: 'wsl-kovo',
    users: 'docker-desktop',
    files: (homedir, world) => {
      const disk = join(homedir, '.kovo', 'wsl', 'ext4.vhdx')
      put(disk)
      world.listed = true
      return disk
    },
    commands: (_homedir, world) => {
      const wsl = args => {
        if (args[0] === '--list') return ok(world.listed ? 'Ubuntu\r\nkovo\r\n' : 'Ubuntu\r\n')
        if (args[0] !== '--unregister') return failed(world.listed ? 'dockerd did not start' : '')
        if (!world.deletes) return failed('Error code: Wsl/Service/E_UNEXPECTED')
        world.listed = false
        return ok()
      }
      return (cmd, args, options) => {
        if (cmd === 'wsl') return wsl(args)
        if (cmd === 'powershell') {
          const onPath = userPathRegistry().run(cmd, args, options)
          if (onPath !== null) return onPath
          runScheduledRemoval(options)
          return ok(args.join(' ').includes('KOVO_LISTED=') ? 'KOVO_LISTED=Ubuntu\r\n' : '')
        }
        return cmd === 'reg' ? ok() : failed('not found')
      }
    },
  },
  macOS: {
    platform: 'darwin',
    own: 'Kovo Colima profile',
    users: 'Docker Desktop',
    files: (homedir, world) => {
      const p = macPaths({ homedir: () => homedir, env: {} })
      world.socket = () => put(p.kovoSocket)
      for (const file of [p.colima, p.docker, p.compose, p.buildx, p.dataDisk]) put(file)
      put(p.colimaRecord, '{"disk_formatted":true}')
      return p.dataDisk
    },
    commands: (homedir, world) => (cmd, args) => {
      const p = macPaths({ homedir: () => homedir, env: {} })
      if (cmd === 'sw_vers') return ok('15.1\n')
      if (cmd !== p.colima) return failed('not found')
      if (args[0] === 'ssh') return ok('kovo-chromium-userns: unrestricted\n')
      if (args[0] !== 'delete') return failed('level=fatal msg="error starting vm"')
      if (!world.deletes) return failed('level=fatal msg="VM is busy"')
      rmSync(p.dataDisk)
      return ok()
    },
  },
  'Linux, the Kovo VM': {
    platform: 'linux',
    own: 'kovo-vm',
    runtime: { setting: 'vm', engine: 'vm' },
    files: homedir => {
      const { disk } = vmPaths(homedir)
      put(disk, 'qcow2')
      return disk
    },
    commands: () => cmd => (cmd === 'id' ? ok('1000\n') : failed('not found')),
  },
  "Linux, Kovo's rootless Docker": {
    platform: 'linux',
    own: 'kovo-rootless-docker',
    users: 'docker',
    runtime: { setting: 'native', engine: 'native' },
    files: homedir => {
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
        put(program)
      put(join(p.dataRoot, 'volumes', 'scans'))
      return p.dataRoot
    },
    commands: (homedir, world) => (cmd, args) => {
      const p = linuxPaths(homedir, {})
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'sh') return ok('/usr/bin/x\n')
      if (cmd === 'systemctl') return args.includes(SERVICE_NAME) ? failed('Job failed') : ok()
      if (cmd !== p.rootlesskit) return failed('not found')
      if (!world.deletes) return failed('rm: Device or resource busy')
      rmSync(args.at(-1), { recursive: true })
      return ok()
    },
  },
}

for (const [system, { own, users }] of Object.entries(SYSTEMS)) {
  test(`${system}: a purge deletes Kovo's own sandbox although its engine does not start`, async t => {
    for (const engine of [own, null]) {
      const pc = computer(t, system, engine)
      const answer = await pc.purge()
      assert.equal(answer.status, 'ok', JSON.stringify(answer))
      assert.match(answer.data.message, /^Kovo was uninstalled\./)
      assert.ok(!existsSync(pc.data), 'the data in the sandbox')
      assert.ok(!existsSync(pc.home))
      const stop = answer.data.steps.find(({ step }) => step === 'stop_stack').result
      assert.equal(stop.kind, 'skipped')
      assert.match(stop.reason, /own sandbox does not work/)
    }
  })

  if (system !== 'Linux, the Kovo VM')
    test(`${system}: a broken sandbox that cannot be deleted either is no success, and a retry works`, async t => {
      const pc = computer(t, system, own)
      pc.world.deletes = false
      const answer = await pc.purge()
      assert.equal(answer.status, 'error', JSON.stringify(answer))
      assert.doesNotMatch(answer.data.message, /was uninstalled/)
      assert.ok(existsSync(pc.command))
      assert.ok(answer.remediation.some(({ command }) => command.startsWith(PURGE)))
      pc.world.deletes = true
      const again = await pc.purge()
      assert.equal(again.status, 'ok', JSON.stringify(again))
      assert.ok(!existsSync(pc.data) && !existsSync(pc.home))
    })

  // Beside it there is a sandbox of Kovo's, from before Kovo ran in the user's Docker.
  if (users !== undefined)
    test(`${system}: Kovo ran in the user's Docker, and that does not start: nothing is deleted, no success`, async t => {
      const pc = computer(t, system, users)
      const answer = await pc.purge()
      assert.equal(answer.status, 'error', JSON.stringify(answer))
      assert.equal(answer.data.kind, 'blocked')
      assert.match(answer.data.message, /may still be in that Docker: the volume kovo_kovo_data/)
      assert.ok(existsSync(pc.data) && existsSync(pc.command))
      assert.ok(existsSync(stackPaths(pc.home).compose))
    })
}

test("the user's Docker answers but does not stop Kovo: no success, although a sandbox of Kovo's is there too", async t => {
  const pc = computer(t, "Linux, Kovo's rootless Docker", null)
  pc.world.docker = args =>
    args.includes('stop') ? failed('permission denied') : ok(args[0] === 'info' ? '29.0.0\n' : '')
  const answer = await pc.purge()
  assert.equal(answer.data.kind, 'blocked', JSON.stringify(answer))
  assert.match(answer.data.message, /permission denied/)
  assert.ok(existsSync(pc.data) && existsSync(pc.command))
})

test("Kovo's own engine runs but does not stop Kovo: the sandbox is deleted", async t => {
  const pc = computer(t, 'macOS', 'Kovo Colima profile')
  pc.world.docker = args => {
    if (args[0] === 'context') return failed()
    return args.includes('stop') ? failed('i/o timeout') : ok('29.0.0\n')
  }
  pc.world.socket()
  const answer = await pc.purge()
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.ok(!existsSync(pc.data) && !existsSync(pc.home))
})

test('no sandbox of Kovo is left, but it ran in one: the purge ends all the same', async t => {
  const pc = computer(t, 'Linux, the Kovo VM', 'kovo-vm')
  rmSync(pc.data)
  const answer = await pc.purge()
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.ok(!existsSync(pc.home))
})

// ---- The systemd folders of the user ----

for (const noted of [true, false]) {
  test(`empty systemd folders ${noted ? 'that Kovo noted as its own are removed' : "without Kovo's note are left alone, whatever their age"}`, async t => {
    const homedir = tempHome(t)
    // Older than the folders, like the one of a Kovo that made them.
    mkdirSync(join(homedir, '.kovo'))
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
        return cmd === 'sh' ? ok(`/usr/bin/${args.at(-1)}\n`) : ok()
      },
    }
    assert.equal((await startEngine(ctx, { user: 'ana', uid: '1000' })).mode, 'systemd')
    if (!noted) rmSync(p.unitFoldersMade)
    // A start without the note does not claim the folders afterwards.
    await startEngine(ctx, { user: 'ana', uid: '1000' })
    assert.equal(existsSync(p.unitFoldersMade), noted)
    assert.deepEqual(await retireEngine(ctx), { kind: 'stopped' })
    assert.ok(!existsSync(p.unit) && !existsSync(p.unitLink))
    assert.equal(existsSync(join(homedir, '.config', 'systemd', 'user')), !noted)
  })
}
