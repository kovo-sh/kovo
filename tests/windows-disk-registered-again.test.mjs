// Windows can lose its list of WSL distros (a WSL reset or reinstall, a restored user profile) while the disk of Kovo's
// distro is still in Kovo's folder. `kovo setup --json` then registers that disk in place and goes on from it: no import, no
// lost answers, and the file itself is never moved, overwritten or deleted.
// Hermetic: the real CLI, the real look at what is left and the real Windows install over a temp home; WSL, the registry,
// PowerShell and the rootfs download are fakes.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  existsSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = '') => ({ code: 1, stdout: '', stderr })

/** The computer's processes. `did` records what changes WSL's list of distros or asks for administrator rights. */
function processes(world, disk) {
  const wsl = args => {
    if (args[0] === '--list') return ok(world.listed ? 'Ubuntu\r\nkovo\r\n' : 'Ubuntu\r\n')
    if (args[0] === '--import') {
      world.did.push('import')
      writeFileSync(disk, 'a new, empty disk')
      world.listed = true
      return ok()
    }
    if (args[0] === '--import-in-place') {
      world.did.push(['register', ...args.slice(1)].join(' '))
      if (!world.registers) return fail('Error code: Wsl/Service/RegisterDistro/E_FAIL')
      world.listed = true
      return ok()
    }
    if (args[0] !== '-d') return ok()
    if (!world.listed) return fail('There is no distribution with the supplied name.')
    if (args.at(-1).includes('kovo-dockerd-up')) {
      if (!world.boots) return fail('The virtual machine could not be started.')
      world.engine = true
    }
    return ok('KOVO_PROVISIONED\n')
  }
  return async (cmd, args) => {
    const line = args.join(' ')
    if (cmd === 'docker') return fail('no Docker Desktop')
    if (cmd === 'wsl') return wsl(args)
    if (cmd !== 'powershell') return ok()
    if (line.includes('KOVO_DISTRO=')) {
      if (!world.registry) return fail('Access is denied.')
      return ok(`KOVO_DISTRO=${world.listed ? 'registered' : 'none'}\r\nKOVO_DOCKER=none\r\n`)
    }
    if (line.includes('Win32_OptionalFeature'))
      return ok(
        `KOVO_BUILD=22631\r\n${world.wslOn ? 'KOVO_FEATURE=VirtualMachinePlatform\r\n' : ''}`,
      )
    if (line.includes('elevate.ps1')) {
      world.did.push('elevate')
      return ok('KOVO_ELEVATED_EXIT=3010\n')
    }
    return ok()
  }
}

/** A setup that finished in Kovo's WSL distro, with data on its disk; then Windows forgets the distro. */
async function forgotten(t) {
  const h = harness(t, 'win32')
  const rootfs = windows.PINS.alpineRootfs
  for (const pin of Object.values(rootfs)) {
    const { sha256 } = pin
    t.after(() => (pin.sha256 = sha256))
    pin.sha256 = createHash('sha256').update('rootfs').digest('hex')
  }
  t.mock.method(globalThis, 'fetch', async () => new Response('rootfs'))
  const disk = join(h.home, 'wsl', 'ext4.vhdx')
  const world = {
    ...{ listed: false, registers: true, boots: true, registry: true, wslOn: true, engine: false },
    did: [],
  }
  const runner = processes(world, disk)
  Object.assign(h.setup, {
    runtime: ctx => runtimeFor(ctx, false),
    checkHealth: async () => (world.engine ? { ok: true, status: 200 } : { ok: false, status: 0 }),
  })
  const run = (...args) => h.cli(['setup', '--json', ...args], { runner })
  const first = await run('--skip-model-key', '--app-current')
  assert.equal(first.data.complete, true, first.stdout)
  assert.deepEqual(world.did, ['import'])

  writeFileSync(disk, 'the database')
  const { ino, mtimeMs } = statSync(disk)
  const untouched = (file = disk) => {
    assert.equal(readFileSync(file, 'utf8'), 'the database')
    assert.deepEqual([statSync(file).ino, statSync(file).mtimeMs], [ino, mtimeMs])
  }
  Object.assign(world, { listed: false, engine: false, did: [] })
  h.calls.length = 0
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  return { ...h, disk, world, run, state, untouched }
}

const registered = pc => `register kovo ${pc.disk}`

test('a distro Windows no longer lists is registered again from its disk, and every answer is kept', async t => {
  const pc = await forgotten(t)
  const before = pc.state()
  const out = await pc.run()
  assert.equal(out.data.complete, true, out.stdout)
  assert.deepEqual(pc.world.did, [registered(pc)], 'no import')
  pc.untouched()
  assert.deepEqual(readdirSync(join(pc.home, 'wsl')), ['ext4.vhdx'])
  assert.match(out.data.message, /Kovo found its earlier data and is starting from it/)
  assert.doesNotMatch(out.data.message, /new, empty sandbox/)
  const after = pc.state()
  assert.deepEqual(after.app, before.app)
  for (const step of ['runtime', 'start', 'model_key', 'app', 'lab_boot'])
    assert.deepEqual(after.steps[step], before.steps[step], step)
  assert.ok(!pc.calls.includes('app') && !pc.calls.includes('model_key'))

  const again = await pc.run()
  assert.equal(again.data.complete, true)
  assert.doesNotMatch(again.data.message, /earlier data/, 'said once')
  assert.equal(pc.world.did.length, 1)
})

test('a disk WSL does not register stays where it is, the message names it, and a later call can still use it', async t => {
  const pc = await forgotten(t)
  const before = pc.state()
  pc.world.registers = false
  for (const out of [await pc.run(), await pc.run()]) {
    assert.equal(out.envelope.status, 'env_missing', out.stdout)
    assert.ok(out.data.message.includes(pc.disk), out.data.message)
    assert.match(out.data.message, /RegisterDistro\/E_FAIL/)
    pc.untouched()
  }
  assert.deepEqual(pc.world.did, [registered(pc), registered(pc)], 'never an import')
  assert.deepEqual(pc.state(), before)

  pc.world.registers = true
  assert.equal((await pc.run()).data.complete, true)
  pc.untouched()
})

test('a registered distro that does not start stops setup with the place of its disk, and nothing is imported', async t => {
  const pc = await forgotten(t)
  pc.world.boots = false
  const out = await pc.run()
  assert.equal(out.envelope.status, 'env_missing', out.stdout)
  assert.ok(out.data.message.includes(pc.disk), out.data.message)
  assert.doesNotMatch(out.stdout, /uninstall/)

  // Windows lists it now. The last resort says what it costs.
  const again = await pc.run()
  assert.match(again.data.message, /kovo uninstall.* deletes Kovo's data/)
  assert.ok(again.data.message.includes(pc.disk), again.data.message)
  assert.deepEqual(pc.world.did, [registered(pc)])
  pc.untouched()

  pc.world.boots = true
  assert.equal((await pc.run()).data.complete, true)
  pc.untouched()
})

test('with WSL itself gone, setup asks for the restart it needs and then starts from the disk', async t => {
  const pc = await forgotten(t)
  pc.world.wslOn = false
  const asked = await pc.run()
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  assert.match(asked.data.message, /needs a restart before Kovo can start from that disk/)
  assert.deepEqual(pc.world.did, ['elevate'])
  pc.untouched()

  pc.world.wslOn = true
  pc.win.length = 0
  const out = await pc.run()
  assert.equal(out.data.complete, true, out.stdout)
  assert.deepEqual(pc.world.did, ['elevate', registered(pc)])
  assert.ok(pc.win.includes('unregister_task'), 'setup no longer opens at every sign-in')
  pc.untouched()
})

test('without the disk, setup installs a new sandbox as before and says what is lost', async t => {
  const pc = await forgotten(t)
  rmSync(pc.disk)
  const out = await pc.run()
  assert.equal(out.data.complete, true, out.stdout)
  assert.deepEqual(pc.world.did, ['import'])
  assert.match(out.data.message, /so setup installs a new, empty sandbox/)
  assert.doesNotMatch(out.data.message, /found its earlier data/)
})

test('a disk on a drive that is not connected, or a registry that cannot be read, changes nothing', async t => {
  const away = await forgotten(t)
  const before = away.state()
  const [folder, drive] = [join(away.home, 'wsl'), join(away.home, 'drive')]
  renameSync(folder, `${drive}-unplugged`)
  symlinkSync(drive, folder)
  const out = await away.run()
  assert.equal(out.envelope.status, 'env_missing', out.stdout)
  assert.match(out.data.message, /drive that is not connected/)
  assert.deepEqual(away.world.did, [])
  assert.deepEqual(away.state(), before)

  renameSync(`${drive}-unplugged`, drive)
  assert.equal((await away.run()).data.complete, true, 'the drive is connected again')
  assert.deepEqual(away.world.did, [registered(away)])
  away.untouched()

  const unread = await forgotten(t)
  unread.world.registry = false
  const told = await unread.run()
  assert.match(told.data.message, /could not check whether its WSL distro/)
  assert.deepEqual(unread.world.did, [])
  unread.untouched()
})

test('the install itself makes no new distro behind a link that leads nowhere', async t => {
  const pc = await forgotten(t)
  // `--reset` forgets that a sandbox was ever there, so only the install can notice.
  rmSync(pc.stateFile)
  rmSync(join(pc.home, 'wsl'), { recursive: true })
  symlinkSync(join(pc.home, 'not-connected'), join(pc.home, 'wsl'))
  const out = await pc.run()
  assert.equal(out.envelope.status, 'env_missing', out.stdout)
  assert.match(out.data.message, /drive that is not connected/)
  assert.deepEqual(pc.world.did, [])
  assert.ok(!existsSync(join(pc.home, 'not-connected')))
})
