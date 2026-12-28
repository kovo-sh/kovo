// Kovo's sandbox disk holds Kovo's database, runs and test accounts. Small files beside it say what it is, and any of them
// can get lost (a full disk, a crash, a partial restore, a cleaning tool). Losing one never costs the disk: a disk is only
// created where there is none, and one that is there is started, or kept under another name that the message says.
// Hermetic: the real start code over a temp home, with a fake QEMU, guest, WSL and Colima.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { startVm, vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import * as macos from '../packages/cli/src/runtime/macos.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr, code = 1) => ({ code, stdout: '', stderr })
const sleep = () => new Promise(resolve => setImmediate(resolve))

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-disk-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

// ---- The Kovo VM on Linux

/**
 * A computer with a fake QEMU. A disk file starts with `qcow2`; what the guest on it did is kept in `guests`, by inode.
 * Like cloud-init, the guest provisions itself (packages, Kovo's ssh key) only for an instance id it has not seen.
 * `world.installs`: the packages can be installed; `world.boots`: the guest gets as far as its ssh server.
 */
function computer(t) {
  const home = tempHome(t)
  const p = vmPaths(home)
  const guests = new Map()
  const world = { boots: true, installs: true, qemuImg: true, creates: 0, launches: 0, full: null }
  let vm = null
  let seed = null
  let pid = 1000

  const createDisk = args => {
    world.creates++
    writeFileSync(args.at(-2), `qcow2 new ${world.creates}`)
    return ok()
  }
  const qemuImg = args => {
    if (!world.qemuImg) return fail('spawn ENOENT', 127)
    if (args[0] === 'create') return createDisk(args)
    if (args[0] !== 'info') return ok('qemu-img version 11')
    const valid = readFileSync(args.at(-1), 'utf8').startsWith('qcow2')
    return valid ? ok('file format: qcow2') : fail('qemu-img: Image is not in qcow2 format')
  }
  const boot = args => {
    if (vm) return fail('Failed to get "write" lock')
    world.launches++
    const guest = guests.get(statSync(p.disk).ino) ?? {}
    guests.set(statSync(p.disk).ino, guest)
    const id = JSON.parse(seed['/meta-data'])['instance-id']
    if (guest.id !== id) {
      const user = JSON.parse(seed['/user-data'].slice('#cloud-config\n'.length))
      Object.assign(guest, { id, key: user.write_files[0].content.trim() })
      guest.docker ||= world.installs
    }
    vm = { pid: ++pid, guest }
    writeFileSync(args[args.indexOf('-pidfile') + 1], `${vm.pid}\n`)
    return ok()
  }
  const ssh = args => {
    if (args[0] === '-V') return ok()
    if (args.includes('-O')) return fail('no master')
    const { guest } = vm
    const key = readFileSync(`${args[args.indexOf('-i') + 1]}.pub`, 'utf8').trim()
    if (!world.boots || guest.key !== key) return fail('Connection closed', 255)
    if (args.at(-1).startsWith('docker info') && !guest.docker)
      return fail('docker: not found', 127)
    return ok('kovo-chromium-userns: unrestricted\n')
  }
  const exec = async (cmd, args) => {
    await sleep()
    if (cmd === 'qemu-img') return qemuImg(args)
    if (cmd === 'qemu') return boot(args)
    if (cmd === 'ssh') return ssh(args)
    if (cmd === 'sh') writeFileSync(p.dockerSocket, '')
    if (cmd === 'kill') vm = null
    return ok()
  }
  const qmp = () => {
    const on = {}
    const say = msg => setImmediate(() => on.data?.(`${JSON.stringify(msg)}\n`))
    say({ QMP: {} })
    const write = text => {
      const { execute, id } = JSON.parse(text)
      if (execute === 'system_powerdown') vm = null
      say({ id, return: execute === 'query-status' ? { status: 'running' } : {} })
    }
    return { write, on: (event, cb) => (on[event] = cb), destroy: () => {} }
  }
  const ctx = {
    homedir: home,
    env: {},
    exec,
    fs: {
      ...fsp,
      open: async (path, flags) =>
        path === '/dev/kvm' ? { close: async () => {} } : fsp.open(path, flags),
      readFile: async (path, encoding) => {
        const proc = /^\/proc\/(\d+)\/cmdline$/.exec(path)
        if (!proc) return fsp.readFile(path, encoding)
        if (vm?.pid === Number(proc[1])) return `qemu\0file=${p.disk}\0`
        throw Object.assign(new Error('no such process'), { code: 'ENOENT' })
      },
      writeFile: async (path, data, options) => {
        if (!basename(path).startsWith(world.full)) return fsp.writeFile(path, data, options)
        // A full disk leaves the first bytes of the file.
        await fsp.writeFile(path, data.slice(0, 5), options)
        throw Object.assign(new Error('no space left on device'), { code: 'ENOSPC' })
      },
    },
    net: {
      connectUnix: async () => (vm ? qmp() : Promise.reject(new Error('refused'))),
      serveHttp: async routes => {
        seed = routes
        return { port: 1, close: async () => {} }
      },
      freeLoopbackPort: async () => 2222,
    },
    sleep,
    log: () => {},
  }
  const artifacts = {
    ...{ kind: 'ready', arch: 'x86_64', baseImage: '/base.qcow2', firmware: '/fw' },
    qemu: { argv: ['qemu'], env: {} },
    qemuImg: { argv: ['qemu-img'], env: {} },
  }
  const start = () =>
    startVm(ctx, artifacts, { cpus: 2, memoryMb: 2048, diskGb: 64, onProgress: () => {} })
  return {
    ...{ p, world, start },
    powerOff: () => (vm = null),
    disk: () => readFileSync(p.disk, 'utf8'),
    record: () => JSON.parse(readFileSync(p.provisioned, 'utf8')),
    instance: () => JSON.parse(readFileSync(p.instance, 'utf8')),
    files: () => readdirSync(p.vm).sort(),
    kept: () => readdirSync(p.vm).filter(name => name.startsWith('disk.kept')),
  }
}

async function started(pc) {
  const result = await pc.start()
  assert.equal(result.kind, 'running', result.reason)
}

const VM_FILES = ['disk.qcow2', 'id_ed25519', 'id_ed25519.pub', 'instance.json', 'provisioned.json']

/** A provisioned VM with Kovo's data on its disk, switched off. */
async function withData(t) {
  const pc = computer(t)
  await started(pc)
  pc.powerOff()
  writeFileSync(pc.p.disk, 'qcow2 with the database')
  return pc
}

test('no disk: one is created, and the record is there once Docker answers', async t => {
  const pc = computer(t)
  await started(pc)
  assert.equal(pc.world.creates, 1)
  assert.equal(pc.record().instanceId, pc.instance().instanceId)
  assert.deepEqual(pc.files(), VM_FILES, 'nothing half-made is left')
  await started(pc)
  pc.powerOff()
  await started(pc)
  assert.equal(pc.world.creates, 1)
  assert.equal(pc.world.launches, 2)
})

const LOST = {
  'the record is gone': ['provisioned'],
  'the instance file is gone': ['instance'],
  'every small file is gone': ['provisioned', 'instance', 'sshKey', 'sshPub', 'knownHosts'],
}
for (const [what, files] of Object.entries(LOST)) {
  test(`${what}: Kovo starts from the disk it has and writes the record again`, async t => {
    const pc = await withData(t)
    for (const file of files) rmSync(pc.p[file], { force: true })
    await started(pc)
    assert.equal(pc.disk(), 'qcow2 with the database')
    assert.equal(pc.world.creates, 1)
    assert.equal(pc.record().instanceId, pc.instance().instanceId)
    assert.deepEqual(pc.files(), VM_FILES)
  })
}

test('half a record, from a crash of an older Kovo, counts as no record', async t => {
  const pc = await withData(t)
  for (const file of [pc.p.provisioned, pc.p.instance]) {
    writeFileSync(file, readFileSync(file, 'utf8').slice(0, 9))
    await started(pc)
    pc.powerOff()
    assert.equal(pc.disk(), 'qcow2 with the database')
    assert.equal(pc.record().instanceId, pc.instance().instanceId)
  }
})

test('the record is lost while the VM runs: the disk stays', async t => {
  const pc = computer(t)
  await started(pc)
  writeFileSync(pc.p.disk, 'qcow2 with the database')
  rmSync(pc.p.provisioned)
  await started(pc)
  assert.equal(pc.disk(), 'qcow2 with the database')
  assert.ok(existsSync(pc.p.provisioned))
})

test('a first start cut short while it installs Docker goes on with the same disk', async t => {
  const pc = computer(t)
  pc.world.installs = false
  const cut = await pc.start()
  assert.match(cut.reason, /Docker in the Kovo VM did not come up/)
  assert.ok(!existsSync(pc.p.provisioned))
  const { ino } = statSync(pc.p.disk)
  pc.world.installs = true
  await started(pc)
  assert.equal(statSync(pc.p.disk).ino, ino)
  assert.equal(pc.world.creates, 1)
  assert.ok(existsSync(pc.p.provisioned))
})

test('a full disk at the last step leaves no half record, and the next start goes on', async t => {
  const pc = computer(t)
  pc.world.full = 'provisioned.json'
  assert.match((await pc.start()).reason, /no space left/)
  assert.ok(!pc.files().some(name => name.startsWith('provisioned.json')), pc.files().join())
  pc.world.full = null
  await started(pc)
  assert.equal(pc.world.creates, 1)
})

test('a new VM that never answers keeps its one empty disk, however often it is tried', async t => {
  const pc = computer(t)
  pc.world.boots = false
  for (let i = 0; i < 3; i++) assert.match((await pc.start()).reason, /did not accept Kovo's ssh/)
  assert.deepEqual([pc.world.creates, pc.kept().length], [1, 0])
  pc.world.boots = true
  await started(pc)
})

const UNKNOWN = {
  'is not a VM disk': pc => writeFileSync(pc.p.disk, 'something else'),
  'does not let Kovo in': pc => (pc.world.boots = false),
}
for (const [what, damage] of Object.entries(UNKNOWN)) {
  test(`a disk without a record that ${what} is kept under a new name, and the message says where`, async t => {
    const pc = await withData(t)
    rmSync(pc.p.provisioned)
    damage(pc)
    const before = pc.disk()
    const told = await pc.start()
    assert.equal(told.kind, 'failed')
    const [kept] = pc.kept()
    assert.ok(told.reason.slice(0, 400).includes(join(pc.p.vm, kept)), told.reason)
    assert.equal(readFileSync(join(pc.p.vm, kept), 'utf8'), before)
    assert.equal(pc.world.creates, 1, 'the user is told before a new disk is made')

    pc.world.boots = true
    await started(pc)
    assert.equal(pc.world.creates, 2)
    assert.equal(readFileSync(join(pc.p.vm, kept), 'utf8'), before)
  })
}

test('a disk that cannot be checked because qemu-img does not run stays where it is', async t => {
  const pc = await withData(t)
  rmSync(pc.p.provisioned)
  pc.world.qemuImg = false
  const told = await pc.start()
  assert.match(told.reason, /qemu-img does not run/)
  assert.equal(pc.disk(), 'qcow2 with the database')
  pc.world.qemuImg = true
  await started(pc)
  assert.equal(pc.disk(), 'qcow2 with the database')
})

test('a disk linked from a drive that is not connected is not replaced', async t => {
  const pc = computer(t)
  mkdirSync(pc.p.vm, { recursive: true })
  const drive = join(dirname(pc.p.vm), 'drive.qcow2')
  symlinkSync(drive, pc.p.disk)
  const told = await pc.start()
  assert.match(told.reason, /disk\.qcow2 is already there/)
  assert.ok(!existsSync(drive))
  assert.equal(pc.world.launches, 0)
})

test('two starts at the same time make one disk and one VM', async t => {
  const pc = computer(t)
  await Promise.all([started(pc), started(pc)])
  assert.deepEqual([pc.world.creates, pc.world.launches], [1, 1])
})

// ---- Kovo's WSL distro on Windows

/** Windows with WSL on, where the registry does not list the kovo distro. `adopts`: WSL accepts a disk that is there. */
function windowsPc(t, { disk, adopts = true, provisioned = true }) {
  const home = tempHome(t)
  const file = join(home, '.kovo', 'wsl', 'ext4.vhdx')
  if (disk) {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, 'the database')
  }
  const digest = windows.PINS.alpineRootfs.x64.sha256
  t.after(() => (windows.PINS.alpineRootfs.x64.sha256 = digest))
  windows.PINS.alpineRootfs.x64.sha256 = createHash('sha256').update('rootfs').digest('hex')
  const did = []
  const exec = async (cmd, args) => {
    if (cmd === 'docker') return fail('no Docker Desktop')
    if (cmd === 'powershell')
      return ok('KOVO_BUILD=22631\r\nKOVO_FEATURE=VirtualMachinePlatform\r\n')
    if (cmd !== 'wsl') return ok()
    if (args[0] === '--list') return ok('Ubuntu\r\n')
    if (args[0].startsWith('--import')) did.push(args[0])
    if (args[0] === '--import-in-place' && !adopts) return fail('Error code: E_FAIL')
    if (args.includes('grep')) return provisioned ? ok() : fail('')
    if (args.at(-1) === '-s') did.push('provision')
    return ok('KOVO_PROVISIONED\n')
  }
  const ctx = {
    ...{ exec, fs: fsp, homedir: () => home, log: () => {}, interactive: false, arch: 'x64' },
    ...{ notice: () => {}, sleep, fetch: async () => new Response('rootfs') },
  }
  return { ctx, file, did }
}

test('Windows: a new distro is imported only when there is no disk of an earlier one', async t => {
  const fresh = windowsPc(t, { disk: false })
  assert.equal((await windows.install(fresh.ctx)).kind, 'ready')
  assert.deepEqual(fresh.did, ['--import', 'provision'])

  const left = windowsPc(t, { disk: true })
  assert.equal((await windows.install(left.ctx)).kind, 'ready')
  assert.deepEqual(left.did, ['--import-in-place'])
  assert.equal(readFileSync(left.file, 'utf8'), 'the database')

  const cut = windowsPc(t, { disk: true, provisioned: false })
  assert.equal((await windows.install(cut.ctx)).kind, 'ready')
  assert.deepEqual(cut.did, ['--import-in-place', 'provision'])
})

test('Windows: a disk WSL does not accept stays, and the message says where and never to uninstall', async t => {
  const pc = windowsPc(t, { disk: true, adopts: false })
  const told = await windows.install(pc.ctx)
  assert.equal(told.kind, 'blocked')
  assert.ok(told.reason.includes(pc.file), told.reason)
  assert.doesNotMatch(JSON.stringify(told), /uninstall/)
  assert.deepEqual(pc.did, ['--import-in-place'])
  assert.equal(readFileSync(pc.file, 'utf8'), 'the database')
})

// ---- Kovo's Colima VM on macOS

const MIB = 1024 * 1024
/** The start of a raw data disk: a partition at 1 MiB that holds `bytes` where ext4 keeps its magic number. */
function rawDisk(bytes) {
  const disk = Buffer.alloc(2 * MIB)
  disk.set(bytes, MIB + 1024 + 56)
  return disk
}
const EXT4 = [0x53, 0xef]

/** A Mac with Kovo's stopped Colima VM. `formats()`: Colima's own rule for running mkfs on the data disk. */
function mac(t, { disk, record }) {
  const home = tempHome(t)
  const started = []
  const ctx = {
    ...{ fs: fsp, homedir: () => home, env: {}, log: () => {}, interactive: false },
    exec: async (cmd, args) => {
      if (cmd !== paths.colima) return fail('Cannot connect')
      if (args[0] === 'start') started.push(formats())
      return ok()
    },
  }
  const paths = macos.macPaths(ctx)
  const put = (file, data) => {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, data)
  }
  const formats = () => {
    if (!existsSync(paths.colimaRecord)) return true
    return JSON.parse(readFileSync(paths.colimaRecord, 'utf8')).disk_formatted !== true
  }
  put(paths.colima, '')
  if (disk) put(paths.dataDisk, disk)
  if (record !== undefined) put(paths.colimaRecord, record)
  return { ctx, paths, started }
}

test('macOS: Colima is told that a disk with data is formatted when its own note of that is lost', async t => {
  for (const record of [
    undefined,
    '{"disk_for',
    '{"disk_formatted":false,"ramalama_provisioned":true}',
  ]) {
    const pc = mac(t, { disk: rawDisk(EXT4), record })
    await macos.ensureRunning(pc.ctx)
    assert.deepEqual(pc.started, [false], `record: ${record}`)
    const noted = JSON.parse(readFileSync(pc.paths.colimaRecord, 'utf8'))
    assert.equal(noted.disk_runtime, 'docker')
    assert.equal(noted.ramalama_provisioned, record?.includes('ramalama') ? true : undefined)
  }
})

test('macOS: a first start cut short before the disk was formatted, or made, goes on', async t => {
  for (const disk of [rawDisk([]), null]) {
    const pc = mac(t, { disk })
    await macos.ensureRunning(pc.ctx)
    assert.deepEqual(pc.started, [true])
  }
})

test('macOS: a disk Kovo cannot make sense of is not started without its note, and is named', async t => {
  const disk = rawDisk([1, 2])
  const pc = mac(t, { disk })
  const told = await macos.ensureRunning(pc.ctx)
  assert.equal(told.kind, 'blocked')
  assert.ok(told.reason.includes(pc.paths.dataDisk), told.reason)
  assert.deepEqual(pc.started, [])
  assert.ok(readFileSync(pc.paths.dataDisk).equals(disk))

  const noted = mac(t, { disk, record: '{"disk_formatted":true}' })
  await macos.ensureRunning(noted.ctx)
  assert.deepEqual(noted.started, [false], 'with the note Colima only mounts it')
})

// ---- What `kovo status` says

test('status says that setup installs a missing VM again, and starts a stopped one', async t => {
  const h = harness(t)
  await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  h.setup.checkHealth = async () => ({ ok: false, status: 0 })
  const says = async vm => {
    h.setup.vmState = async () => vm
    return (await h.cli(['status', '--json'])).data.message
  }
  assert.match(await says('absent'), /The Kovo VM is no longer there; setup installs it again\.$/)
  assert.match(await says('stopped'), /The Kovo VM is stopped; setup starts it\.$/)
})
