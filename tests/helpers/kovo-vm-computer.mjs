// A computer with a fake QEMU and guest for the tests of Kovo's Linux VM: the real start code runs over a temp home.
import assert from 'node:assert/strict'
import {
  appendFileSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { startVm, vmPaths } from '../../packages/cli/src/runtime/linux-vm.mjs'

export const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
export const fail = (stderr, code = 1) => ({ code, stdout: '', stderr })
export const sleep = () => new Promise(resolve => setImmediate(resolve))

export function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-disk-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/**
 * A computer with a fake QEMU. A disk file starts with `qcow2`; what the guest on it did is kept in `guests`, by inode.
 * Like cloud-init, the guest provisions itself (packages, Kovo's ssh key) only for an instance id it has not seen.
 * `world.qemu`, `world.info`: what QEMU and `qemu-img info` answer instead, when set.
 * `world.serial`: what the start writes to its serial log.
 * `world.installs`: the packages can be installed; `world.boots`: the guest gets as far as its ssh server.
 * `world.sick`: what is dead in the VM that runs, `docker` or `ssh`, for `world.sickChecks` checks; a new start heals it when
 * `world.heals`. `world.obeys`: the guest shuts down when it is asked to; `world.qmp`: QEMU's own socket answers.
 * `world.events`: how the VM started and ended. `world.scans`: what the Kovo server says about its scans.
 * `world.answers`: who still gets an answer from a Docker that is not dead: the Kovo `server` in the VM, or the `socket` an earlier
 * command forwarded. `world.guestCompose`: the guest has compose.
 */
export function computer(t, home = tempHome(t)) {
  const p = vmPaths(home)
  const guests = new Map()
  const world = {
    boots: true,
    serial: '',
    installs: true,
    qemuImg: true,
    creates: 0,
    launches: 0,
    full: null,
    qemu: null,
    info: null,
    sick: null,
    sickChecks: Number.POSITIVE_INFINITY,
    heals: true,
    obeys: true,
    qmp: true,
    events: [],
    progress: [],
    scans: { kind: 'none' },
    answers: { server: false, socket: false },
    guestCompose: true,
  }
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
    if (world.info) return world.info
    const valid = readFileSync(args.at(-1), 'utf8').startsWith('qcow2')
    return valid ? ok('file format: qcow2') : fail('qemu-img: Image is not in qcow2 format')
  }
  const boot = args => {
    if (vm) return fail('Failed to get "write" lock')
    if (world.qemu) return world.qemu
    if (!readFileSync(p.disk, 'utf8').startsWith('qcow2'))
      return fail('qemu-system-x86_64: -drive file=disk.qcow2: Image is not in qcow2 format')
    world.launches++
    if (world.serial !== '') appendFileSync(p.serialLog, world.serial)
    world.events.push('start')
    if (world.heals) world.sick = null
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
  const shutDown = how => {
    world.events.push(how)
    if (world.obeys) vm = null
    return ok()
  }
  /** Is `part` dead at this check? */
  const isDead = part => world.sick === part && world.sickChecks-- > 0
  const ssh = args => {
    if (args[0] === '-V') return ok()
    if (args.includes('-O')) return fail('no master')
    if (isDead('ssh')) return fail('Connection timed out', 255)
    if (args.at(-1) === 'poweroff') return shutDown('poweroff')
    if (args.at(-1).startsWith('docker info') && isDead('docker'))
      return fail('Cannot connect to the Docker daemon')
    if (args.at(-1).includes('compose') && !world.guestCompose)
      return fail("docker: 'compose' is not a docker command")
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
    if (cmd === 'kill') {
      world.events.push('kill')
      vm = null
    }
    return ok()
  }
  const qmp = () => {
    const on = {}
    const say = msg => setImmediate(() => on.data?.(`${JSON.stringify(msg)}\n`))
    say({ QMP: {} })
    const write = text => {
      const { execute, id } = JSON.parse(text)
      if (execute === 'system_powerdown') shutDown('powerdown')
      say({ id, return: execute === 'query-status' ? { status: 'running' } : {} })
    }
    return { write, on: (event, cb) => (on[event] = cb), destroy: () => {} }
  }
  /** Docker's own socket, through a forward that still works. */
  const dockerPing = () => {
    const on = {}
    const status = world.sick === 'docker' ? '500 Internal Server Error' : '200 OK'
    const write = text => {
      assert.match(text, /^GET \/_ping HTTP\/1\.0\r\n/)
      setImmediate(() => on.data?.(Buffer.from(`HTTP/1.0 ${status}\r\n\r\nOK`)))
    }
    return { write, on: (event, cb) => (on[event] = cb), destroy: () => {} }
  }
  const connect = path => {
    if (path === p.dockerSocket) return vm && world.answers.socket ? dockerPing() : null
    return vm && world.qmp ? qmp() : null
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
      connectUnix: async path => connect(path) ?? Promise.reject(new Error('refused')),
      serveHttp: async routes => {
        seed = routes
        return { port: 1, close: async () => {} }
      },
      freeLoopbackPort: async () => 2222,
    },
    sleep,
    interruptedScans: async () => world.scans,
    serverReachesDocker: async () => vm !== null && world.answers.server && world.sick !== 'docker',
    beforeRestart: async () => () => {},
    log: () => {},
  }
  const artifacts = {
    ...{ kind: 'ready', arch: 'x86_64', baseImage: '/base.qcow2', firmware: '/fw' },
    qemu: { argv: ['qemu'], env: {} },
    qemuImg: { argv: ['qemu-img'], env: {} },
  }
  const start = () =>
    startVm(ctx, artifacts, {
      cpus: 2,
      memoryMb: 2048,
      diskGb: 64,
      onProgress: message => world.progress.push(message),
    })
  return {
    ...{ p, world, start, ctx, artifacts },
    powerOff: () => (vm = null),
    disk: () => readFileSync(p.disk, 'utf8'),
    record: () => JSON.parse(readFileSync(p.provisioned, 'utf8')),
    instance: () => JSON.parse(readFileSync(p.instance, 'utf8')),
    files: () => readdirSync(p.vm).sort(),
    kept: () => readdirSync(p.vm).filter(name => name.startsWith('disk.kept')),
  }
}

export async function started(pc) {
  const result = await pc.start()
  assert.equal(result.kind, 'running', result.reason)
}

export const VM_FILES = [
  'disk.qcow2',
  'id_ed25519',
  'id_ed25519.pub',
  'instance.json',
  'provisioned.json',
]

/** A provisioned VM with Kovo's data on its disk, switched off. */
export async function withData(t) {
  const pc = computer(t)
  await started(pc)
  pc.powerOff()
  writeFileSync(pc.p.disk, 'qcow2 with the database')
  return pc
}
