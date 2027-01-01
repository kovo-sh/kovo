// Computers where Kovo was set up in its own machine: its VM on Linux and on a Mac, and its WSL distro on Windows. The real CLI and
// the real runtimes over temp homes. Every command is a fake: no VM, Colima, WSL, Docker, systemd or network. Kovo's VM on Linux is
// a small Node process that answers on QEMU's socket.
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { arch, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { stopAllJobs } from '../../packages/cli/src/background-job.mjs'
import { runCli } from '../../packages/cli/src/cli.mjs'
import { linuxPaths } from '../../packages/cli/src/runtime/linux.mjs'
import { vmPaths } from '../../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../../packages/cli/src/runtime/macos-host.mjs'
import { VM_MANIFESTS } from '../../packages/cli/src/runtime/vm-manifests.mjs'
import { initialSetupState, saveSetupState } from '../../packages/cli/src/setup-state.mjs'
import { materializeStack } from '../../packages/cli/src/stack.mjs'
import { looksAtDrives, NO_DRIVES } from './closed-distro.ts'
import { startForTest, UNTIL_THE_TEST_ENDS } from './spawn-async.ts'

export const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
export const failed = (stderr = '', code = 1) => ({ code, stdout: '', stderr })
export const LAB = 'kovo-lab-shop-1a2b3c4d'
export const PROJECT = 'com.docker.compose.project'
const { version } = JSON.parse(
  readFileSync(new URL('../../packages/cli/package.json', import.meta.url), 'utf8'),
)
const RELEASE_LABELS = JSON.stringify({ 'org.opencontainers.image.version': `v${version}` })
export function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/**
 * The Docker in Kovo's machine. `world.containers`: what runs, by name, with its labels; `world.did`: what happened, in order.
 * `world.engine`: false while the machine is on and this Docker is off in it. A start of the machine starts it on Linux and on a Mac; on
 * Windows only Kovo's launcher does.
 * @returns {(args: string[]) => object}
 */
export const dockerIn = world => args => {
  const drop = (project, what) => {
    let some = false
    for (const [name, labels] of world.containers)
      if (labels[PROJECT] === project) some = world.containers.delete(name) || some
    if (some) world.did.push(what)
  }
  const { containers } = world
  if (world.broken || world.engine === false) return failed('Cannot connect to the Docker daemon')
  if (args[0] === 'info') return ok('29.0.0\n')
  if (args[0] === 'version')
    return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.47' } }))
  if (args.includes('{{json .Config.Labels}}')) return ok(RELEASE_LABELS)
  if (args[0] === 'compose') {
    if (args.includes('version')) return ok('2.30.0')
    if (args.includes('-q')) return ok('kovo-kovo-1\n')
    if (args.includes('down')) drop('kovo', 'Kovo stopped')
    if (args.includes('stop')) drop(args[args.indexOf('-p') + 1], 'the lab stopped')
    if (args.includes('up')) {
      containers.set('kovo-kovo-1', { [PROJECT]: 'kovo' })
      world.did.push('Kovo started')
    }
    return ok()
  }
  if (args[0] !== 'ps' || args.includes('--no-trunc')) return ok()
  if (world.silent) return failed('Cannot connect to the Docker daemon')
  const filters = args.flatMap((arg, i) => (arg === '--filter' ? [args[i + 1]] : []))
  const shown = [...containers].filter(([, labels]) =>
    filters.every(filter => {
      const [kind, key, value] = filter.split('=')
      return kind === 'label' && key in labels && (value === undefined || labels[key] === value)
    }),
  )
  const format = args.includes('--format') ? args[args.indexOf('--format') + 1] : null
  const label = /^\{\{\.Label "(.*)"\}\}$/.exec(format ?? '')?.[1]
  const rows = shown.map(([name, labels]) => {
    if (label !== undefined) return labels[label]
    const all = Object.entries(labels).map(pair => pair.join('='))
    return format === null
      ? name
      : format.replace('{{.Names}}', name).replace('{{.Labels}}', all.join(','))
  })
  return ok(rows.map(row => `${row}\n`).join(''))
}

/** The real background jobs of this home end: each can start the next one, and would write here after the test. */
function endJobs(home) {
  const isAlive = pid => {
    try {
      return process.kill(pid, 0)
    } catch {
      return false
    }
  }
  // A stand-in for a job can have the process of the test itself.
  const kill = pid => Math.abs(pid) === process.pid || process.kill(pid, 'SIGKILL')
  while (stopAllJobs(home, { kill, isAlive }, 'by the test').length > 0);
}

/**
 * A computer where Kovo was set up in its own sandbox, and runs with a lab. `system(world, homedir)` answers its programs.
 * `world.looks`: false while the look whether that Docker runs, inside the WSL distro, fails.
 * `world.lists`: what WSL answers instead of the list of the distros that run.
 * `world.healthy`: Kovo's server answers every request as a healthy one answers the look at its health.
 * `world.noWsl`: WSL was removed from Windows, which still has the distro in its registry; its `wsl` only says how to install WSL.
 * `world.setup`: setup's ports that a test replaces.
 */
export function computer(t, platform, system) {
  t.mock.method(globalThis, 'fetch', async url => assert.fail(`no download expected: ${url}`))
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-down-'))
  const home = join(homedir, '.kovo')
  t.after(() => {
    endJobs(home)
    rmSync(homedir, { recursive: true, force: true, maxRetries: 5 })
  })
  mkdirSync(home)
  materializeStack(home, { now: Date.now })
  const state = initialSetupState(0)
  const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: {} }
  const steps = { ...state.steps, preflight: done, runtime: done, start: done }
  saveSetupState(home, { ...state, steps, runtime: { setting: 'vm', engine: 'vm' } })
  const world = {
    ...{ on: true, engine: true, stops: true, silent: false, did: [], calls: [] },
    containers: new Map([
      ['kovo-kovo-1', { [PROJECT]: 'kovo' }],
      [`${LAB}-web-1`, { [PROJECT]: LAB }],
    ]),
  }
  const answer = system(world, homedir)
  world.runner = async (cmd, argv, options) => {
    await world.settled?.()
    world.calls.push([cmd, ...argv].join(' '))
    if (cmd === 'docker' && world.system) return dockerIn(world.system)(argv)
    return answer(cmd, argv, options)
  }
  const cliIn = async (env, ...args) => {
    let [stdout, stderr] = ['', '']
    const code = await runCli(args, {
      env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1', ...env },
      ...{ homedir, cwd: homedir, platform },
      sleep: () => world.ending?.() ?? delay(5),
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request: async () => {
        if (world.healthy) return { status: 200, text: '{"status":"ok"}' }
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
      runner: world.runner,
      stdout: text => (stdout += text),
      stderr: text => (stderr += text),
      setup: world.setup,
    })
    await world.settled?.()
    const envelope = args.includes('--json') ? JSON.parse(stdout) : null
    return { code, said: stdout + stderr, envelope }
  }
  return { homedir, home, platform, world, cli: (...args) => cliIn({}, ...args), cliIn }
}

/**
 * What QEMU does for Kovo here: it answers on its socket, and ends when the guest is told to power off, unless `$2` is there; before it
 * answers that, a file beside the socket says that it ends. The ports of
 * this computer that it holds are in a file beside the socket, and as QEMU does it, it also says so when it gave one back. A port that
 * another program holds has a file there too (`world.takePort`). `info usernet` lists its own, as QEMU prints them.
 */
const FAKE_QEMU = `${UNTIL_THE_TEST_ENDS}
const [, socket, stays] = process.argv
const { existsSync, rmSync, writeFileSync } = require('node:fs')
rmSync(socket, { force: true })
const ports = new Map()
const monitor = line => {
  if (line === 'info usernet')
    return 'Hub -1 (net0):\\r\\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\\r\\n' +
      [...ports].map(([from, to]) =>
        '  TCP[HOST_FORWARD]  12       127.0.0.1 ' + from + '       10.0.2.15 ' + to + '     0     0\\r\\n').join('')
  const [command, , rule] = line.split(' ')
  const port = Number(rule?.split(':')[2]?.replace('-', ''))
  const isTaken = existsSync(socket + '.taken-' + port)
  const had = command === 'hostfwd_remove' ? ports.delete(port) : ports.has(port) || isTaken
  if (command === 'hostfwd_add' && !had) ports.set(port, Number(rule.split(':').at(-1)))
  writeFileSync(socket + '.ports', JSON.stringify([...ports.keys()]))
  if (command === 'hostfwd_remove') return 'host forwarding rule for ' + rule + (had ? ' removed' : ' not found') + '\\r\\n'
  return had ? "could not set up host forwarding rule '" + rule + "'\\r\\n" : ''
}
require('node:net').createServer(client => {
  const say = message => client.write(JSON.stringify(message) + '\\n')
  client.on('error', () => {})
  say({ QMP: {} })
  let text = ''
  client.on('data', chunk => {
    const lines = (text += chunk).split('\\n')
    text = lines.pop()
    for (const { execute, id, arguments: asked } of lines.map(line => JSON.parse(line))) {
      const ends = execute === 'system_powerdown' && !existsSync(stays)
      if (ends) writeFileSync(socket + '.ends', '')
      say({ id, return: execute === 'query-status' ? { status: 'running' } : execute === 'human-monitor-command' ? monitor(asked['command-line']) : {} })
      if (ends) client.end(() => process.exit())
    }
  })
}).listen(socket)`

function linux(t) {
  // The pinned programs are stand-ins that name the hash Kovo expects.
  const { createHash } = crypto
  crypto.createHash = (name, ...rest) => {
    const hash = createHash(name, ...rest)
    let text = ''
    const { update, digest } = hash
    hash.update = (data, ...more) => {
      text += data
      return update.call(hash, data, ...more)
    }
    hash.digest = (...as) => /^pinned (\w+)$/.exec(text)?.[1] ?? digest.call(hash, ...as)
    return hash
  }
  syncBuiltinESMExports()
  t.after(() => {
    crypto.createHash = createHash
    syncBuiltinESMExports()
  })
  const pc = computer(t, 'linux', (world, homedir) => {
    const [p, vm, docker] = [linuxPaths(homedir, {}), vmPaths(homedir), dockerIn(world)]
    const stays = join(homedir, 'stays')
    const manifest = VM_MANIFESTS[arch() === 'arm64' ? 'aarch64' : 'x86_64']
    const root = join(homedir, '.kovo', 'vm', 'qemu', manifest.qemuVersion)
    for (const { path, sha256 } of manifest.executables) put(join(root, path), `pinned ${sha256}`)
    const digest = crypto
      .createHash('sha256')
      .update(JSON.stringify({ arch: manifest.arch, apks: manifest.apks }))
      .digest('hex')
    put(join(root, '.kovo-vm-artifacts.json'), JSON.stringify({ manifestDigest: digest }))
    put(
      join(homedir, '.kovo', 'vm', 'images', manifest.image.file),
      `pinned ${manifest.image.sha256}`,
    )
    put(vm.disk, 'qcow2 with the database')
    put(vm.instance, JSON.stringify({ instanceId: 'kovo-1' }))
    put(vm.provisioned, JSON.stringify({ instanceId: 'kovo-1' }))
    for (const file of [p.docker, p.compose, p.buildx, vm.sshKey, vm.sshPub]) put(file, 'x')
    mkdirSync(vm.run, { recursive: true })
    let qemu = null
    let ended = Promise.resolve()
    const ends = `${vm.qmpSocket}.ends`
    // Kovo sees that the process has ended, and removes its pidfile, before this process gets the `exit` event.
    world.settled = async () => {
      if (!existsSync(vm.pidfile)) await ended
    }
    // Kovo counts its sleeps while it waits for that end. On a busy computer the process can need longer than all of them.
    world.ending = () => (existsSync(ends) ? ended : undefined)
    const start = () => {
      rmSync(ends, { force: true })
      const args = ['-e', FAKE_QEMU, vm.qmpSocket, stays, vm.disk]
      const { child } = startForTest(t, process.execPath, args, {
        ...{ cwd: tmpdir(), env: process.env, stdin: 'pipe' },
      })
      qemu = child
      ended = new Promise(resolve => {
        child.once('exit', () => {
          world.on = false
          world.did.push('the machine stopped')
          resolve()
        })
      })
      writeFileSync(vm.pidfile, `${child.pid}\n`)
      Object.assign(world, { on: true, engine: true })
    }
    writeFileSync(vm.runState, JSON.stringify({ sshPort: 2222, accel: 'kvm', forwards: [] }))
    writeFileSync(vm.dockerSocket, '')
    start()
    world.ready = async () => {
      while (!existsSync(vm.qmpSocket)) await delay(5, undefined, { signal: t.signal })
    }
    /** The ports of this computer that the VM holds. */
    const portsFile = `${vm.qmpSocket}.ports`
    world.ports = () =>
      world.on && existsSync(portsFile) ? JSON.parse(readFileSync(portsFile, 'utf8')) : []
    /** From now on another program of this computer has the port. */
    world.takePort = port => put(`${vm.qmpSocket}.taken-${port}`)
    world.freePort = port => rmSync(`${vm.qmpSocket}.taken-${port}`)
    Object.defineProperty(world, 'stops', {
      set: value => (value === true ? rmSync(stays, { force: true }) : put(stays)),
    })
    return async (cmd, args) => {
      if (args.includes(p.docker)) {
        const at = args.indexOf(p.docker)
        if (args[at + 1] === '--version') return ok('Docker version 29.0.0\n')
        if (args.includes('buildx')) return ok('v1\n')
        if (args[at + 1] === 'compose' && args.includes('version')) return ok('2.30.0\n')
        return world.on ? docker(args.slice(at + 1)) : failed('Cannot connect')
      }
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd.includes('ld-musl')) {
        if (args.some(arg => arg.endsWith('/qemu-img'))) return ok('file format: qcow2')
        world.did.push('the machine started')
        start()
        await world.ready()
        return ok()
      }
      if (cmd === 'ssh') return args.includes('-O') ? failed('no master') : sshAnswer(args.at(-1))
      if (cmd === 'sh' && args.includes('-L')) {
        writeFileSync(vm.dockerSocket, '')
        return ok()
      }
      // A process that not even SIGKILL ends hangs in the kernel.
      if (cmd === 'kill') {
        if (!existsSync(stays)) {
          put(ends)
          qemu.kill('SIGKILL')
        }
        return ok()
      }
      return failed('not here', 127)
    }
  })
  return pc
}

const sshAnswer = command =>
  ok(command.startsWith('date ') ? '1798000000\nno\n' : 'kovo-chromium-userns: unrestricted\n')

function mac(t) {
  return computer(t, 'darwin', (world, homedir) => {
    const p = macPaths({ homedir: () => homedir, env: {} })
    for (const file of [p.colima, p.limactl, p.docker, p.compose, p.buildx, p.kovoSocket]) put(file)
    put(join(p.colimaProfileDir, 'colima.yaml'))
    put(p.colimaRecord, '{"disk_formatted":true}')
    put(p.dataDisk, 'the database')
    const docker = dockerIn(world)
    return (cmd, args) => {
      if (cmd === 'sw_vers') return ok('15.1\n')
      if (cmd === 'sysctl') return ok('1\n')
      if (cmd === 'ps')
        return ok(
          `ps\n${world.on ? 'limactl hostagent --pidfile /_lima/colima-kovo/ha.pid\n' : ''}`,
        )
      const at = args.indexOf(p.docker)
      if (at >= 0) {
        if (args.includes('buildx')) return ok('v1\n')
        const words = args.slice(at + 1)
        if (words[0] === '--host') words.splice(0, 2)
        return world.on ? docker(words) : failed('no engine')
      }
      if (cmd !== p.colima) return failed('not found')
      assert.equal(args[args.indexOf('--profile') + 1], 'kovo', 'only its own profile')
      if (args[0] === 'start') {
        world.did.push('the machine started')
        // Colima leaves a machine that is on as it is.
        if (!world.on) world.engine = true
        world.on = true
        put(p.kovoSocket)
      }
      if (args[0] === 'stop') {
        if (world.stops !== true) return failed('level=fatal msg="VM is busy"')
        world.did.push('the machine stopped')
        world.on = false
        rmSync(p.kovoSocket, { force: true })
      }
      if (args[0] === 'status') return world.on && !world.noColima ? ok() : failed('not running')
      return ok('kovo-chromium-userns: unrestricted\n')
    }
  })
}

function windows(t) {
  return computer(t, 'win32', (world, homedir) => {
    put(join(homedir, '.kovo', 'wsl', 'ext4.vhdx'), 'the database')
    const docker = dockerIn(world)
    const wsl = (args, input = '') => {
      if (args[0] === '--list') {
        if (world.lists && args.includes('--running')) return world.lists
        const kovo = !args.includes('--running') || world.on
        return ok([...'Ubuntu\r\n', ...(kovo ? 'kovo\r\n' : '')].join('\0'))
      }
      if (args[0] === '--terminate') {
        assert.equal(args[1], 'kovo', "never the user's own distros")
        if (world.stops !== true) return failed('Error code: Wsl/Service/E_UNEXPECTED')
        world.did.push('the machine stopped')
        Object.assign(world, { on: false, engine: false })
        return ok()
      }
      assert.deepEqual(args.slice(0, 2), ['-d', 'kovo'], 'never `wsl --shutdown`')
      // Any command in the distro starts it.
      if (!world.on) world.did.push('the machine started')
      world.on = true
      if (looksAtDrives(args)) return NO_DRIVES
      if (args.includes('docker')) return docker(args.slice(args.indexOf('docker') + 1))
      if (String(input).startsWith('exec 9>')) {
        world.did.push('its Docker stopped')
        world.engine = false
      }
      if (String(input).startsWith('pgrep')) {
        if (world.looks === false) return failed('Wsl/Service/E_UNEXPECTED')
        return ok(world.engine ? 'stays\n' : 'starts\n')
      }
      if (args.at(-1).includes('kovo-dockerd-up')) world.engine = true
      return ok()
    }
    return (cmd, args, options) => {
      if (cmd === 'wsl' && world.noWsl) return failed([...'WSL is not installed.'].join('\0'))
      if (cmd === 'wsl') return wsl(args, options?.input)
      if (cmd === 'powershell' && args.at(-1).includes('KOVO_WSL='))
        return ok(`${world.noWsl ? '' : 'KOVO_WSL=service WSLService\r\n'}KOVO_WSL=looked\r\n`)
      if (cmd === 'powershell') return ok('KOVO_LISTED=Ubuntu\r\nKOVO_LISTED=kovo\r\n')
      return cmd === 'reg' ? ok() : failed('not found')
    }
  })
}

export const SYSTEMS = {
  Linux: { make: linux, machine: "Kovo's virtual machine", skip: process.platform !== 'linux' },
  macOS: { make: mac, machine: "Kovo's virtual machine", skip: false },
  Windows: { make: windows, machine: "Kovo's WSL distro", skip: false },
}
