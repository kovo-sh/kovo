// Three answers on Linux: a Docker of the whole computer that is stopped (or closed to this user) is not "install Docker"; an
// uninstall without --purge stops and turns off Kovo's own Docker and VM, keeps their data and names it, and a later install
// uses the same data; and a computer where Docker cannot work is not told that Kovo uses Docker.
// Commands are stubs over temp homes; the engine and VM processes are harmless `sleep`s: no Docker, systemd, VM or network.
// @linux-only: an uninstall finds the real processes it stops in /proc
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { isOurPid } from '../packages/cli/src/runtime/linux-engine.mjs'
import { probeKvm } from '../packages/cli/src/runtime/linux-kvm.mjs'
import { stopVm, vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const error = code => Object.assign(new Error(code), { code })
const SOCKET = '/var/run/docker.sock'
const LISTENING = `Num RefCount Protocol Flags Type St Inode Path\n0: 00000002 00000000 00010000 0001 01 77 ${SOCKET}\n`

function tempHome(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-stopped-docker-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

function put(file, text) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/**
 * A computer without systemd whose Docker does not answer. `sockets`: the kernel's list; `socket`: what opening Docker's
 * socket ends with; `groups`: the user's groups; `kvm`: what opening /dev/kvm ends with (null: it opens).
 */
function noSystemd(
  t,
  {
    programs = ['docker', 'dockerd'],
    dir = '/usr/bin',
    sockets = '',
    socket = 'ENOENT',
    groups = 'ana',
    kvm = 'ENOENT',
  } = {},
) {
  const homedir = tempHome(t)
  const readFile = async path => {
    if (path.startsWith(homedir)) return fsp.readFile(path, 'utf8')
    if (path === '/proc/net/unix' && sockets !== null) return sockets
    throw error('ENOENT')
  }
  return {
    homedir,
    env: { PATH: '/usr/bin' },
    interactive: false,
    log: () => {},
    notice: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...fsp,
      readFile,
      access: async path => void (await readFile(path)),
      readdir: async () => [],
      open: async path => {
        const code = path === SOCKET ? socket : kvm
        if (code !== null) throw error(code)
        return { close: async () => {} }
      },
    },
    exec: async (cmd, args) => {
      if (cmd === 'id')
        return ok(`${args[0] === '-u' ? '1000' : args[0] === '-nG' ? groups : 'ana'}\n`)
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'docker' && args[0] === '--version') return ok('Docker version 29.0.0\n')
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return programs.includes(args.at(-1))
          ? ok(`${dir.replace('~', homedir)}/${args.at(-1)}\n`)
          : failed()
      return failed('Cannot connect to the Docker daemon')
    },
  }
}

/** Setup's answer, which `kovo doctor` and `detect` must share. */
async function answer(t, computer) {
  const ctx = noSystemd(t, computer)
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.deepEqual(await linux.detect(ctx), result)
  return { reason: result.reason, title: result.remediation[0].title, all: JSON.stringify(result) }
}

test('no Docker: install it, start it now and at every start of the computer', async t => {
  for (const computer of [
    { programs: [] },
    { programs: ['docker'] }, // only a client
    { dir: '~/bin' }, // the user's own rootless Docker, not one of the whole computer
  ]) {
    const { all } = await answer(t, computer)
    assert.match(
      all,
      /install Docker for the whole computer, start its service now, set it to start at every start of this computer, and add the user ana/,
    )
  }
})

test('an installed Docker that is stopped: start it, now and at every start, and never install it', async t => {
  // A socket file that a killed Docker left behind changes nothing: no program holds it.
  for (const socket of ['ENOENT', 'ENXIO', 'EACCES']) {
    const { reason, title, all } = await answer(t, { socket, groups: 'ana docker' })
    assert.match(reason, /^Docker is installed on this computer, but it is not running\./)
    assert.equal(
      title,
      'Have an administrator start the Docker service now, and set it to start at every start of this computer',
    )
    assert.doesNotMatch(all, /install Docker|Scans cannot run/)
  }
  const { title } = await answer(t, {})
  assert.match(title, /start the Docker service now.*Also add the user ana to the group docker/)
  // The data of a user who runs Kovo on this Docker is in it: KVM is no reason to send them to the VM.
  assert.match((await answer(t, { kvm: null })).title, /start the Docker service now/)
})

test('a Docker that runs but is closed to this user: the group, or a new login when they are in it', async t => {
  const closed = { sockets: LISTENING, socket: 'EACCES' }
  const outside = await answer(t, closed)
  assert.match(outside.reason, /installed and running.*the user ana may not use it/)
  assert.match(
    outside.title,
    /^Have an administrator add the user ana to the group docker, then log in again/,
  )
  assert.doesNotMatch(outside.all, /not running|install Docker/)
  const inside = await answer(t, { ...closed, groups: 'ana docker' })
  assert.match(inside.title, /^Log out and log in again/)
})

test('a Docker that runs and is open, or that cannot be judged, is never called stopped', async t => {
  for (const computer of [{ sockets: LISTENING, socket: 'ENXIO' }, { sockets: null }]) {
    const { reason, all } = await answer(t, computer)
    assert.match(reason, /does not answer/)
    assert.doesNotMatch(all, /not running|install Docker/)
  }
})

/** `kovo setup` on this computer. */
async function setupMessage(t, computer) {
  const ctx = noSystemd(t, computer)
  const h = harness(t)
  const setup = {
    probeKvm: () => probeKvm(ctx),
    runtime: () => ({ install: () => linux.install(ctx), detect: () => linux.detect(ctx) }),
  }
  const { envelope } = await h.cli(['setup', '--json'], { setup })
  assert.equal(envelope.status, 'env_missing')
  return envelope
}

test('the refusal does not first say that Kovo uses Docker, and still says why there is no KVM', async t => {
  const refused = await setupMessage(t, { programs: [] })
  assert.match(refused.data.message, /^Scans cannot run on this computer as it is/)
  assert.doesNotMatch(refused.data.message, /so Kovo uses Docker/)
  assert.match(JSON.stringify(refused.remediation), /no \/dev\/kvm/)
  // Here Kovo does use Docker, once it runs.
  const stopped = await setupMessage(t, {})
  assert.match(stopped.data.message, /^No usable KVM, so Kovo uses Docker.*it is not running/s)
})

/** The command line /proc shows for `pid`; empty when the process is gone or exiting. */
async function commandLine(pid) {
  try {
    return await fsp.readFile(`/proc/${pid}/cmdline`, 'utf8')
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ESRCH') return ''
    throw error
  }
}

/**
 * A real process whose command line names `path`, like the engine's or QEMU's; the test's end kills its group. Resolves
 * once /proc shows that name: `spawn` returns a moment earlier, and Kovo rightly leaves a process without it alone.
 */
async function namedProcess(t, path) {
  const { child } = startForTest(t, 'sh', ['-c', 'sleep 60 & wait', path], {
    cwd: tmpdir(),
    env: process.env,
  })
  const exited = new Promise(resolve => child.once('exit', resolve))
  const runs = () => child.exitCode === null && child.signalCode === null
  while (!(await commandLine(child.pid)).includes(path))
    assert.ok(runs(), `the process for ${path} ended before the test began`)
  return { pid: child.pid, path, exited, runs }
}

/**
 * Fails at once while the kernel still shows the process's command line. Without one the process is gone or exiting, so
 * its `exit` event is certain to come; Node only reports it a little later than /proc does.
 */
async function assertStopped({ pid, path, exited, runs }, name) {
  const stopped = !(await commandLine(pid)).includes(path)
  assert.ok(stopped, `the uninstall did not stop ${name} (pid ${pid})`)
  await exited
  assert.equal(runs(), false, `${name} (pid ${pid}) still runs`)
}

/** An installed Kovo. `service`: a fake systemd keeps the engine (`stops`: does it obey?). */
function installed(t, engine, { stops = true } = {}) {
  const homedir = tempHome(t)
  const home = join(homedir, '.kovo')
  const p = linux.linuxPaths(homedir, {})
  const service = { running: false, enabled: false, dataRoot: null, calls: [] }
  for (const file of ['runtime/node/bin/node', 'cli/src/cli.mjs', 'bin/kovo'])
    put(join(home, file), '')
  const state = initialSetupState(0)
  saveSetupState(home, { ...state, runtime: { setting: engine, engine } })
  const start = () => {
    service.dataRoot = /"--data-root" "([^"]+)"/.exec(readFileSync(p.unit, 'utf8'))[1]
    service.running = true
  }
  const systemctl = args => {
    service.calls.push(args.join(' '))
    if (args.includes('is-active')) return service.running ? ok() : failed()
    if (!args.includes(linux.SERVICE_NAME)) return ok()
    if (args.includes('disable') && !stops) return failed('Job timed out')
    if (args.includes('disable')) Object.assign(service, { running: false, enabled: false })
    if (args.includes('enable')) service.enabled = true
    if (args.includes('enable') || args.includes('start')) start()
    return ok()
  }
  const exec = async (cmd, args) => {
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok('x86_64\n')
    if (cmd === 'loginctl') return ok('yes\n')
    if (cmd === 'systemctl') return systemctl(args)
    if (cmd === 'kill') {
      process.kill(Number(args[1]), args[0].replace('-', 'SIG'))
      return ok()
    }
    if (cmd === 'sh') return ok('/usr/bin/x\n')
    if (args.includes(p.docker) && args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (args.includes(p.docker))
      return service.running || args.includes('version') ? ok('29.0.0\n') : failed()
    return failed()
  }
  const uninstall = async () => {
    let stdout = ''
    await runCli(['uninstall', '--json'], {
      env: {},
      homedir,
      platform: 'linux',
      runner: exec,
      sleep: () => new Promise(resolve => setTimeout(resolve, 20)),
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    return JSON.parse(stdout)
  }
  const recorded = () => JSON.parse(readFileSync(join(home, 'setup-state.json'), 'utf8'))
  return { homedir, home, p, vm: vmPaths(homedir), service, exec, uninstall, recorded }
}

function installEngine({ p }) {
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
  put(join(p.dataRoot, 'volumes', 'scans'), 'findings')
}

test("an uninstall stops and turns off Kovo's Docker service, names the data, and a reinstall uses it again", async t => {
  const kovo = installed(t, 'native')
  const { p, service } = kovo
  installEngine(kovo)
  put(p.unit, `"--data-root" "${p.dataRoot}"\n`)
  Object.assign(service, { running: true, enabled: true })

  const { status, data } = await kovo.uninstall()
  assert.equal(status, 'ok', JSON.stringify(data))
  assert.deepEqual([service.running, service.enabled], [false, false])
  assert.deepEqual(data.keptSandboxes, [{ name: "Kovo's own Docker", data: p.dataRoot }])
  assert.match(
    data.message,
    /Stopped and turned off: Kovo's own Docker, which is not started again when this computer starts/,
  )
  assert.ok(data.message.includes(p.dataRoot), data.message)
  assert.ok(!existsSync(join(kovo.home, 'cli')))
  const volume = join(p.dataRoot, 'volumes', 'scans')
  assert.equal(readFileSync(volume, 'utf8'), 'findings')
  // Setup must not choose the VM now, where that data is not.
  assert.deepEqual(kovo.recorded().runtime, { setting: 'native', engine: 'native' })
  assert.equal(kovo.recorded().steps.runtime.status, 'pending')

  const system = {
    '/etc/subuid': 'ana:100000:65536\n',
    '/etc/subgid': 'ana:100000:65536\n',
    '/run/systemd/system': '',
    '/dev/net/tun': '',
  }
  const readFile = async path => {
    if (path.startsWith(kovo.homedir)) return fsp.readFile(path, 'utf8')
    if (path in system) return system[path]
    throw error('ENOENT')
  }
  const result = await linux.install({
    ...noSystemd(t),
    homedir: kovo.homedir,
    exec: kovo.exec,
    fs: {
      ...fsp,
      readFile,
      access: async path =>
        path.startsWith(kovo.homedir) ? fsp.access(path) : void (await readFile(path)),
    },
  })
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual([service.running, service.enabled, service.dataRoot], [true, true, p.dataRoot])
  assert.equal(readFileSync(volume, 'utf8'), 'findings')
})

test('an uninstall stops a Docker without a service, and the Kovo VM, and keeps the data of both', async t => {
  const kovo = installed(t, 'vm')
  const { p, vm } = kovo
  installEngine(kovo)
  put(vm.disk, 'qcow2')
  const engine = await namedProcess(t, p.dockerdRootless)
  const qemu = await namedProcess(t, vm.disk)
  put(p.pidfile, `${engine.pid}\n`)
  put(vm.pidfile, `${qemu.pid}\n`)

  const { status, data } = await kovo.uninstall()
  assert.equal(status, 'ok', JSON.stringify(data))
  await assertStopped(engine, 'the Docker engine')
  await assertStopped(qemu, 'the Kovo VM')
  assert.ok(!existsSync(p.pidfile) && !existsSync(vm.pidfile))
  assert.equal(readFileSync(vm.disk, 'utf8'), 'qcow2')
  assert.ok(existsSync(join(p.dataRoot, 'volumes', 'scans')))
  assert.match(data.message, /Kovo's own Docker and the Kovo VM, which are not started again/)
  for (const path of [p.dataRoot, vm.disk]) assert.ok(data.message.includes(path), data.message)
  assert.equal(kovo.recorded().runtime.engine, 'vm')
})

test('an engine or a VM that ends while its /proc file is read counts as stopped; another read error does not', async t => {
  const homedir = tempHome(t)
  put(vmPaths(homedir).pidfile, '4242\n')
  const reading = code => ({
    homedir,
    fs: {
      ...fsp,
      readFile: async (path, encoding) => {
        if (path === '/proc/4242/cmdline') throw error(code)
        return fsp.readFile(path, encoding)
      },
    },
  })
  assert.equal(await isOurPid(reading('ESRCH'), '4242'), false)
  await assert.rejects(isOurPid(reading('EIO'), '4242'), { code: 'EIO' })
  await assert.rejects(stopVm(reading('EIO')), { code: 'EIO' })
  assert.deepEqual(await stopVm(reading('ESRCH')), { kind: 'stopped', how: 'not_running' })
})

test('an engine that does not stop: the uninstall says so and keeps the command for a retry', async t => {
  const kovo = installed(t, 'native', { stops: false })
  installEngine(kovo)
  put(kovo.p.unit, '')
  kovo.service.running = true
  const { status, data, remediation } = await kovo.uninstall()
  assert.equal(status, 'error')
  assert.match(data.message, /could not stop its Docker.*Job timed out/)
  assert.doesNotMatch(data.message, /turned off/)
  assert.equal(remediation[0].command, 'kovo uninstall --json')
  assert.ok(existsSync(join(kovo.home, 'bin', 'kovo')))
})
