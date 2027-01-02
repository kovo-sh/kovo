// The Kovo VM on Linux outlives the login that started it: lingering is on, and QEMU belongs to this user's systemd manager
// (`kovo-vm.scope`), not to the terminal's session. Where that is not possible the VM starts all the same, setup says in one
// sentence that logging out stops Kovo, and setup.log has the reason.
// Hermetic: the real start, stop and uninstall code over a temp home, with a fake QEMU, guest and systemd.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { retireLinuxVm, runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { startVm, stopVm, vmPaths, vmStatus } from '../packages/cli/src/runtime/linux-vm.mjs'
import { createVmRuntime, VM_PORTS } from '../packages/cli/src/runtime/linux-vm-runtime.mjs'
import { ENDS_AT_LOGOUT } from '../packages/cli/src/runtime/linux-vm-session.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr, code = 1) => ({ code, stdout: '', stderr })
const SESSION = '/user.slice/user-1000.slice/session-2.scope'
const MANAGER = '/user.slice/user-1000.slice/user@1000.service'
const ARTIFACTS = {
  ...{ kind: 'ready', arch: 'x86_64', baseImage: '/base.qcow2', firmware: '/fw' },
  qemu: { argv: ['qemu'], env: {} },
  qemuImg: { argv: ['qemu-img'], env: {} },
}

/**
 * A Linux computer. `linger`: is it on, may the user turn it on ('off'), or not ('denied')? `manager`: does a systemd user
 * manager answer? `moves`: does it take over a running process? `kvm`: can this login open /dev/kvm?
 */
function computer(
  t,
  { linger = 'off', manager = true, moves = true, kvm = true, boots = true } = {},
) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-logout-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = vmPaths(home)
  const world = { linger, manager, moves, kvm, launches: 0, calls: [], progress: [] }
  /** @type {{ pid: number, cgroup: string } | null} */
  let vm = null
  let pid = 1000

  const loginctl = args => {
    if (args[0] === 'show-user') return ok(world.linger === 'on' ? 'yes\n' : 'no\n')
    if (args[0] === 'enable-linger' && world.linger === 'denied') return fail('Access denied')
    world.linger = args[0] === 'enable-linger' ? 'on' : 'off'
    return ok()
  }
  const busctl = args => {
    if (!world.moves) return fail('Call failed: Process migration not available')
    const pids = args.indexOf('PIDs')
    assert.deepEqual(args.slice(pids + 1), ['au', '1', String(vm.pid), '0'])
    assert.ok(args.includes('StartTransientUnit'))
    vm.cgroup = `${MANAGER}/app.slice/${args[args.indexOf('fail') - 1]}`
    return ok()
  }
  const qemu = args => {
    world.launches++
    vm = { pid: ++pid, cgroup: SESSION }
    writeFileSync(args[args.indexOf('-pidfile') + 1], `${vm.pid}\n`)
    return ok()
  }
  const exec = async (cmd, args) => {
    world.calls.push([cmd, ...args].join(' '))
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'loginctl') return loginctl(args)
    if (cmd === 'systemctl') return world.manager ? ok() : fail('Failed to connect to bus')
    if (cmd === 'busctl') return busctl(args)
    if (cmd === 'qemu') return qemu(args)
    if (cmd === 'qemu-img' && args[0] === 'create') writeFileSync(args.at(-2), 'qcow2')
    if (cmd === 'ssh' && args.includes('-O')) return fail('no master')
    if (cmd === 'ssh' && args[0] !== '-V' && !boots) return fail('Connection closed', 255)
    if (cmd === 'ssh') return ok('kovo-chromium-userns: unrestricted\n')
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
  const missing = () => Object.assign(new Error('no such file'), { code: 'ENOENT' })
  const ctx = {
    ...{ homedir: home, env: {}, exec, sleep: async () => {}, log: () => {} },
    fs: {
      ...fsp,
      open: async (path, flags) => {
        if (path !== '/dev/kvm') return fsp.open(path, flags)
        if (!world.kvm) throw Object.assign(new Error('denied'), { code: 'EACCES' })
        return { close: async () => {} }
      },
      access: async path =>
        path.startsWith('/sys/') || path.startsWith('/run/user') ? undefined : fsp.access(path),
      readFile: async (path, encoding) => {
        const proc = /^\/proc\/(\d+)\/(cmdline|cgroup)$/.exec(path)
        if (!proc)
          return path.startsWith(home) ? fsp.readFile(path, encoding) : Promise.reject(missing())
        if (vm?.pid !== Number(proc[1])) throw missing()
        return proc[2] === 'cgroup' ? `0::${vm.cgroup}\n` : `qemu\0file=${p.disk}\0`
      },
    },
    net: {
      connectUnix: async () => (vm ? qmp() : Promise.reject(new Error('refused'))),
      serveHttp: async () => ({ port: 1, close: async () => {} }),
      freeLoopbackPort: async () => 2222,
    },
  }
  const onProgress = message => world.progress.push(message)
  const logFile = join(home, '.kovo', 'logs', 'setup.log')
  return {
    ...{ home, p, ctx, world },
    marker: linuxPaths(home).lingerMarker,
    start: () => startVm(ctx, ARTIFACTS, { cpus: 2, memoryMb: 2048, diskGb: 64, onProgress }),
    /** systemd ends the login session, and the user manager too unless the user lingers. */
    logOut: () => {
      const ended = vm?.cgroup === SESSION || world.linger !== 'on'
      if (ended) vm = null
    },
    cgroup: () => vm?.cgroup ?? null,
    pid: () => vm?.pid ?? null,
    log: () => (existsSync(logFile) ? readFileSync(logFile, 'utf8').trimEnd().split('\n') : []),
    /** The same home and programs for the code `kovo` commands call. */
    cli: () =>
      createContext({
        homedir: home,
        env: {},
        platform: 'linux',
        runner: exec,
        sleep: async () => {},
        stdout: () => {},
        stderr: () => {},
      }),
  }
}

async function running(pc) {
  const result = await pc.start()
  assert.equal(result.kind, 'running', result.reason)
  return result
}

test('the VM belongs to the user manager with lingering on, and runs on after a logout', async t => {
  const pc = computer(t)
  assert.deepEqual((await running(pc)).session, { kind: 'stays' })
  assert.equal(pc.cgroup(), `${MANAGER}/app.slice/kovo-vm.scope`)
  assert.equal(pc.world.linger, 'on')
  assert.equal(readFileSync(pc.marker, 'utf8'), 'ana\n', 'uninstall knows that Kovo turned it on')
  assert.deepEqual(pc.log(), [])
  pc.logOut()
  assert.equal((await vmStatus(pc.ctx)).kind, 'running')
})

test('the VM leaves the login session before the guest is waited for: a first boot takes minutes', async t => {
  const pc = computer(t)
  await running(pc)
  const at = start => pc.world.calls.findIndex(call => call.startsWith(start))
  assert.ok(
    at('qemu -name') < at('busctl --user call') && at('busctl --user call') < at('ssh -F'),
    pc.world.calls.join('\n'),
  )
})

const REFUSED = {
  'lingering is refused': [
    { linger: 'denied' },
    /linger=denied vm=background reason="Access denied"/,
  ],
  'there is no user manager': [
    { linger: 'on', manager: false },
    /user_manager=unreachable vm=background reason="Failed to connect to bus"/,
  ],
  'systemd does not take the process': [
    { moves: false },
    /scope=failed vm=background reason="Call failed: Process migration/,
  ],
}
for (const [what, [host, line]] of Object.entries(REFUSED)) {
  test(`${what}: the VM starts as before, one sentence says so, and setup.log has the reason once`, async t => {
    const pc = computer(t, host)
    const { session } = await running(pc)
    assert.deepEqual(session, ENDS_AT_LOGOUT)
    assert.match(session.notice, /^If you log out of this computer, Kovo stops[^.]*\.$/)
    assert.equal(pc.cgroup(), SESSION)
    await running(pc)
    assert.equal(pc.log().length, 1, pc.log().join('\n'))
    assert.match(pc.log()[0], line)
    pc.logOut()
    assert.equal((await vmStatus(pc.ctx)).kind, 'stopped')
  })
}

test('a VM an older Kovo left in the login session is taken over while it runs, and its disk stays', async t => {
  const pc = computer(t, { moves: false })
  await running(pc)
  const [pid, { ino }] = [pc.pid(), statSync(pc.p.disk)]
  assert.equal(pc.cgroup(), SESSION)
  pc.world.moves = true
  assert.deepEqual((await running(pc)).session, { kind: 'stays' })
  assert.deepEqual([pc.pid(), pc.world.launches], [pid, 1], 'no restart: a scan may be running')
  assert.equal(statSync(pc.p.disk).ino, ino)

  pc.world.calls.length = 0
  await running(pc)
  assert.ok(!pc.world.calls.some(call => call.startsWith('busctl')), 'it moves once')
})

test('an installed VM that is off moves at its next start, on the same disk', async t => {
  const pc = computer(t, { moves: false })
  await running(pc)
  const { ino } = statSync(pc.p.disk)
  pc.logOut()
  pc.world.moves = true
  await running(pc)
  assert.match(pc.cgroup(), /kovo-vm\.scope$/)
  assert.equal(statSync(pc.p.disk).ino, ino)
})

test('stop and status see the VM through its pidfile, whoever owns it, and it starts again', async t => {
  const pc = computer(t)
  await running(pc)
  assert.equal((await vmStatus(pc.ctx)).pid, pc.pid())
  assert.deepEqual(await stopVm(pc.ctx), { kind: 'stopped', how: 'powerdown' })
  assert.equal((await vmStatus(pc.ctx)).kind, 'stopped')
  assert.equal(pc.world.linger, 'on', 'a stop is no uninstall')
  await running(pc)
  assert.match(pc.cgroup(), /kovo-vm\.scope$/)
})

test('without access to /dev/kvm a start that fails says so: the access can come with a login', async t => {
  const pc = computer(t, { kvm: false, boots: false })
  const result = await pc.start()
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /ran without KVM.*cannot open \/dev\/kvm.*logging into this machine's desktop session/,
  )
})

/** A stopped VM; `by`: who turned lingering on. */
async function installed(t, by) {
  const pc = computer(t, { linger: by === 'kovo' ? 'off' : 'on' })
  await running(pc)
  await stopVm(pc.ctx)
  assert.equal(existsSync(pc.marker), by === 'kovo')
  return pc
}

for (const [by, after] of [
  ['kovo', 'off'],
  ['user', 'on'],
]) {
  test(`uninstall: lingering that the ${by} turned on ends ${after}, with and without --purge`, async t => {
    const kept = await installed(t, by)
    assert.equal((await retireLinuxVm(kept.cli())).kind, 'stopped')
    assert.equal(kept.world.linger, after)
    assert.ok(existsSync(kept.p.disk), 'without --purge the disk stays')
    assert.ok(!existsSync(kept.marker))

    const purged = await installed(t, by)
    const result = await runtimeFor(purged.cli(), false).cleanup({ purge: true })
    assert.equal(result.kind, 'cleaned', result.reason)
    assert.equal(purged.world.linger, after)
    assert.ok(!existsSync(purged.p.disk))
  })
}

test('uninstall without --purge leaves lingering on while Kovo’s own Docker service still needs it', async t => {
  const pc = await installed(t, 'kovo')
  const { unitLink } = linuxPaths(pc.home)
  mkdirSync(dirname(unitLink), { recursive: true })
  writeFileSync(unitLink, '')
  await retireLinuxVm(pc.cli())
  assert.equal(pc.world.linger, 'on')
  assert.ok(existsSync(pc.marker))
})

test('setup tells the user when logging out stops Kovo, and says nothing when it does not', async t => {
  for (const linger of ['denied', 'on']) {
    const pc = computer(t, { linger })
    const vm = createVmRuntime({
      ...VM_PORTS,
      net: () => pc.ctx.net,
      ensureVmArtifacts: async () => ARTIFACTS,
      installClients: async () => {},
      clientsInstalled: async () => true,
    })
    const host = { ...pc.ctx, notice: () => {} }
    const h = harness(t, 'linux')
    const ready = await vm.install(host)
    assert.equal(ready.kind, 'ready', ready.reason)
    const runtime = h.setup.runtime
    h.setup.runtime = (...args) => ({ ...runtime(...args), install: async () => ready })
    const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    assert.equal(done.envelope?.status, 'ok', done.stdout)
    assert.equal(done.data.runtimeNotice, linger === 'on' ? undefined : ENDS_AT_LOGOUT.notice)
  }
})
