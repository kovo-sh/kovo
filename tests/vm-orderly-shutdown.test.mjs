// When the computer shuts down, Kovo's own Linux VM powers off in order first: in it the labs stop, each in the order of its
// services, then Kovo, then Docker. Only then does systemd end QEMU. The next start brings the labs back.
// The real start code runs over a temp home. systemd and the guest's OpenRC are fakes that follow their documented rules
// (systemd.unit(5) After=, openrc-run(8) "after"); the stop command of the unit and the guest's scripts run for real, against a
// fake ssh and docker program. QEMU is a process that does nothing. No systemd, VM, Docker or real home.
// @linux-only: the real scripts of the VM's Linux guest need `setsid`
import assert from 'node:assert/strict'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { removeVm, startVm, stopVm, vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { shutdownWarning } from '../packages/cli/src/lab-shutdown-warning.mjs'
import { lockRecord } from '../packages/cli/src/setup-lock.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
import { FAKE_DOCKER } from './helpers/fake-lab-docker.mjs'
import { spawnAsync, startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'

const SCOPE = 'kovo-vm.scope'
const POWEROFF = 'kovo-vm-poweroff.service'
const DELAY = 'kovo-vm-delay.service'
const LAB = 'kovo-lab-shop-1a2b'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '', code = 1) => ({ code, stdout: '', stderr })
const ARTIFACTS = {
  ...{ kind: 'ready', arch: 'x86_64', baseImage: '/base.qcow2', firmware: '/fw' },
  qemu: { argv: ['qemu'], env: {} },
  qemuImg: { argv: ['qemu-img'], env: {} },
}

/** The unit of a `StartTransientUnit` call. Like busctl it refuses wrong counts, and takes any `-x` for its own before `--`. */
function transientUnit(args) {
  const end = args.indexOf('--')
  const own = args.find((arg, i) => arg.startsWith('-') && arg !== '--user' && (end < 0 || i < end))
  if (own !== undefined) return { refused: `busctl: unrecognized option '${own}'` }
  const rest = args.slice(args.indexOf('ssa(sv)a(sa(sv))') + 1)
  const next = () => rest.shift()
  const list = read => Array.from({ length: Number(next()) }, read)
  const read = {
    ...{ s: next, b: next, t: next },
    ...{ as: () => list(next), au: () => list(next) },
    'a(sasb)': () => list(() => ({ path: next(), argv: list(next), ignoresFailure: next() })),
  }
  const [name, mode] = [next(), next()]
  const properties = Object.fromEntries(list(() => [next(), read[next()]()]))
  assert.deepEqual([mode, ...rest], ['fail', '0'])
  return { name, properties }
}

/**
 * `stopTime`: what systemd says it gives a user's services at a shutdown; `delays`: may a user delay a shutdown?
 */
function computer(t, { systemd = true, takesUnit = true, stopTime = '2min', delays = true } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-off-'))
  const p = vmPaths(home)
  const [bin, guest] = [join(home, 'fake-bin'), join(home, 'guest')]
  const [log, containersFile] = [join(guest, 'log'), join(guest, 'containers.json')]
  for (const dir of [bin, guest]) mkdirSync(dir)
  writeFileSync(join(bin, 'docker.cjs'), FAKE_DOCKER, { mode: 0o755 })
  // What a power cut at the first stop of a lab would leave.
  writeFileSync(
    join(bin, 'docker'),
    `#!/bin/sh
while [ "$1" = start ] && [ -e '${home}/hold' ] && ${THE_TEST_RUNS}; do sleep 0.02; done
while [ "$1" = compose ] && [ -e '${home}/hold-stop' ] && ${THE_TEST_RUNS}; do sleep 0.02; done
[ "$1" != compose ] || cp '${guest}/labs-to-start' '${guest}/run-labs-stopping' '${guest}/synced' '${home}/'
exec '${bin}/docker.cjs' "$@"
`,
    { mode: 0o755 },
  )
  writeFileSync(join(bin, 'sync'), `#!/bin/sh\necho "$*" >>'${guest}/synced'\n`, { mode: 0o755 })
  // Programs, not shell functions: dash, the /bin/sh of Debian and Ubuntu, refuses a function name with a hyphen.
  for (const openrc of ['rc-update', 'rc-service'])
    writeFileSync(join(bin, openrc), '#!/bin/sh\n', { mode: 0o755 })
  /** `stopping`: how often the guest still says that it stops its labs, before QEMU ends. */
  const world = { takesUnit, takesOrder: true, launches: 0, calls: [], stopping: 0 }
  /** @type {{ pid: number, cgroup: string, ended: Promise<void>, kill: () => void } | null} */
  let qemu = null
  const units = new Map()
  const services = new Set()
  t.after(() => rmSync(home, { recursive: true, force: true }))

  /** Paths of the guest, in the temp home. */
  const inGuest = text =>
    text
      .replaceAll('/usr/local/sbin/', `${guest}/`)
      .replaceAll('/var/lib/kovo', guest)
      .replaceAll('/run/kovo-', `${guest}/run-`)
      .replaceAll('/etc/init.d/', `${guest}/init-`)
  const env = { PATH: `${bin}:/usr/bin:/bin`, FAKE_DOCKER: guest }
  const execute = async (cmd, args, env) => {
    const { status, stdout, stderr } = await spawnAsync(t, cmd, args, {
      cwd: home,
      env,
      signal: t.signal,
    })
    return { code: status ?? 1, stdout, stderr }
  }
  /** A script Kovo sends to the guest: only the one of the labs runs, the others are not of this test. */
  const guestScript = async command => {
    if (command.startsWith('date ')) {
      if (world.stopping === 0) return ok('1798000000\nno\n')
      if (--world.stopping === 0) {
        qemu.kill()
        await qemu?.ended
      }
      return ok('1798000000\n1798000000\nnull\n')
    }
    const encoded = /^echo (\S+) \| base64 -d \| sh$/.exec(command)?.[1]
    const text = encoded === undefined ? '' : Buffer.from(encoded, 'base64').toString()
    if (!text.includes('/etc/init.d/kovo-labs')) return ok('kovo-chromium-userns: unrestricted\n')
    services.add('kovo-labs')
    const mkdir = 'mkdir() { :; }\n'
    return execute('/bin/sh', ['-c', mkdir + inGuest(text)], env)
  }
  /**
   * The guest's `poweroff`: OpenRC stops its services in the reverse of `after`, Docker stops what still runs, and QEMU ends.
   * The fake ssh has returned by then, as the real one does.
   */
  const guestPowerOff = () => {
    const init = join(guest, 'init-kovo-labs')
    const first =
      services.has('kovo-labs') && /^ {2}after docker( |$)/m.test(readFileSync(init, 'utf8'))
    return [
      `log() { echo "$*" >>'${log}'; }`,
      'ebegin() { :; }; eend() { :; }',
      "sync() { log 'the data is on the disk'; }",
      ...(first ? [`. '${init}'; stop`] : []),
      `for left in $(docker ps --format x); do log "Docker stops $left"; done`,
      "log 'the guest is off'",
      `kill -KILL ${qemu.pid}`,
    ].join('\n')
  }
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh
echo "asked: $*" >>'${home}/ssh-asked'
[ -e '${guest}/power-off' ] || { echo 'Connection refused' >&2; exit 255; }
case "$*" in *' root@127.0.0.1 poweroff') ;; *) exit 2 ;; esac
sh '${guest}/power-off' >/dev/null 2>&1 &
`,
    { mode: 0o755 },
  )

  const startQemu = args => {
    world.launches++
    const { child } = startForTest(t, 'sleep', ['600'], { cwd: home, env })
    const ended = new Promise(resolve => child.once('exit', () => resolve(undefined)))
    const process = {
      pid: child.pid,
      cgroup: '/session-2.scope',
      ended,
      kill: () => child.kill('SIGKILL'),
    }
    qemu = process
    ended.then(() => {
      if (qemu === process) qemu = null
      units.delete(SCOPE)
    })
    writeFileSync(args[args.indexOf('-pidfile') + 1], `${child.pid}\n`)
    return ok()
  }
  const busctl = args => {
    const unit = transientUnit(args)
    if ('refused' in unit) return no(unit.refused)
    if (unit.name !== SCOPE && !world.takesUnit) return no('Call failed: Access denied')
    // Type=notify: it is active only once its program said so, which here it can only do with the lock.
    if (unit.properties.Type === 'notify' && !delays) return ok()
    units.set(unit.name, unit.properties)
    if (unit.name === SCOPE) qemu.cgroup = `/user@1000.service/app.slice/${SCOPE}`
    return ok()
  }
  const systemctl = args => {
    if (!systemd) return no('Failed to connect to bus')
    if (args[0] === 'show') return ok(`${stopTime}\n`)
    if (args.includes('is-active')) return units.has(args.at(-1)) ? ok('active\n') : no('', 3)
    return ok()
  }
  const exec = async (cmd, args) => {
    world.calls.push([cmd, ...args].join(' '))
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'loginctl') return systemd ? ok('yes\n') : no('no loginctl')
    if (cmd === 'systemctl') return systemctl(args)
    if (cmd === 'busctl') return busctl(args)
    if (cmd === 'qemu') return startQemu(args)
    if (cmd === 'qemu-img' && args[0] === 'create') writeFileSync(args.at(-2), 'qcow2')
    if (cmd === 'ssh' && args.includes('-O')) return no('no master')
    if (cmd === 'ssh' && args[0] !== '-V') return guestScript(args.at(-1))
    if (cmd === 'sh') writeFileSync(p.dockerSocket, '')
    return ok()
  }
  const qmp = () => {
    const on = {}
    const say = msg => setImmediate(() => on.data?.(`${JSON.stringify(msg)}\n`))
    say({ QMP: {} })
    const write = text => {
      const { execute, id } = JSON.parse(text)
      say({ id, return: execute === 'query-status' ? { status: 'running' } : {} })
    }
    return { write, on: (event, cb) => (on[event] = cb), destroy: () => {} }
  }
  const missing = () => Object.assign(new Error('no such file'), { code: 'ENOENT' })
  const ctx = {
    ...{ homedir: home, env: { PATH: env.PATH }, exec, log: () => {} },
    ...{ sleep: () => new Promise(resolve => setImmediate(resolve)) },
    ...{ now: () => Date.now(), notice: () => {}, beforeRestart: async () => () => {} },
    fs: {
      ...fsp,
      open: async (path, flags) =>
        path === '/dev/kvm' ? { close: async () => {} } : fsp.open(path, flags),
      readFile: async (path, encoding) => {
        const proc = /^\/proc\/(\d+)\/(cmdline|cgroup)$/.exec(path)
        if (!proc)
          return path.startsWith(home) ? fsp.readFile(path, encoding) : Promise.reject(missing())
        if (qemu?.pid !== Number(proc[1])) throw missing()
        return proc[2] === 'cgroup' ? `0::${qemu.cgroup}\n` : `qemu\0file=${p.disk}\0`
      },
    },
    net: {
      connectUnix: async () => (qemu ? qmp() : Promise.reject(new Error('refused'))),
      serveHttp: async () => ({ port: 1, close: async () => {} }),
      freeLoopbackPort: async () => 2222,
    },
  }

  const containers = () => JSON.parse(readFileSync(containersFile, 'utf8'))
  const save = list => writeFileSync(containersFile, JSON.stringify(list))
  save([])
  /** Run the stop command of the unit as systemd does: with the unit's environment only. */
  const runUnit = async (unit, [{ path, argv }]) => {
    const variables = Object.fromEntries(unit.Environment.map(line => line.split(/=(.*)/s, 2)))
    return execute(path, argv.slice(1), {
      ...{ ...variables, FAKE_DOCKER: guest },
      NOTIFY_SOCKET: '/run/user/1000/systemd/notify',
    })
  }
  const stopUnit = unit => runUnit(unit, unit.ExecStop)
  // logind and systemd as the delay unit sees them.
  const shim = (name, script) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${script}\n`, { mode: 0o755 })
  shim(
    'systemd-inhibit',
    `echo "lock: $1 $2" >>'${home}/delay'
shift 4
unset NOTIFY_SOCKET
"$@"
code=$?
echo 'lock: let go' >>'${home}/delay'
exit $code`,
  )
  shim('systemd-notify', `echo "ready: $1 $NOTIFY_SOCKET" >>'${home}/delay'`)
  shim('busctl', `[ -e '${home}/shutdown-comes' ] && echo 'b true' || echo 'b false'`)
  return {
    ...{ home, p, ctx, world, units, containers, save, stopUnit },
    /** What the delay unit did with its lock. */
    delayLog: () => readFileSync(join(home, 'delay'), 'utf8').trim().split('\n'),
    /**
     * logind is told to shut down: it says so, and waits for the delay unit. `patience`: how long that is, in ms; then systemd ends
     * the user's services. @returns {Promise<string[]>} what happened, in order
     */
    async delayedShutdown(patience) {
      writeFileSync(log, '')
      writeFileSync(join(guest, 'power-off'), guestPowerOff())
      const unit = units.get(DELAY)
      const delayed = runUnit(unit, unit.ExecStart)
      await delay(300)
      appendFileSync(log, 'a shutdown comes\n')
      writeFileSync(join(home, 'shutdown-comes'), '')
      const inTime = await Promise.race([
        delayed.then(() => true),
        delay(patience, false, { ref: false }),
      ])
      appendFileSync(log, inTime ? 'the shutdown begins\n' : 'the shutdown begins early\n')
      const poweroff = units.get(POWEROFF)
      if (qemu !== null) {
        // By now the ssh server of the guest has stopped.
        rmSync(join(guest, 'power-off'), { force: true })
        await stopUnit(poweroff ?? unit)
        if (qemu !== null) appendFileSync(log, 'power cut\n')
      }
      await delayed
      return readFileSync(log, 'utf8').trim().split('\n')
    },
    /** A file of the guest as it was when the first lab was told to stop. */
    atFirstStop: name => readFileSync(join(home, name), 'utf8').trim().split('\n'),
    leftInGuest: name => existsSync(join(guest, name)),
    pid: () => qemu?.pid ?? null,
    async start() {
      const result = await this.startWithoutLabs()
      await this.labsStarted()
      return result
    },
    /** The start as Kovo sees it: the guest may still start its labs. */
    async startWithoutLabs() {
      const opts = { cpus: 2, memoryMb: 2048, diskGb: 64, onProgress: () => {} }
      const result = await startVm(ctx, ARTIFACTS, opts)
      assert.equal(result.kind, 'running', result.reason)
      return result
    },
    /** The guest is done with its list of containers to start. */
    async labsStarted() {
      for (let i = 0; i < 1_000 && existsSync(join(guest, 'labs-to-start')); i++) await delay(10)
    },
    /** While this is held, the guest does not get done with stopping its labs. @returns {() => void} lets go */
    holdStop() {
      writeFileSync(join(home, 'hold-stop'), '')
      return () => rmSync(join(home, 'hold-stop'))
    },
    /** While this is held, `docker start` in the guest does not get done. @returns {() => void} lets go */
    holdLabs() {
      writeFileSync(join(home, 'hold'), '')
      return () => rmSync(join(home, 'hold'))
    },
    /**
     * The user's systemd ends: it stops every unit, one that is ordered after another before that one. A scope's processes get a
     * signal, and QEMU ends at once by that. @returns {Promise<string[]>} what happened, in order
     */
    async shutdown() {
      writeFileSync(log, '')
      if (world.takesOrder) writeFileSync(join(guest, 'power-off'), guestPowerOff())
      const running = qemu
      const service = units.get(POWEROFF)
      if (service?.After.includes(SCOPE)) await stopUnit(service)
      if (qemu !== null && running.pid === qemu.pid) appendFileSync(log, 'power cut\n')
      running.kill()
      await running.ended
      units.clear()
      rmSync(join(guest, 'power-off'), { force: true })
      save(containers().map(c => ({ ...c, running: false })))
      return readFileSync(log, 'utf8').trim().split('\n')
    },
    /** The guest starts: its Docker starts what its restart policy says. */
    guestBoots: () =>
      save(containers().map(c => ({ ...c, running: c.restart === 'unless-stopped' && !c.byHand }))),
    asked: () =>
      existsSync(join(home, 'ssh-asked')) ? readFileSync(join(home, 'ssh-asked'), 'utf8') : '',
    setupLog: () => {
      const file = join(home, '.kovo', 'logs', 'setup.log')
      return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n') : []
    },
  }
}

const container = (id, project, restart = 'unless-stopped') => ({
  ...{ id, project, restart, running: true, byHand: false },
})
const LAB_AND_KOVO = [
  container('web', LAB),
  container('db', LAB),
  container('seed', LAB, 'no'),
  container('kovo', 'kovo'),
]
const IN_ORDER = [
  `orderly stop of ${LAB}`,
  'the data is on the disk',
  'Docker stops kovo',
  'the guest is off',
]

test('at a shutdown the labs in the VM stop in order, then Kovo, then the guest, and only then QEMU', async t => {
  const pc = computer(t)
  await pc.start()
  pc.save(LAB_AND_KOVO)
  assert.deepEqual(await pc.shutdown(), IN_ORDER)
})

test('after the restart the lab and Kovo run again, once', async t => {
  const pc = computer(t)
  await pc.start()
  pc.save(LAB_AND_KOVO)
  await pc.shutdown()
  const running = () =>
    pc
      .containers()
      .filter(c => c.running)
      .map(c => c.id)
  pc.guestBoots()
  await pc.start()
  assert.deepEqual(running(), ['web', 'db', 'kovo'])

  // The user stops the lab: another command, and a further restart, leave it so.
  pc.save(
    pc.containers().map(c => (c.project === LAB ? { ...c, running: false, byHand: true } : c)),
  )
  await pc.start()
  await pc.shutdown()
  pc.guestBoots()
  await pc.start()
  assert.deepEqual(running(), ['kovo'])
})

const running = pc =>
  pc
    .containers()
    .filter(c => c.running)
    .map(c => c.id)

/** A VM that was shut down in order with a lab in it, and has booted again. */
async function rebooted(t) {
  const pc = computer(t)
  await pc.start()
  pc.save(LAB_AND_KOVO)
  await pc.shutdown()
  pc.guestBoots()
  return pc
}

test('a lab that needs long to start does not hold up what only needs Docker in the VM', async t => {
  const pc = await rebooted(t)
  const letGo = pc.holdLabs()
  const start = pc.startWithoutLabs()
  const first = await Promise.race([start, delay(10_000, 'Kovo waits for the lab', { ref: false })])
  const during = running(pc)
  letGo()
  assert.equal(first.kind, 'running', String(first))
  assert.deepEqual(during, ['kovo'])
  await pc.labsStarted()
  assert.deepEqual(running(pc), ['web', 'db', 'kovo'], 'the guest goes on by itself')
})

test('a VM that shuts down while it still starts a lab brings that lab back the next time', async t => {
  const pc = await rebooted(t)
  const letGo = pc.holdLabs()
  await pc.startWithoutLabs()
  const off = pc.shutdown()
  await delay(300)
  letGo()
  await off
  pc.guestBoots()
  await pc.start()
  assert.deepEqual(running(pc), ['web', 'db', 'kovo'])
})

test('a guest that cannot take the order is left to systemd at once, as before', async t => {
  const pc = computer(t)
  await pc.start()
  pc.save(LAB_AND_KOVO)
  pc.world.takesOrder = false
  assert.deepEqual(await pc.shutdown(), ['power cut'])
  assert.equal(pc.asked().split('\n').filter(Boolean).length, 1)
})

test('the unit goes with the VM, has no time limit, and asks nobody once its VM has ended', async t => {
  const pc = computer(t)
  await pc.start()
  const unit = pc.units.get(POWEROFF)
  assert.deepEqual([unit.BindsTo, unit.After], [[SCOPE], [SCOPE]])
  assert.equal(unit.TimeoutStopUSec, String(2n ** 64n - 1n), 'infinity')
  assert.equal(unit.CollectMode, 'inactive-or-failed')
  await pc.shutdown()
  const asked = pc.asked()
  assert.equal((await pc.stopUnit(unit)).code, 0)
  assert.equal(pc.asked(), asked, 'the port can be of another VM by then')
})

test('a VM that an older Kovo started gets it while it runs, once', async t => {
  const pc = computer(t)
  await pc.start()
  pc.units.delete(POWEROFF)
  const pid = pc.pid()
  await pc.start()
  assert.deepEqual([pc.pid(), pc.world.launches], [pid, 1], 'no restart')
  assert.ok(pc.units.has(POWEROFF))
  pc.world.calls.length = 0
  await pc.start()
  assert.ok(!pc.world.calls.some(call => call.startsWith('busctl')), pc.world.calls.join('\n'))
  pc.save(LAB_AND_KOVO)
  assert.deepEqual(await pc.shutdown(), IN_ORDER)
})

test('when systemd does not take the unit the VM runs as before, and setup.log says why, once', async t => {
  const pc = computer(t, { takesUnit: false })
  assert.deepEqual((await pc.start()).session, { kind: 'stays' })
  await pc.start()
  assert.equal(pc.setupLog().length, 1)
  assert.match(
    pc.setupLog()[0],
    /power_off=failed vm=background reason="Call failed: Access denied"$/,
  )
})

// ---- A system that gives the user's services little time, such as Ubuntu 24.04

test('a system that gives little time is delayed: the guest is off before the shutdown begins', async t => {
  const pc = computer(t, { stopTime: '5s' })
  await pc.start()
  const unit = pc.units.get(DELAY)
  assert.deepEqual([unit.BindsTo, unit.After, unit.Type], [[SCOPE], [SCOPE], 'notify'])
  pc.save(LAB_AND_KOVO)
  assert.deepEqual(await pc.delayedShutdown(30_000), [
    'a shutdown comes',
    ...IN_ORDER,
    'the shutdown begins',
  ])
  assert.deepEqual(pc.delayLog(), [
    'lock: --what=shutdown --mode=delay',
    'ready: --ready /run/user/1000/systemd/notify',
    'lock: let go',
  ])
  assert.equal(pc.asked().split('\n').filter(Boolean).length, 1)
})

test('when the delay is too short, systemd goes on waiting for the same power-off, and asks nobody twice', async t => {
  const pc = computer(t, { stopTime: '5s' })
  await pc.start()
  pc.save(LAB_AND_KOVO)
  const letGo = pc.holdStop()
  const off = pc.delayedShutdown(1_500)
  await delay(2_500)
  letGo()
  assert.deepEqual(await off, ['a shutdown comes', 'the shutdown begins early', ...IN_ORDER])
  assert.equal(pc.asked().split('\n').filter(Boolean).length, 1)
})

test('a system that gives as much time as systemd does, or does not say, is not delayed', async t => {
  for (const stopTime of ['2min', '2min 30s', '1h', 'infinity', '']) {
    const pc = computer(t, { stopTime })
    await pc.start()
    assert.ok(pc.units.has(POWEROFF) && !pc.units.has(DELAY), stopTime)
  }
  const pc = computer(t, { stopTime: '1min 30s' })
  await pc.start()
  assert.ok(pc.units.has(DELAY))
})

test('a system that lets no user delay a shutdown: the VM runs as before, and setup.log says why', async t => {
  const pc = computer(t, { stopTime: '5s', delays: false })
  await pc.start()
  assert.match(pc.setupLog()[0], /shutdown_delay=failed .*did not start kovo-vm-delay\.service/)
  pc.save(LAB_AND_KOVO)
  assert.deepEqual(await pc.shutdown(), IN_ORDER)
})

test('there the user hears once to run kovo down first, and only when a lab with data runs', async t => {
  const said = async ({
    stopTime = '5s',
    delays = false,
    volumes = 'shop_db\n',
    vm = true,
    calls = 1,
  }) => {
    const homedir = mkdtempSync(join(tmpdir(), 'kovo-vm-told-'))
    t.after(() => rmSync(homedir, { recursive: true, force: true }))
    const home = join(homedir, '.kovo')
    const runtime = vm ? { setting: 'vm', engine: 'vm' } : { setting: 'native', engine: 'native' }
    saveSetupState(home, { ...initialSetupState(0), runtime })
    const ctx = createContext({
      ...{ homedir, platform: 'linux', env: {} },
      runner: async (cmd, args) => {
        if (cmd === 'id') return ok('1000\n')
        if (args[0] === 'show') return ok(`${stopTime}\n`)
        assert.deepEqual(args, ['--user', 'is-active', DELAY])
        return delays ? ok('active\n') : no('', 3)
      },
    })
    const engine = { docker: async () => ok(volumes) }
    const all = []
    for (let i = 0; i < calls; i++) all.push(...(await shutdownWarning(ctx, engine, home, LAB)))
    return all
  }
  const [warning, ...more] = await said({ calls: 3 })
  assert.deepEqual(more, [])
  assert.match(warning.message, /gives Kovo only 5 seconds to stop/)
  assert.match(warning.message, /run `kovo down` before you shut down or restart this computer\.$/)
  assert.deepEqual(await said({ stopTime: '2min' }), [])
  assert.deepEqual(await said({ delays: true }), [])
  assert.deepEqual(await said({ volumes: '' }), [])
  assert.deepEqual(await said({ vm: false }), [])
})

test('without systemd nothing changes: the VM starts, and nothing asks for a unit', async t => {
  const pc = computer(t, { systemd: false })
  assert.equal((await pc.start()).session.kind, 'ends_at_logout')
  assert.ok(!pc.world.calls.some(call => call.startsWith('busctl')))
  assert.equal(pc.units.size, 0)
})

test('before the first lab stops, the list of labs is on the disk and the stop times are written down', async t => {
  const pc = computer(t)
  await pc.start()
  pc.save(LAB_AND_KOVO.map(c => (c.id === 'db' ? { ...c, stopTimeout: 900 } : c)))
  assert.deepEqual(await pc.shutdown(), IN_ORDER)
  assert.deepEqual(pc.atFirstStop('labs-to-start'), ['web', 'db'])
  assert.match(pc.atFirstStop('synced')[0], /\/labs-to-start$/)
  const [began, ...times] = pc.atFirstStop('run-labs-stopping')
  assert.match(began, /^\d{10}$/)
  assert.deepEqual(times, ['null', '900', 'null', 'null'])
  assert.ok(!pc.leftInGuest('run-labs-stopping'), 'gone once the labs have stopped')
})

// ---- `stopVm`: Kovo tells the VM to shut down, and waits ----

const SECOND = 1_000
const MINUTE = 60 * SECOND
const NOON = new Date(2026, 11, 28, 12, 0).getTime()
/** The guest's clock is not the host's. */
const GUEST_BEHIND = 90 * SECOND
class Interrupted extends Error {}

/**
 * A running VM on a clock that moves only while Kovo waits. Told to shut down, the guest stops its labs for `labsMs`, and QEMU ends
 * `restMs` later. `times`: the stop times that the guest wrote down; `answers`: does it answer over ssh, at a time after the order?
 */
function runningVm(
  t,
  { labsMs, restMs = 5 * SECOND, times = 'null\n600\n', answers = () => true },
) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-stop-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = vmPaths(home)
  for (const dir of [p.vm, p.run]) mkdirSync(dir, { recursive: true })
  writeFileSync(p.disk, 'the disk')
  writeFileSync(p.pidfile, '4242\n')
  writeFileSync(p.runState, JSON.stringify({ sshPort: 2222, accel: 'kvm', forwards: [] }))
  const vm = { home, p, now: 0, told: null, killedAt: null, labels: [], interruptAt: Infinity }
  const since = () => (vm.told === null ? -1 : vm.now - vm.told)
  vm.runs = () => vm.killedAt === null && since() < labsMs + restMs
  const guest = () => {
    if (!vm.runs() || !answers(since())) return no('Connection refused', 255)
    const date = ms => Math.floor((NOON + ms - GUEST_BEHIND) / 1_000)
    const stopping = vm.told !== null && since() < labsMs
    return ok(`${date(vm.now)}\n${stopping ? `${date(vm.told)}\n${times}` : 'no\n'}`)
  }
  vm.ctx = {
    homedir: home,
    env: {},
    log: () => {},
    now: () => NOON + vm.now,
    beforeRestart: async () => () => {},
    notice: ({ label }) => vm.labels.push(label),
    sleep: async ms => {
      vm.now += ms
      await new Promise(resolve => setImmediate(resolve))
      if (vm.now < vm.interruptAt) return
      vm.interruptAt = Infinity
      throw new Interrupted()
    },
    exec: async (cmd, args) => {
      if (cmd === 'kill') vm.killedAt = vm.now
      if (cmd === 'ssh' && args.at(-1).startsWith('date ')) return guest()
      return ok()
    },
    fs: {
      ...fsp,
      readFile: async (path, encoding) => {
        if (path !== '/proc/4242/cmdline') return fsp.readFile(path, encoding)
        if (vm.runs()) return `qemu\0file=${p.disk}\0`
        throw Object.assign(new Error('no such process'), { code: 'ENOENT' })
      },
    },
    net: {
      connectUnix: async () => {
        const on = {}
        const say = msg => setImmediate(() => on.data?.(`${JSON.stringify(msg)}\n`))
        say({ QMP: {} })
        const write = text => {
          const { execute, id } = JSON.parse(text)
          if (execute === 'system_powerdown') vm.told ??= vm.now
          say({ id, return: {} })
        }
        return { write, on: (event, cb) => (on[event] = cb), destroy: () => {} }
      },
    },
  }
  return vm
}

test('stopVm waits as long as the guest stops its labs, and says so', async t => {
  const vm = runningVm(t, { labsMs: 9 * MINUTE })
  assert.deepEqual(await stopVm(vm.ctx), { kind: 'stopped', how: 'powerdown' })
  assert.ok(vm.now >= 9 * MINUTE)
  assert.equal(vm.labels.length, 2, vm.labels.join('\n'))
  assert.match(
    vm.labels[0],
    /^waiting for Kovo's VM to shut down since 12:00: .*labs in it, each in its own order$/,
  )
  assert.match(vm.labels[1], /has shut down/)
})

test('past the stop times of its labs the line says how to end the VM by force, and Kovo still waits', async t => {
  const vm = runningVm(t, { labsMs: 30 * MINUTE })
  assert.equal((await stopVm(vm.ctx)).how, 'powerdown')
  assert.match(vm.labels[1], /\(610 s\)\. To end it by force, run `kill -KILL 4242`: .* is lost$/)
})

test('the 60 tries count from the end of the labs: a guest that hangs after it is ended', async t => {
  const vm = runningVm(t, { labsMs: 5 * MINUTE, restMs: Infinity })
  assert.equal((await stopVm(vm.ctx)).how, 'killed')
  const tries = (vm.killedAt - 5 * MINUTE) / SECOND
  assert.ok(tries >= 58 && tries <= 62, `${tries} s`)
})

test('a guest that no longer answers is ended after 60 tries, also when it was stopping its labs', async t => {
  const dead = runningVm(t, { labsMs: Infinity, answers: () => false })
  assert.equal((await stopVm(dead.ctx)).how, 'killed')
  assert.deepEqual([dead.killedAt, dead.labels], [60 * SECOND, []])

  const gone = runningVm(t, { labsMs: Infinity, answers: since => since < 2 * MINUTE })
  assert.equal((await stopVm(gone.ctx)).how, 'killed')
  const tries = (gone.killedAt - 2 * MINUTE) / SECOND
  assert.ok(tries >= 58 && tries <= 62, `${tries} s`)
})

test('a guest that is slow to answer at first is still heard', async t => {
  const vm = runningVm(t, { labsMs: 9 * MINUTE, answers: since => since > 30 * SECOND })
  assert.equal((await stopVm(vm.ctx)).how, 'powerdown')
})

test('a removal of the VM that is interrupted while it waits deletes nothing; the next one goes on', async t => {
  const vm = runningVm(t, { labsMs: 9 * MINUTE })
  vm.interruptAt = 3 * MINUTE
  await assert.rejects(removeVm(vm.ctx), Interrupted)
  assert.ok(vm.runs() && existsSync(vm.p.disk))
  assert.equal((await removeVm(vm.ctx)).kind, 'removed')
  assert.ok(vm.now >= 9 * MINUTE && vm.killedAt === null && !existsSync(vm.p.vm))
})

test('a command that waits while another one stops the VM says which, since when, and what that waits for', async t => {
  const vm = runningVm(t, { labsMs: 30 * MINUTE })
  const { child } = startForTest(t, 'sleep', ['600'], { cwd: vm.home })
  const lock = join(vm.p.run, 'vm-start.lock')
  writeFileSync(lock, JSON.stringify(lockRecord(child.pid, NOON)))
  vm.told = 0
  const { sleep } = vm.ctx
  vm.ctx.sleep = async ms => {
    await sleep(ms)
    if (!vm.runs()) rmSync(lock, { force: true })
  }
  assert.deepEqual(await stopVm(vm.ctx), { kind: 'stopped', how: 'not_running' })
  const who = `(process ${child.pid}), which has been working on Kovo's VM since 12:00`
  assert.ok(vm.labels[0].includes(`${who}. It is waiting for Kovo's VM to shut down`), vm.labels[0])
  assert.match(vm.labels[1], /kill -KILL 4242/)
})

test('a start while the guest still stops its labs stops and starts nothing while the user has to answer first', async t => {
  const pc = computer(t)
  await pc.start()
  pc.world.stopping = 3
  const question = new CliError('whose lab is it?', { status: 'needs_human' })
  pc.ctx.beforeRestart = async () => {
    throw question
  }
  await assert.rejects(pc.start(), question)
  assert.equal(pc.world.launches, 1)
  assert.ok(pc.world.stopping > 0, 'nobody waited for the end')
})

test('a start while the guest still stops its labs waits for the end, then boots the VM again', async t => {
  const pc = computer(t)
  await pc.start()
  pc.world.stopping = 3
  await pc.start()
  assert.equal(pc.world.stopping, 0)
  assert.equal(pc.world.launches, 2)
})
