// `kovo down` frees the memory: once Kovo and every lab have stopped, the machine that Kovo's own Docker runs in stops too, on Linux
// with KVM, on a Mac and on Windows alike. It stays on while something runs in it that is not Kovo's. Afterwards no command calls
// the stopped machine a fault, and none that only looks starts it; the next start of Kovo does.
// The real CLI and the real runtimes over temp homes. Every command is a fake: no VM, Colima, WSL, Docker, systemd or network. Kovo's
// VM on Linux is a small Node process that answers on QEMU's socket.
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { arch, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { publishJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { VM_MANIFESTS } from '../packages/cli/src/runtime/vm-manifests.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { materializeStack, stackPaths } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '', code = 1) => ({ code, stdout: '', stderr })
const LAB = 'kovo-lab-shop-1a2b3c4d'
const PROJECT = 'com.docker.compose.project'
const { version } = JSON.parse(
  readFileSync(new URL('../packages/cli/package.json', import.meta.url), 'utf8'),
)
const RELEASE_LABELS = JSON.stringify({ 'org.opencontainers.image.version': `v${version}` })
/** Words that would call the stopped machine a fault. */
const FAULT = /not work|broken|crash|does not answer|Is the stack running|after a restart|damaged/i

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/**
 * The Docker in Kovo's machine. `world.containers`: what runs, by name, with its labels; `world.did`: what happened, in order.
 * @returns {(args: string[]) => object}
 */
const dockerIn = world => args => {
  const drop = (project, what) => {
    let some = false
    for (const [name, labels] of world.containers)
      if (labels[PROJECT] === project) some = world.containers.delete(name) || some
    if (some) world.did.push(what)
  }
  const { containers } = world
  if (world.broken) return failed('Cannot connect to the Docker daemon')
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

/** A computer where Kovo was set up in its own sandbox, and runs with a lab. `system(world, homedir)` answers its programs. */
function computer(t, platform, system) {
  t.mock.method(globalThis, 'fetch', async url => assert.fail(`no download expected: ${url}`))
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-down-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  mkdirSync(home)
  materializeStack(home, { now: Date.now })
  const state = initialSetupState(0)
  const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: {} }
  const steps = { ...state.steps, preflight: done, runtime: done, start: done }
  saveSetupState(home, { ...state, steps, runtime: { setting: 'vm', engine: 'vm' } })
  const world = {
    ...{ on: true, stops: true, silent: false, did: [], calls: [] },
    containers: new Map([
      ['kovo-kovo-1', { [PROJECT]: 'kovo' }],
      [`${LAB}-web-1`, { [PROJECT]: LAB }],
    ]),
  }
  const answer = system(world, homedir)
  const cliIn = async (env, ...args) => {
    let [stdout, stderr] = ['', '']
    const code = await runCli(args, {
      env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1', ...env },
      ...{ homedir, cwd: homedir, platform },
      sleep: () => delay(5),
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
      runner: async (cmd, argv, options) => {
        world.calls.push([cmd, ...argv].join(' '))
        if (cmd === 'docker' && world.system) return dockerIn(world.system)(argv)
        return answer(cmd, argv, options)
      },
      stdout: text => (stdout += text),
      stderr: text => (stderr += text),
    })
    await world.settled?.()
    const envelope = args.includes('--json') ? JSON.parse(stdout) : null
    return { code, said: stdout + stderr, envelope }
  }
  return { homedir, home, world, cli: (...args) => cliIn({}, ...args), cliIn }
}

/** What QEMU does for Kovo here: it answers on its socket, and ends when the guest is told to power off, unless `$2` is there. */
const FAKE_QEMU = `const [, socket, stays] = process.argv
const { existsSync, rmSync } = require('node:fs')
rmSync(socket, { force: true })
require('node:net').createServer(client => {
  const say = message => client.write(JSON.stringify(message) + '\\n')
  client.on('error', () => {})
  say({ QMP: {} })
  let text = ''
  client.on('data', chunk => {
    const lines = (text += chunk).split('\\n')
    text = lines.pop()
    for (const { execute, id } of lines.map(line => JSON.parse(line))) {
      say({ id, return: execute === 'query-status' ? { status: 'running' } : execute === 'human-monitor-command' ? '' : {} })
      if (execute === 'system_powerdown' && !existsSync(stays)) client.end(() => process.exit())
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
    // Kovo sees that the process has ended, and removes its pidfile, before this process gets the `exit` event.
    world.settled = async () => {
      if (!existsSync(vm.pidfile)) await ended
    }
    const start = () => {
      const args = ['-e', FAKE_QEMU, vm.qmpSocket, stays, vm.disk]
      const { child } = startForTest(t, process.execPath, args, { cwd: tmpdir(), env: process.env })
      qemu = child
      ended = new Promise(resolve => {
        child.once('exit', () => {
          world.on = false
          world.did.push('the machine stopped')
          resolve()
        })
      })
      writeFileSync(vm.pidfile, `${child.pid}\n`)
      world.on = true
    }
    writeFileSync(vm.runState, JSON.stringify({ sshPort: 2222, accel: 'kvm', forwards: [] }))
    writeFileSync(vm.dockerSocket, '')
    start()
    world.ready = async () => {
      while (!existsSync(vm.qmpSocket)) await delay(5, undefined, { signal: t.signal })
    }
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
        if (!existsSync(stays)) qemu.kill('SIGKILL')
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
        world.on = true
        put(p.kovoSocket)
      }
      if (args[0] === 'stop') {
        if (world.stops !== true) return failed('level=fatal msg="VM is busy"')
        world.did.push('the machine stopped')
        world.on = false
        rmSync(p.kovoSocket, { force: true })
      }
      if (args[0] === 'status') return world.on ? ok() : failed('not running')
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
        const kovo = !args.includes('--running') || world.on
        return ok([...'Ubuntu\r\n', ...(kovo ? 'kovo\r\n' : '')].join('\0'))
      }
      if (args[0] === '--terminate') {
        assert.equal(args[1], 'kovo', "never the user's own distros")
        if (world.stops !== true) return failed('Error code: Wsl/Service/E_UNEXPECTED')
        world.did.push('the machine stopped')
        world.on = false
        return ok()
      }
      assert.deepEqual(args.slice(0, 2), ['-d', 'kovo'], 'never `wsl --shutdown`')
      // Any command in the distro starts it.
      if (!world.on) world.did.push('the machine started')
      world.on = true
      if (args.includes('docker')) return docker(args.slice(args.indexOf('docker') + 1))
      if (input.startsWith('exec 9>')) world.did.push('its Docker stopped')
      return ok()
    }
    return (cmd, args, options) => {
      if (cmd === 'wsl') return wsl(args, options?.input)
      if (cmd === 'powershell') return ok('KOVO_LISTED=Ubuntu\r\nKOVO_LISTED=kovo\r\n')
      return cmd === 'reg' ? ok() : failed('not found')
    }
  })
}

const SYSTEMS = {
  Linux: { make: linux, machine: "Kovo's virtual machine", skip: process.platform !== 'linux' },
  macOS: { make: mac, machine: "Kovo's virtual machine", skip: false },
  Windows: { make: windows, machine: "Kovo's WSL distro", skip: false },
}

for (const [system, { make, machine, skip }] of Object.entries(SYSTEMS)) {
  const ready = async t => {
    const pc = make(t)
    await pc.world.ready?.()
    return pc
  }

  test(
    `${system}: kovo down stops the machine last, says so, and kovo up starts it again`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      const down = await cli('down')
      assert.equal(down.code, 0, down.said)
      const own = system === 'Windows' ? ['its Docker stopped'] : []
      assert.deepEqual(world.did, [
        'Kovo stopped',
        'the lab stopped',
        ...own,
        'the machine stopped',
      ])
      assert.equal(world.on, false)
      assert.ok(down.said.includes(`Stopped ${machine} too: `), down.said)
      assert.match(down.said, /The next start of Kovo takes a little longer/)

      world.did.length = 0
      const up = await cli('up', '--no-wait')
      assert.equal(up.code, 0, up.said)
      assert.deepEqual(world.did, ['the machine started', 'Kovo started'])
      assert.ok(up.said.includes(`Starting ${machine}, which \`kovo down\` stopped`), up.said)

      // Once more: nothing of the first time is left.
      world.did.length = 0
      assert.equal((await cli('down')).code, 0)
      assert.equal(world.did.at(-1), 'the machine stopped')
    },
  )

  test(
    `${system}: no command calls the stopped machine a fault, and none that only looks starts it`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      assert.equal((await cli('down')).code, 0)
      const off = `Kovo is off since \`kovo down\`, and so is ${machine}`
      for (const [args, code] of [
        [['down'], 0],
        [['down', '--json'], 0],
        [['status', '--json'], 0],
        [['status', '--url', 'http://127.0.0.1:8000', '--json'], 1],
        [['doctor'], 0],
        [['doctor', '--json'], 0],
        [['logs'], 0],
        [['logs', '--json'], 0],
        [['login', '--json'], 1],
      ]) {
        const answer = await cli(...args)
        const what = `kovo ${args.join(' ')}: ${answer.said}`
        assert.equal(world.on, false, what)
        assert.equal(answer.code, code, what)
        assert.ok(answer.said.includes(off), what)
        assert.doesNotMatch(answer.said, FAULT, what)
      }
      const doctor = (await cli('doctor', '--json')).envelope
      assert.equal(doctor.status, 'ok')
      assert.deepEqual(doctor.remediation, [])
    },
  )

  test(
    `${system}: with the machine off, kovo doctor says what it did not check, and calls none of it passed`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      assert.equal((await cli('down')).code, 0)
      world.calls.length = 0
      const { code, envelope } = await cli('doctor', '--json')
      assert.deepEqual([code, envelope.data.ok], [0, true])
      const unchecked = envelope.data.checks.filter(c => c.detail === 'not checked: Kovo is off')
      const asked = [
        'docker',
        'docker-api',
        'compose',
        'buildx',
        'health',
        'isolation',
        'scan-worker',
      ]
      for (const id of asked) {
        const row = unchecked.find(c => c.id === id)
        assert.equal(row?.status, 'WARN', id)
      }
      assert.equal(unchecked.find(c => c.id === 'docker').required, true)
      // What passed was looked at.
      const passed = envelope.data.checks.filter(c => c.status === 'PASS').map(c => c.id)
      assert.deepEqual(passed.sort(), ['local-lab', 'node', 'stack-files'])
      assert.ok(!world.calls.some(call => /\bdocker\b.* info\b/.test(call)), world.calls.join('\n'))
      assert.doesNotMatch(envelope.data.message, /all required checks passed/)
      assert.match(envelope.data.message, /What needs Kovo on was not checked/)

      const { said } = await cli('doctor')
      assert.match(said, /WARN +Docker CLI & daemon +not checked: Kovo is off/)
      assert.doesNotMatch(said, /all required checks passed/)
    },
  )

  test(
    `${system}: something that is not Kovo's keeps the machine on, by name, until it has ended`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      world.containers.set('my-registry', { [PROJECT]: 'mine' })
      const down = await cli('down', '--json')
      assert.equal(down.code, 0, down.said)
      assert.equal(world.on, true)
      assert.deepEqual(world.did, ['Kovo stopped', 'the lab stopped'])
      assert.match(
        down.envelope.data.message,
        /still runs and uses memory, because something that is not Kovo's runs in it: my-registry\. Once that has ended, run `kovo down` again\./,
      )
      // It is on, so nobody says that it is off.
      assert.doesNotMatch((await cli('logs', '--json')).said, /is off since/)

      world.containers.delete('my-registry')
      assert.equal((await cli('down')).code, 0)
      assert.equal(world.on, false)
    },
  )

  test(
    `${system}: what a stopped scan left behind does not keep the machine on`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      world.containers.set('worker-1', { 'dev.kovo.run': 'r-1', 'kovo.owner_pid': '7' })
      assert.equal((await cli('down')).code, 0)
      assert.equal(world.on, false)
    },
  )

  test(
    `${system}: a machine that does not stop is an error that says what it costs, and the next try works`,
    { skip },
    async t => {
      const { cli, world } = await ready(t)
      world.stops = 'refuses'
      const down = await cli('down', '--json')
      assert.equal(down.code, 1, down.said)
      assert.equal(down.envelope.status, 'error')
      const { message } = down.envelope.data
      assert.ok(
        message.includes(
          `Kovo and the labs were stopped, but ${machine} still runs and uses memory: `,
        ),
        message,
      )
      assert.doesNotMatch(message, /its memory is free|gives its memory back/)
      assert.match(down.envelope.remediation[0].message, /Run `kovo down` again/)

      world.stops = true
      const again = await cli('down')
      assert.equal(again.code, 0, again.said)
      assert.equal(world.on, false)
    },
  )

  test(
    `${system}: a lab that does not stop, a silent Docker and a Kovo job at work leave the machine on`,
    { skip },
    async t => {
      const busy = await ready(t)
      const job = { schema: 'kovo.job/v1', pid: process.pid, identity: null, startedAt: Date.now() }
      const progress = { label: 'starting', step: 0, total: null }
      publishJob(busy.home, 'start', { ...job, task: { kind: 'start' }, kind: 'running', progress })
      const during = await busy.cli('down')
      assert.equal(during.code, 0, during.said)
      assert.match(during.said, /another Kovo command works in it/)
      assert.equal(busy.world.on, true)

      const silent = await ready(t)
      silent.world.silent = true
      assert.equal((await silent.cli('down')).code, 1)
      assert.equal(silent.world.on, true)
    },
  )
}

/** Another Kovo home on the user's own Docker, which runs while Kovo's machine is off. */
function homeOnSystemDocker({ homedir, world }) {
  const home = join(homedir, 'other-kovo')
  mkdirSync(home)
  materializeStack(home, { now: Date.now })
  world.system = { containers: new Map([['kovo-kovo-1', { [PROJECT]: 'kovo' }]]), did: [] }
  return home
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  if (system === 'Windows') continue // Kovo there has one Docker for every home.
  test(
    `${system}: with the machine off, kovo down --dir stops a stack that runs on the system's Docker`,
    { skip },
    async t => {
      const pc = make(t)
      await pc.world.ready?.()
      const { cli, world } = pc
      assert.equal((await cli('down')).code, 0)
      const other = homeOnSystemDocker(pc)
      for (const command of ['logs', 'login', 'doctor', 'status']) {
        const answer = await cli(command, '--dir', other, '--json')
        assert.doesNotMatch(answer.said, /is off since/, command)
      }
      const down = await cli('down', '--dir', other, '--json')
      assert.equal(down.code, 0, down.said)
      assert.doesNotMatch(down.said, /nothing to stop/)
      assert.deepEqual(world.system.did, ['Kovo stopped'])
      assert.equal(world.on, false, 'the machine stays off')
      // The home whose stack is in the machine is still off.
      assert.match((await cli('down')).said, /nothing to stop/)
    },
  )
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  if (system === 'Windows') continue // Kovo there has one Docker for every home.
  test(
    `${system}: with the machine off, kovo doctor --dir finds that the other home's Docker is broken`,
    { skip },
    async t => {
      const pc = make(t)
      await pc.world.ready?.()
      assert.equal((await pc.cli('down')).code, 0)
      const other = homeOnSystemDocker(pc)
      pc.world.system.broken = true
      const doctor = await pc.cli('doctor', '--dir', other, '--json')
      assert.equal(doctor.code, 1, doctor.said)
      const docker = doctor.envelope.data.checks.find(c => c.id === 'docker')
      assert.deepEqual([docker.required, docker.status], [true, 'FAIL'], doctor.said)
      assert.doesNotMatch(doctor.said, /is off since|Kovo is off/)
      // The home whose stack was in the machine is off, not broken.
      const own = await pc.cli('doctor', '--json')
      assert.equal(own.code, 0, own.said)
      assert.match(own.envelope.data.message, /is off since/)
      assert.equal(pc.world.on, false)
    },
  )
}

test(
  'Linux: with the machine off, a home set up on native Docker is not called off',
  { skip: SYSTEMS.Linux.skip },
  async t => {
    const pc = linux(t)
    await pc.world.ready()
    assert.equal((await pc.cli('down')).code, 0)
    const other = homeOnSystemDocker(pc)
    const runtime = { setting: 'native', engine: 'native' }
    saveSetupState(other, { ...initialSetupState(0), runtime })
    const answer = await pc.cliIn({ KOVO_HOME: other }, 'logs', '--json')
    assert.doesNotMatch(answer.said, /is off since/)
    assert.equal(pc.world.on, false)
  },
)

test("a Docker without a machine of Kovo's own runs on after kovo down", async t => {
  const h = harness(t)
  put(stackPaths(h.home).compose, 'services: {}\n')
  const calls = []
  const runner = async (cmd, args) => {
    calls.push([cmd, ...args].join(' '))
    return ok()
  }
  const down = await h.cli(['down'], { runner })
  assert.equal(down.code, 0, down.stderr)
  assert.doesNotMatch(down.stderr, /machine|distro/)
  assert.ok(
    calls.every(call => /^docker /.test(call)),
    calls.join('\n'),
  )
})

test('kovo lab boot after kovo down starts Kovo with its machine first, once', async t => {
  const h = harness(t)
  const started = []
  const setup = {
    enableLocalLab: async () => {
      started.push('Kovo')
      rmSync(join(h.home, 'run', 'machine.stopped-by-down'))
      return { kind: 'enabled' }
    },
  }
  const ready = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'], { setup })
  assert.equal(ready.code, 0, ready.stdout)
  assert.deepEqual(started, [], 'control: Kovo runs')
  put(join(h.home, 'run', 'machine.stopped-by-down'))
  for (let i = 0; i < 2; i++) {
    const boot = await h.cli(['lab', 'boot', '--json'], { setup, runner: async () => failed() })
    assert.equal(boot.code, 0, boot.stdout)
    assert.deepEqual(started, ['Kovo'])
  }
})
