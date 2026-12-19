/**
 * `@kovo-sh/cli` Linux Kovo VM lifecycle (hermetic): exec, fs, the QMP socket and the NoCloud seed server are all
 * faked, so no QEMU, ssh, /dev/kvm, network or real home directory is touched. Covers the KVM probe, first boot vs
 * disk reuse, attaching to a running VM, status, live port forwards, stop and remove.
 */
import assert from 'node:assert/strict'
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { userInfo } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const vm: any = await import(pathToFileURL(join(PKG_DIR, 'src/runtime/linux-vm.mjs')).href)
const qmp: any = await import(pathToFileURL(join(PKG_DIR, 'src/runtime/qmp.mjs')).href)

const HOME = '/fakehome/alice'
const P = vm.vmPaths(HOME)
const PID = 4242
const SSH_PORT = 2222
const SEED_PORT = 18080
const ARTIFACTS = {
  kind: 'ready',
  qemu: {
    argv: ['/k/musl/ld', '--library-path', '/k/lib', '/k/bin/qemu-system-x86_64'],
    env: { QEMU_MODULE_DIR: '/k/mod' },
  },
  qemuImg: { argv: ['/k/musl/ld', '--library-path', '/k/lib', '/k/bin/qemu-img'], env: {} },
  baseImage: '/fakehome/alice/.kovo/runtime/vm/alpine.qcow2',
  firmware: '/fakehome/alice/.kovo/runtime/vm/usr/share/qemu',
}
const OPTS = { cpus: 2, memoryMb: 2048, diskGb: 20 }

type Exec = { code: number; stdout: string; stderr: string }
type Call = { cmd: string; args: string[]; env?: Record<string, string | undefined> }
const ok = (stdout = ''): Exec => ({ code: 0, stdout, stderr: '' })
const fail = (stderr: string, code = 1): Exec => ({ code, stdout: '', stderr })

type World = {
  files: Map<string, string>
  modes: Map<string, number>
  kvm: 'ok' | 'EACCES' | 'ENOENT'
  /** ssh readiness checks that fail before Docker answers (Infinity = never). */
  dockerFailures: number
  /** ssh login probes the guest's sshd refuses (Infinity = never accepts), and what ssh prints then. */
  loginFailures: number
  loginError: Exec
  /** Every ctx.sleep, so tests bound the wall time a failure takes. */
  sleptMs: number
  qmpStatus: string
  acpiWorks: boolean
  hmpReply: string
  forwardUp: boolean
  calls: Call[]
  qmpCommands: { execute: string; arguments?: any }[]
  seeds: Record<string, string>[]
  seedsClosed: number
  progress: string[]
  logs: string[]
}

function world(overrides: Partial<World> = {}): World {
  return {
    files: new Map(),
    modes: new Map(),
    kvm: 'ok',
    dockerFailures: 1,
    loginFailures: 0,
    loginError: fail('kex_exchange_identification: Connection closed by remote host', 255),
    sleptMs: 0,
    qmpStatus: 'running',
    acpiWorks: true,
    hmpReply: '',
    forwardUp: false,
    calls: [],
    qmpCommands: [],
    seeds: [],
    seedsClosed: 0,
    progress: [],
    logs: [],
    ...overrides,
  }
}

const errno = (code: string) => Object.assign(new Error(code), { code })
const procCmdline = `/proc/${PID}/cmdline`

function fakeQmpStream(w: World) {
  const s: any = new EventEmitter()
  const reply = (msg: object) =>
    setImmediate(() => s.emit('data', Buffer.from(`${JSON.stringify(msg)}\n`)))
  reply({ QMP: { version: {}, capabilities: [] } })
  s.write = (text: string) => {
    const msg = JSON.parse(text)
    w.qmpCommands.push(msg)
    switch (msg.execute) {
      case 'qmp_capabilities':
        return reply({ return: {} })
      case 'query-status':
        return reply({ return: { status: w.qmpStatus, running: w.qmpStatus === 'running' } })
      case 'system_powerdown':
        if (w.acpiWorks) w.files.delete(procCmdline)
        reply({ event: 'POWERDOWN', timestamp: {} })
        return reply({ return: {} })
      case 'human-monitor-command':
        return reply({ return: w.hmpReply })
      default:
        return reply({ error: { class: 'CommandNotFound', desc: msg.execute } })
    }
  }
  s.destroy = () => {}
  return s
}

function ctx(w: World) {
  const has = (path: string) =>
    w.files.has(path) || [...w.files.keys()].some(k => k.startsWith(`${path}/`)) || path === P.vm
  const exec = async (
    cmd: string,
    args: string[],
    opts: { env?: Record<string, string | undefined> } = {},
  ) => {
    w.calls.push({ cmd, args, env: opts.env })
    if (cmd === '/k/musl/ld' && args[2] === '/k/bin/qemu-img') {
      w.files.set(args.at(-2)!, 'qcow2 overlay')
      return ok()
    }
    if (cmd === '/k/musl/ld' && args[2] === '/k/bin/qemu-system-x86_64') {
      w.files.set(P.pidfile, `${PID}\n`)
      w.files.set(procCmdline, ['qemu-system-x86_64', ...args].join('\0'))
      return ok()
    }
    if (cmd === 'kill') {
      w.files.delete(procCmdline)
      return ok()
    }
    if (cmd === 'sh') {
      assert.ok(args.includes('-L'))
      w.forwardUp = true
      w.files.set(P.dockerSocket, '')
      w.files.set(P.sshControl, '')
      return ok()
    }
    if (cmd === 'ssh') {
      if (args.includes('-V')) return ok()
      const op = args[args.indexOf('-O') + 1]
      if (args.includes('-O') && op === 'check') return w.forwardUp ? ok() : fail('No ControlPath')
      if (args.includes('-O') && op === 'exit') {
        w.forwardUp = false
        return ok()
      }
      const remote = args.at(-1)!
      if (remote === 'true') {
        if (w.loginFailures > 0) {
          w.loginFailures--
          return w.loginError
        }
        return ok()
      }
      if (remote.startsWith('docker info')) {
        if (w.dockerFailures > 0) {
          w.dockerFailures--
          return fail('Connection refused', 255)
        }
        return ok('29.1.0\n5.8.1\n')
      }
      if (remote === 'chronyc -a makestep') return ok('200 OK')
    }
    throw new Error(`unexpected exec ${cmd} ${args.join(' ')}`)
  }
  return {
    exec,
    homedir: HOME,
    sleep: async (ms: number) => void (w.sleptMs += ms),
    log: (line: string) => w.logs.push(line),
    fs: {
      readFile: async (path: string) => {
        const v = w.files.get(path)
        if (v === undefined) throw errno('ENOENT')
        return v
      },
      writeFile: async (path: string, data: string, opts?: { mode?: number }) => {
        w.files.set(path, String(data))
        if (opts?.mode !== undefined) w.modes.set(path, opts.mode)
      },
      mkdir: async () => undefined,
      rm: async (path: string) => {
        for (const k of [...w.files.keys()])
          if (k === path || k.startsWith(`${path}/`)) w.files.delete(k)
      },
      access: async (path: string) => {
        if (!has(path)) throw errno('ENOENT')
      },
      chmod: async (path: string, mode: number) => {
        if (!w.files.has(path)) throw errno('ENOENT')
        w.modes.set(path, mode)
      },
      open: async (path: string, flags: string) => {
        assert.equal(path, '/dev/kvm')
        assert.equal(flags, 'r+')
        if (w.kvm !== 'ok') throw errno(w.kvm)
        return { close: async () => {} }
      },
    },
    net: {
      connectUnix: async (path: string) => {
        assert.equal(path, P.qmpSocket)
        if (!w.files.has(procCmdline)) throw errno('ECONNREFUSED')
        return fakeQmpStream(w)
      },
      serveHttp: async (routes: Record<string, string>) => {
        w.seeds.push(routes)
        return { port: SEED_PORT, close: async () => void w.seedsClosed++ }
      },
      freeLoopbackPort: async () => SSH_PORT,
    },
  }
}

const start = (w: World) =>
  vm.startVm(ctx(w), ARTIFACTS, { ...OPTS, onProgress: (m: string) => w.progress.push(m) })
const qemuLaunch = (w: World) => w.calls.find(c => c.args[2] === '/k/bin/qemu-system-x86_64')
const qemuImgCalls = (w: World) => w.calls.filter(c => c.args[2] === '/k/bin/qemu-img')
const argAfter = (args: string[], flag: string) => args.filter((_, i) => args[i - 1] === flag)

test('probeKvm opens /dev/kvm read-write and maps EACCES / ENOENT to plain reasons', async () => {
  assert.deepEqual(await vm.probeKvm(ctx(world())), { kind: 'kvm' })
  const denied = await vm.probeKvm(ctx(world({ kvm: 'EACCES' })))
  assert.equal(denied.kind, 'no_kvm')
  const user = userInfo().username
  assert.ok(denied.reason.includes(`\`sudo usermod -aG kvm ${user}\` once`), denied.reason)
  assert.ok(denied.reason.includes(`start a new login shell (\`su - ${user}\`)`), denied.reason)
  assert.doesNotMatch(denied.reason, /\$USER/)
  const absent = await vm.probeKvm(ctx(world({ kvm: 'ENOENT' })))
  assert.equal(absent.kind, 'no_kvm')
  assert.match(absent.reason, /virtualization/)
})

test('first boot creates an overlay disk, provisions via a loopback NoCloud seed and forwards the Docker socket', async () => {
  const w = world()
  assert.deepEqual(await vm.vmStatus(ctx(w)), { kind: 'absent' })
  const r = await start(w)
  assert.deepEqual(r, {
    kind: 'running',
    dockerHost: `unix://${P.dockerSocket}`,
    qmpSocket: P.qmpSocket,
    pid: PID,
  })

  const [img] = qemuImgCalls(w)
  assert.deepEqual(img.args.slice(3), [
    'create',
    '-f',
    'qcow2',
    '-F',
    'qcow2',
    '-b',
    ARTIFACTS.baseImage,
    P.disk,
    '20G',
  ])

  const launch = qemuLaunch(w)!
  assert.deepEqual(launch.env, ARTIFACTS.qemu.env)
  assert.deepEqual(launch.args.slice(0, 3), ARTIFACTS.qemu.argv.slice(1))
  assert.deepEqual(argAfter(launch.args, '-accel'), ['kvm'])
  assert.ok(launch.args.includes('-daemonize'))
  assert.deepEqual(argAfter(launch.args, '-pidfile'), [P.pidfile])
  // The firmware is QEMU's data directory: `-L` searches it; `-bios <dir>` fails on every host.
  assert.deepEqual(argAfter(launch.args, '-L'), [ARTIFACTS.firmware])
  assert.deepEqual(argAfter(launch.args, '-bios'), [])
  assert.deepEqual(argAfter(launch.args, '-netdev'), [
    `user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22`,
  ])
  assert.ok(argAfter(launch.args, '-device').includes('virtio-balloon-pci,free-page-reporting=on'))
  assert.deepEqual(argAfter(launch.args, '-qmp'), [`unix:${P.qmpSocket},server=on,wait=off`])
  assert.ok(argAfter(launch.args, '-chardev')[0].includes(`path=${P.serialLog}`))
  assert.deepEqual(argAfter(launch.args, '-smbios'), [
    `type=1,serial=ds=nocloud;s=http://10.0.2.2:${SEED_PORT}/`,
  ])
  // Docker is never on host TCP; every host forward binds loopback.
  for (const c of w.calls)
    for (const a of c.args) assert.doesNotMatch(a, /0\.0\.0\.0|tcp:\/\/|:2375/)

  // The seed carries the public key only, and the server is closed once Docker answers.
  assert.equal(w.seeds.length, 1)
  assert.equal(w.seedsClosed, 1)
  const pub = w.files.get(P.sshPub)!.trim()
  assert.match(pub, /^ssh-ed25519 \S+ kovo-vm$/)
  const userData = w.seeds[0]['/user-data']
  assert.ok(userData.startsWith('#cloud-config\n'))
  const cloud = JSON.parse(userData.slice('#cloud-config\n'.length))
  assert.ok(cloud.packages.includes('docker') && cloud.packages.includes('docker-cli-compose'))
  assert.ok(cloud.packages.includes('chrony'))
  assert.equal(cloud.write_files[0].content.trim(), pub)
  for (const body of Object.values(w.seeds[0])) assert.doesNotMatch(body, /PRIVATE KEY/)
  assert.match(w.seeds[0]['/meta-data'], /"instance-id":"kovo-/)

  assert.equal(w.modes.get(P.sshKey), 0o600)
  assert.ok(w.files.get(P.sshKey)!.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----'))
  assert.ok(w.files.has(P.provisioned))

  const fwd = w.calls.find(c => c.cmd === 'sh')!
  assert.ok(fwd.args.includes(`${P.dockerSocket}:/var/run/docker.sock`))
  assert.ok(fwd.args.includes('StreamLocalBindMask=0177'))
  assert.ok(fwd.args.includes('ExitOnForwardFailure=yes'))
  assert.ok(fwd.args.includes(`UserKnownHostsFile=${P.knownHosts}`))
  assert.equal(w.modes.get(P.dockerSocket), 0o600)
  assert.deepEqual(await vm.vmStatus(ctx(w)), r)
})

test('without KVM the VM boots on TCG and the progress says it is slow', async () => {
  const w = world({ kvm: 'EACCES' })
  assert.equal((await start(w)).kind, 'running')
  const launch = qemuLaunch(w)!
  assert.deepEqual(argAfter(launch.args, '-accel'), ['tcg,thread=multi'])
  assert.deepEqual(argAfter(launch.args, '-cpu'), ['max'])
  assert.ok(w.progress.some(m => /SLOW software emulation/.test(m)))
})

test('a later start reuses the provisioned disk and key and serves the same seed again', async () => {
  const w = world()
  await start(w)
  const key = w.files.get(P.sshKey)
  assert.deepEqual(await vm.stopVm(ctx(w)), { kind: 'stopped', how: 'powerdown' })
  assert.deepEqual(await vm.vmStatus(ctx(w)), { kind: 'stopped' })
  w.calls.length = 0
  w.dockerFailures = 2
  const r = await start(w)
  assert.equal(r.kind, 'running')
  assert.equal(qemuImgCalls(w).length, 0)
  // Without the seed, cloud-init probes EC2 metadata for minutes before sshd starts (the VM never came back).
  assert.deepEqual(argAfter(qemuLaunch(w)!.args, '-smbios'), [
    `type=1,serial=ds=nocloud;s=http://10.0.2.2:${SEED_PORT}/`,
  ])
  assert.equal(w.seeds.length, 2)
  assert.equal(w.seedsClosed, 2)
  // Same instance-id: cloud-init does not re-provision (or regenerate the pinned host keys).
  assert.deepEqual(w.seeds[1], w.seeds[0])
  assert.equal(w.files.get(P.sshKey), key)
})

test('the seed unlocks root key login every boot, permits the socket forward and starts cgroups before Docker', () => {
  const seed = vm.cloudInitSeed({ instanceId: 'kovo-x', publicKey: 'ssh-ed25519 AAAA kovo-vm' })
  const cloud = JSON.parse(seed['/user-data'].slice('#cloud-config\n'.length))
  assert.equal(cloud.disable_root, false)
  // bootcmd runs on every boot, before sshd: OpenSSH refuses the image's locked `root:!*` even with a key.
  assert.deepEqual(cloud.bootcmd, [['sed', '-i', 's/^root:!/root:/', '/etc/shadow']])
  const dropIn = cloud.write_files.find(
    (f: any) => f.path === '/etc/ssh/sshd_config.d/10-kovo.conf',
  )
  assert.match(dropIn.content, /^AllowTcpForwarding local$/m)
  assert.match(dropIn.content, /^AllowStreamLocalForwarding local$/m)
  const run = cloud.runcmd.map((c: string[]) => c.join(' '))
  assert.ok(run.includes('rc-update add cgroups boot'))
  assert.ok(run.includes('rc-update add docker default'))
  const at = (cmd: string) => run.indexOf(cmd)
  assert.ok(
    at('rc-service cgroups start') >= 0 &&
      at('rc-service cgroups start') < at('rc-service docker start'),
  )
  assert.ok(at('rc-service sshd restart') > at('rc-service docker start'))
})

test('a guest whose sshd refuses Kovo fails within minutes and reports the real ssh error', async () => {
  const w = world({ loginFailures: Infinity })
  const r = await start(w)
  assert.equal(r.kind, 'failed')
  assert.match(r.reason, /did not accept Kovo's ssh login after 60 attempts/)
  assert.match(
    r.reason,
    /last ssh error: exit 255: kex_exchange_identification: Connection closed by remote host/,
  )
  assert.ok(w.sleptMs <= 3 * 60_000, `waited ${w.sleptMs} ms`)
  // Never polled Docker, and the VM is stopped for a fresh retry.
  assert.ok(!w.calls.some(c => c.cmd === 'ssh' && c.args.at(-1)!.startsWith('docker info')))
  assert.ok(!w.files.has(procCmdline))
  // ssh logs "Connection closed by ..." at INFO; ERROR hid it and the reason read "none".
  for (const c of w.calls.filter(c => c.cmd === 'ssh' && c.args.includes('-p')))
    assert.deepEqual(
      argAfter(c.args, '-o').filter(o => o.startsWith('LogLevel=')),
      ['LogLevel=INFO'],
    )

  const silent = world({ loginFailures: Infinity, loginError: fail('', 255) })
  const quiet = await start(silent)
  assert.match(quiet.reason, /last ssh error: exit 255 with no output/)
  assert.doesNotMatch(quiet.reason, /none/)
})

test('login succeeds while Docker is still installing: the login budget does not cut the Docker wait', async () => {
  const w = world({ loginFailures: 3, dockerFailures: 200 })
  assert.equal((await start(w)).kind, 'running')
})

test('starting an already-running VM resyncs its clock and reuses the forward without relaunching QEMU', async () => {
  const w = world()
  await start(w)
  w.calls.length = 0
  const r = await start(w)
  assert.equal(r.kind, 'running')
  assert.equal(qemuLaunch(w), undefined)
  assert.ok(w.calls.some(c => c.cmd === 'ssh' && c.args.at(-1) === 'chronyc -a makestep'))
  assert.equal(w.calls.filter(c => c.cmd === 'sh').length, 0)
  // A dropped forward is re-established on the next start.
  w.forwardUp = false
  assert.equal((await start(w)).kind, 'running')
  assert.equal(w.calls.filter(c => c.cmd === 'sh').length, 1)
})

test('a first boot whose Docker never answers fails, stops the VM and starts fresh next time', async () => {
  const w = world({ dockerFailures: Infinity })
  w.files.set(P.serialLog, 'boot line 1\ncloud-init: apk failed\n')
  const r = await start(w)
  assert.equal(r.kind, 'failed')
  assert.match(r.reason, /did not come up after 300 attempts/)
  assert.match(r.reason, /last error: exit 255: Connection refused/)
  assert.match(r.reason, /apk failed/)
  assert.equal(r.remediation[0].command, 'kovo setup --json')
  assert.ok(!w.files.has(P.provisioned))
  assert.ok(!w.files.has(procCmdline))
  assert.equal(w.seedsClosed, 1)
  w.dockerFailures = 0
  w.calls.length = 0
  assert.equal((await start(w)).kind, 'running')
  assert.equal(qemuImgCalls(w).length, 1)
  assert.equal(w.seeds.length, 2)
})

test('vmStatus reports a stale pidfile as stopped and a paused VM as degraded', async () => {
  const w = world()
  await start(w)
  w.qmpStatus = 'paused'
  assert.deepEqual(await vm.vmStatus(ctx(w)), {
    kind: 'degraded',
    pid: PID,
    reason: 'the VM is paused',
  })
  w.files.set(procCmdline, 'some-other-process\0')
  assert.deepEqual(await vm.vmStatus(ctx(w)), { kind: 'stopped' })
})

test('forwardPort adds a loopback-only hostfwd over QMP, is idempotent, re-points and surfaces HMP errors', async () => {
  const w = world()
  assert.equal((await vm.forwardPort(ctx(w), { hostPort: 8080, guestPort: 80 })).kind, 'failed')
  await start(w)
  const hmp = () =>
    w.qmpCommands
      .filter(c => c.execute === 'human-monitor-command')
      .map(c => c.arguments['command-line'])
  assert.deepEqual(await vm.forwardPort(ctx(w), { hostPort: 8080, guestPort: 80 }), { kind: 'ok' })
  assert.deepEqual(hmp(), ['hostfwd_add net0 tcp:127.0.0.1:8080-:80'])
  assert.deepEqual(await vm.forwardPort(ctx(w), { hostPort: 8080, guestPort: 80 }), { kind: 'ok' })
  assert.equal(hmp().length, 1)
  assert.deepEqual(await vm.forwardPort(ctx(w), { hostPort: 8080, guestPort: 81 }), { kind: 'ok' })
  assert.deepEqual(hmp().slice(1), [
    'hostfwd_remove net0 tcp:127.0.0.1:8080',
    'hostfwd_add net0 tcp:127.0.0.1:8080-:81',
  ])
  w.hmpReply = "Could not set up host forwarding rule 'tcp:127.0.0.1:9000-:90'"
  const bad = await vm.forwardPort(ctx(w), { hostPort: 9000, guestPort: 90 })
  assert.equal(bad.kind, 'failed')
  assert.match(bad.reason, /Could not set up host forwarding rule/)
  assert.equal((await vm.forwardPort(ctx(w), { hostPort: 0, guestPort: 90 })).kind, 'failed')
})

test('stopVm powers down gracefully, kills after the grace period, and is a no-op when not running', async () => {
  const w = world()
  await start(w)
  assert.deepEqual(await vm.stopVm(ctx(w)), { kind: 'stopped', how: 'powerdown' })
  assert.ok(w.qmpCommands.some(c => c.execute === 'system_powerdown'))
  assert.ok(w.calls.some(c => c.cmd === 'ssh' && c.args.includes('exit')))
  for (const f of [P.qmpSocket, P.pidfile, P.runState, P.sshControl, P.dockerSocket])
    assert.ok(!w.files.has(f), f)
  assert.ok(!w.calls.some(c => c.cmd === 'kill'))

  await start(w)
  w.acpiWorks = false
  assert.deepEqual(await vm.stopVm(ctx(w)), { kind: 'stopped', how: 'killed' })
  assert.deepEqual(w.calls.find(c => c.cmd === 'kill')!.args, ['-KILL', String(PID)])
  assert.deepEqual(await vm.stopVm(ctx(w)), { kind: 'stopped', how: 'not_running' })
})

test('removeVm deletes only the VM directory and the run files it created', async () => {
  const w = world()
  const keep = [
    join(HOME, '.kovo', 'cli', 'package.json'),
    join(HOME, '.kovo', 'run', 'dockerd.pid'),
    P.serialLog,
  ]
  for (const f of keep) w.files.set(f, 'keep')
  await start(w)
  const r = await vm.removeVm(ctx(w))
  assert.equal(r.kind, 'removed')
  assert.ok(r.removed.includes(P.vm))
  assert.ok(![...w.files.keys()].some(k => k.startsWith(`${P.vm}/`)))
  for (const f of keep) assert.ok(w.files.has(f), f)
  assert.deepEqual(await vm.vmStatus(ctx(w)), { kind: 'absent' })
})

test('generateSshKeypair emits an openssh-key-v1 private key whose ed25519 seed matches the public line', () => {
  const { privateKey, publicKey } = vm.generateSshKeypair('kovo-vm')
  const b64 = privateKey
    .split('\n')
    .filter((l: string) => l && !l.startsWith('-----'))
    .join('')
  const body = Buffer.from(b64, 'base64')
  assert.equal(body.subarray(0, 15).toString('latin1'), 'openssh-key-v1\0')
  let off = 15
  const str = () => {
    const n = body.readUInt32BE(off)
    const v = body.subarray(off + 4, off + 4 + n)
    off += 4 + n
    return v
  }
  assert.equal(str().toString(), 'none')
  assert.equal(str().toString(), 'none')
  assert.equal(str().length, 0)
  assert.equal(body.readUInt32BE(off), 1)
  off += 4
  const pubBlob = str()
  assert.equal(publicKey, `ssh-ed25519 ${pubBlob.toString('base64')} kovo-vm`)
  const section = str()
  assert.equal(section.length % 8, 0)
  assert.equal(off, body.length)
  assert.ok(section.subarray(0, 4).equals(section.subarray(4, 8)))
  const raw = section.subarray(8 + 4 + 11 + 4 + 32 + 4, 8 + 4 + 11 + 4 + 32 + 4 + 64)
  const x = raw.subarray(32).toString('base64url')
  const d = raw.subarray(0, 32).toString('base64url')
  assert.equal(x, pubBlob.subarray(4 + 11 + 4).toString('base64url'))
  const priv = createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', d, x }, format: 'jwk' })
  const sig = sign(null, Buffer.from('kovo'), priv)
  assert.ok(
    verify(
      null,
      Buffer.from('kovo'),
      createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' }),
      sig,
    ),
  )
})

test('QMP session skips events, maps error replies and fails closed on a closed stream', async () => {
  const w = world()
  w.files.set(procCmdline, 'x')
  const opened = await qmp.openQmpSession(fakeQmpStream(w))
  assert.equal(opened.kind, 'ok')
  assert.deepEqual(await opened.session.execute('system_powerdown'), { kind: 'ok', value: {} })
  const missing = await opened.session.execute('no-such-command')
  assert.deepEqual(missing, { kind: 'error', reason: 'CommandNotFound: no-such-command' })
  w.hmpReply = 'Error: bad rule'
  assert.deepEqual(await qmp.humanMonitorCommand(opened.session, 'hostfwd_add x'), {
    kind: 'error',
    reason: 'Error: bad rule',
  })
  opened.session.close()

  const dead: any = new EventEmitter()
  dead.write = () => {}
  dead.destroy = () => {}
  setImmediate(() => dead.emit('close'))
  const closed = await qmp.openQmpSession(dead)
  assert.deepEqual(closed, { kind: 'error', reason: 'QMP connection closed' })
})
