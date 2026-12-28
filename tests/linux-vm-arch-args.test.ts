/**
 * The Kovo VM's QEMU command line per pinned CPU (Rung 1, no network, no QEMU): `q35` + SeaBIOS exists only in
 * `qemu-system-x86_64`; `qemu-system-aarch64` needs `virt` plus the UEFI image its own package carries.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import * as fsPromises from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

type Arch = 'x86_64' | 'aarch64'
interface Manifest {
  arch: Arch
  apks: readonly { name: string }[]
}
interface Failed {
  kind: 'failed'
  reason: string
}
interface Artifacts {
  kind: 'ready'
  arch: Arch
  qemu: { argv: string[]; env: Record<string, string> }
  qemuImg: { argv: string[]; env: Record<string, string> }
  baseImage: string
  firmware: string
}
interface QemuOptions {
  arch: Arch
  accel: 'kvm' | 'tcg'
  cpus: number
  memoryMb: number
  sshPort: number
  firmware: string
}
interface LinuxVmModule {
  vmPaths(home: string): Record<'disk' | 'qmpSocket' | 'serialLog' | 'pidfile', string>
  qemuArgs(p: ReturnType<LinuxVmModule['vmPaths']>, opts: QemuOptions): string[]
  startVm(ctx: object, artifacts: Artifacts, opts: object): Promise<{ kind: 'running' } | Failed>
}
interface VmArtifactsModule {
  VM_MANIFESTS: Record<Arch, Manifest>
  ensureVmArtifactsFor(
    ctx: { fetch: () => Promise<Response>; fs: typeof fsPromises; log: () => void },
    opts: { kovoHome: string; onProgress: () => void },
    manifest: object,
  ): Promise<Artifacts | Failed>
}
const RUNTIME = '../packages/cli/src/runtime'
const linuxVm = (await import(`${RUNTIME}/linux-vm.mjs`)) as LinuxVmModule
const artifacts = (await import(`${RUNTIME}/vm-artifacts.mjs`)) as VmArtifactsModule

const ARCHES = Object.keys(artifacts.VM_MANIFESTS) as Arch[]
const MACHINE_ARGS: Record<Arch, string[]> = {
  x86_64: ['-machine', 'q35'],
  aarch64: ['-machine', 'virt', '-bios', 'edk2-aarch64-code.fd'],
}

function tempHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-arch-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/** The value of a flag that must appear exactly once. */
function flag(argv: readonly string[], name: string): string | undefined {
  assert.equal(argv.filter(arg => arg === name).length, 1, `${name} once in ${argv.join(' ')}`)
  return argv[argv.indexOf(name) + 1]
}

describe('qemuArgs', () => {
  const paths = linuxVm.vmPaths('/home/u')
  const size = { cpus: 2, memoryMb: 2048, sshPort: 2222, firmware: '/fw' }

  test('the x86_64 command line is exactly the one installed CLIs boot with', () => {
    for (const [accel, accelArg, cpu] of [
      ['kvm', 'kvm', 'host'],
      ['tcg', 'tcg,thread=multi', 'max'],
    ] as const) {
      assert.deepEqual(linuxVm.qemuArgs(paths, { arch: 'x86_64', accel, ...size }), [
        ...['-name', 'kovo', '-machine', 'q35', '-accel', accelArg, '-cpu', cpu],
        ...['-smp', '2', '-m', '2048', '-L', '/fw'],
        '-drive',
        `if=virtio,file=${paths.disk},format=qcow2,discard=unmap,detect-zeroes=unmap`,
        ...['-netdev', 'user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22'],
        ...['-device', 'virtio-net-pci,netdev=net0'],
        ...['-device', 'virtio-balloon-pci,free-page-reporting=on'],
        ...['-device', 'virtio-rng-pci'],
        ...['-qmp', `unix:${paths.qmpSocket},server=on,wait=off`],
        ...['-chardev', `file,id=serial0,path=${paths.serialLog},append=on`],
        ...['-serial', 'chardev:serial0', '-pidfile', paths.pidfile],
        ...['-display', 'none', '-daemonize'],
      ])
    }
  })

  test('aarch64 differs from x86_64 only in its machine type and UEFI firmware', () => {
    for (const accel of ['kvm', 'tcg'] as const) {
      const x86 = linuxVm.qemuArgs(paths, { arch: 'x86_64', accel, ...size })
      const arm = linuxVm.qemuArgs(paths, { arch: 'aarch64', accel, ...size })
      assert.deepEqual(
        arm,
        x86.flatMap(arg => (arg === 'q35' ? MACHINE_ARGS.aarch64.slice(1) : arg)),
      )
    }
  })

  test('an unknown CPU throws instead of booting some default machine', () => {
    const arch = 'riscv64' as Arch
    assert.throws(() => linuxVm.qemuArgs(paths, { arch, accel: 'tcg', ...size }), /riscv64/)
  })
})

test('startVm launches QEMU with the machine and firmware of the artifacts it was given', async t => {
  for (const arch of ARCHES) {
    const homedir = tempHome(t)
    const qemu = `qemu-system-${arch}`
    const launches: string[][] = []
    const ctx = {
      homedir,
      env: {},
      exec: (cmd: string, args: string[]) => {
        if (cmd === 'qemu-img') writeFileSync(args.at(-2)!, 'disk')
        if (cmd !== qemu) return Promise.resolve({ code: 0, stdout: '', stderr: '' })
        launches.push(args)
        return Promise.resolve({ code: 1, stdout: '', stderr: 'stopped by the test' })
      },
      fs: {
        ...fsPromises,
        open: () => Promise.reject(Object.assign(new Error('no kvm'), { code: 'ENOENT' })),
      },
      net: {
        freeLoopbackPort: () => Promise.resolve(2222),
        serveHttp: () => Promise.resolve({ port: 8080, close: () => Promise.resolve() }),
      },
      sleep: () => Promise.resolve(),
      log: () => {},
    }
    const started = await linuxVm.startVm(
      ctx,
      {
        kind: 'ready',
        arch,
        qemu: { argv: [qemu], env: {} },
        qemuImg: { argv: ['qemu-img'], env: {} },
        baseImage: '/base.qcow2',
        firmware: '/fw',
      },
      { cpus: 2, memoryMb: 2048, diskGb: 64, onProgress: () => {} },
    )
    assert.equal(started.kind, 'failed')
    assert.match((started as Failed).reason, /stopped by the test/)
    assert.equal(launches.length, 1, arch)
    const argv = launches[0]!
    const machine = argv.indexOf('-machine')
    assert.deepEqual(argv.slice(machine, machine + MACHINE_ARGS[arch].length), MACHINE_ARGS[arch])
    assert.equal(argv.includes('-bios'), arch === 'aarch64')
    assert.equal(flag(argv, '-L'), '/fw')
  }
})

test('each bundle pins the packages that carry its boot firmware', () => {
  // SeaBIOS is in `qemu`; `edk2-aarch64-code.fd` is in `qemu-system-aarch64`.
  const names = (arch: Arch) => artifacts.VM_MANIFESTS[arch].apks.map(p => p.name)
  assert.ok(names('x86_64').includes('qemu'))
  assert.ok(names('aarch64').includes('qemu-system-aarch64'))
})

test('the installer hands startVm the CPU of the manifest it installed', async t => {
  const image = Buffer.from('fake guest image')
  const hash = (algorithm: string) => createHash(algorithm).update(image).digest('hex')
  const pin = { size: image.length, sha256: hash('sha256'), sha512: hash('sha512') }
  for (const arch of ARCHES) {
    const r = await artifacts.ensureVmArtifactsFor(
      { fetch: () => Promise.resolve(new Response(image)), fs: fsPromises, log: () => {} },
      { kovoHome: tempHome(t), onProgress: () => {} },
      { arch, qemuVersion: 'test', apks: [], executables: [], image: { file: 'g.qcow2', ...pin } },
    )
    assert.ok(r.kind === 'ready', JSON.stringify(r))
    assert.equal(r.arch, arch)
    assert.ok(r.qemu.argv.at(-1)!.endsWith(`/qemu-system-${arch}`))
  }
})
