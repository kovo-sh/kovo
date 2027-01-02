/**
 * ARM64 snapshot-fork VMs: which hosts can run them (Linux on KVM, Apple Silicon on HVF), the argv they get, and that the
 * grammar refuses every mix of two platforms. The x86_64 argv and digest are pinned to their values before ARM64 existed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  SandboxRuleVmViolation,
  assertSandboxRuleVmArgv,
} from '../src/server/runtime/lab/sandbox-rule-vm.ts'
import { probeHostVmCapability } from '../src/server/runtime/lab/vm/vm-capability.ts'
import type { HostVmProbeInput } from '../src/server/runtime/lab/vm/vm-capability.ts'
import {
  buildCanonicalVmArgv,
  kvmGuestShape,
  topologyDigestOf,
} from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import type { VmMachineSpec } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'

const LOADER = 'lib/ld-musl-aarch64.so.1'
const PROGRAMS = ['usr/bin/qemu-system-aarch64', 'usr/bin/qemu-img', 'usr/bin/socat']

/** An aarch64 host whose artifact tree holds exactly `files`. */
function host(
  t: TestContext,
  platform: 'linux' | 'darwin',
  files: readonly string[],
): HostVmProbeInput {
  const dir = mkdtempSync(join(tmpdir(), 'vmarm-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const artifactRoot = join(dir, 'root')
  mkdirSync(join(artifactRoot, 'usr/share/qemu'), { recursive: true })
  for (const file of files) {
    mkdirSync(dirname(join(artifactRoot, file)), { recursive: true })
    writeFileSync(join(artifactRoot, file), '', { mode: 0o755 })
  }
  const kvmDevice = join(dir, 'kvm')
  if (platform === 'linux') writeFileSync(kvmDevice, '')
  const path = join(dir, 'guest.qcow2')
  writeFileSync(path, 'image')
  const sha256 = createHash('sha256').update('image').digest('hex')
  const [kernelPath, initrdPath] = [join(dir, 'vmlinuz'), join(dir, 'initrd')]
  for (const file of [kernelPath, initrdPath]) writeFileSync(file, 'image')
  const boot = {
    ...{ kind: 'direct_kernel' as const, kernelSha256: sha256, initrdSha256: sha256 },
    directKernel: { kernelPath, initrdPath, kernelAppend: 'console=ttyAMA0' },
  } as const
  const guestImage = { path, sha256, boot }
  return { platform, arch: 'aarch64', kvmDevice, artifactRoot, guestImage }
}

const hvf = (answer: string) => (): Promise<string> => Promise.resolve(answer)
const notAsked = (): Promise<string> => assert.fail('hv_support was read')

async function coldReason(
  input: HostVmProbeInput,
  hvSupport: () => Promise<string>,
): Promise<string> {
  const capability = await probeHostVmCapability(input, hvSupport)
  return capability.kind === 'cold_docker_only' ? capability.reason : capability.kind
}

describe('ARM64 host capability', () => {
  test('Linux with KVM runs QEMU through the aarch64 musl loader', async t => {
    const input = host(t, 'linux', [LOADER, ...PROGRAMS])
    const capability = await probeHostVmCapability(input, notAsked)
    assert.ok(capability.kind === 'kvm_snapshot', JSON.stringify(capability))
    const root = input.artifactRoot
    const via = [`${root}/${LOADER}`, '--library-path', `${root}/lib:${root}/usr/lib`]
    assert.deepEqual(capability.qemu, {
      argv: [...via, `${root}/usr/bin/qemu-system-aarch64`],
      env: { QEMU_MODULE_DIR: `${root}/usr/lib/qemu` },
    })
    assert.deepEqual(capability.socat.argv, [...via, `${root}/usr/bin/socat`])
    assert.equal(capability.arch, 'aarch64')
    assert.deepEqual(capability.guestImage, input.guestImage, 'with the kernel that boots it')
  })

  test('an altered or missing kernel or initrd is no pinned image', async t => {
    for (const name of ['kernelPath', 'initrdPath'] as const) {
      const input = host(t, 'linux', [LOADER, ...PROGRAMS])
      assert.ok(input.guestImage.boot.kind === 'direct_kernel')
      const path = input.guestImage.boot.directKernel[name]
      writeFileSync(path, 'altered')
      assert.equal(await coldReason(input, notAsked), 'guest_image_missing')
      rmSync(path)
      assert.equal(await coldReason(input, notAsked), 'guest_image_missing')
    }
  })

  test('Linux without KVM, the loader or a program is cold', async t => {
    const all = [LOADER, ...PROGRAMS]
    const without = (file: string) =>
      host(
        t,
        'linux',
        all.filter(f => f !== file),
      )
    const input = host(t, 'linux', all)
    const noKvm = { ...input, kvmDevice: `${input.kvmDevice}-none` }
    assert.equal(await coldReason(noKvm, notAsked), 'kvm_absent')
    const denied = { ...input, kvmDevice: input.artifactRoot }
    assert.equal(await coldReason(denied, notAsked), 'kvm_denied')
    assert.equal(await coldReason(without(LOADER), notAsked), 'qemu_missing')
    assert.equal(await coldReason(without('usr/bin/qemu-system-aarch64'), notAsked), 'qemu_missing')
    assert.equal(await coldReason(without('usr/bin/socat'), notAsked), 'socat_missing')
  })

  test('Apple Silicon with HVF runs native programs, with no /dev/kvm and no musl', async t => {
    const input = host(t, 'darwin', PROGRAMS)
    const capability = await probeHostVmCapability(input, hvf('1\n'))
    assert.ok(capability.kind === 'hvf_snapshot', JSON.stringify(capability))
    const root = input.artifactRoot
    assert.deepEqual(capability.qemu, { argv: [`${root}/usr/bin/qemu-system-aarch64`], env: {} })
    assert.deepEqual(capability.qemuImg, { argv: [`${root}/usr/bin/qemu-img`], env: {} })
    assert.deepEqual(capability.socat, { argv: [`${root}/usr/bin/socat`], env: {} })
  })

  test('Apple Silicon without HVF, a program or the pinned image is cold', async t => {
    const input = host(t, 'darwin', PROGRAMS)
    for (const answer of ['0\n', '', '11'])
      assert.equal(await coldReason(input, hvf(answer)), 'hvf_unavailable', answer)
    const failing = () => Promise.reject(new Error('unknown oid'))
    const failed = await probeHostVmCapability(input, failing)
    assert.ok(failed.kind === 'cold_docker_only')
    assert.equal(failed.reason, 'hvf_unavailable')
    assert.match(failed.detail, /unknown oid/)
    const [qemu = '', img = '', socat = ''] = PROGRAMS
    assert.equal(await coldReason(host(t, 'darwin', [img, socat]), hvf('1')), 'qemu_missing')
    assert.equal(await coldReason(host(t, 'darwin', [qemu, img]), hvf('1')), 'socat_missing')
    const guestImage = { ...input.guestImage, sha256: 'f'.repeat(64) }
    assert.equal(await coldReason({ ...input, guestImage }, hvf('1')), 'guest_image_missing')
  })

  test('an Intel Mac is unsupported whatever its hypervisor answers', async t => {
    const input = { ...host(t, 'darwin', PROGRAMS), arch: 'x86_64' } as const
    assert.equal(await coldReason(input, notAsked), 'non_linux')
  })
})

const RUN = '/data/runs/app-a'
const ROOT = '/data/vm/root'
const musl = (arch: string) => ({
  argv: [
    `${ROOT}/lib/ld-musl-${arch}.so.1`,
    '--library-path',
    `${ROOT}/lib:${ROOT}/usr/lib`,
    `${ROOT}/usr/bin/socat`,
  ],
  env: {},
})
const SIZE = { cpus: 2, memoryMiB: 2048 }
const X86: VmMachineSpec = {
  mode: 'restore',
  shape: SIZE,
  firmwareDir: `${ROOT}/usr/share/qemu`,
  ramFile: `${RUN}/ram`,
  ramWrites: 'private',
  overlayDisk: `${RUN}/f1/disk.qcow2`,
  backingDisk: `${RUN}/base.qcow2`,
  qmpSocket: '/run/user/1000/kl-abc/qmp.sock',
  generationId: '7c1f3a52-9d0e-4b6a-8f21-0a1b2c3d4e5f',
  hostForwards: [{ hostPort: 40_123, guestPort: 7000 }],
  guestForwards: [
    { guestIp: '10.0.2.100', guestPort: 8089, socketPath: '/run/user/1000/kl-abc/egress.sock' },
  ],
  socat: musl('x86_64'),
}
const KERNEL_ARGV = [
  ...['-kernel', '/data/vm/vmlinuz', '-initrd', '/data/vm/initrd'],
  ...['-append', 'console=ttyAMA0 root=/dev/vda1 ro'],
]
const directKernel = {
  kernelPath: '/data/vm/vmlinuz',
  initrdPath: '/data/vm/initrd',
  kernelAppend: 'console=ttyAMA0 root=/dev/vda1 ro',
}
const KVM: VmMachineSpec = {
  ...X86,
  shape: { ...SIZE, arch: 'aarch64', accel: 'kvm' },
  directKernel,
  socat: musl('aarch64'),
}
const HVF: VmMachineSpec = {
  ...KVM,
  shape: { ...SIZE, arch: 'aarch64', accel: 'hvf' },
  socat: { argv: ['/opt/homebrew/bin/socat'], env: {} },
}

const argvOf = (spec: VmMachineSpec): readonly string[] => buildCanonicalVmArgv(spec).argv
const valueOf = (argv: readonly string[], flag: string): string | undefined =>
  argv[argv.indexOf(flag) + 1]

/** `argv` with one exact text replaced (the replacement must hit). */
function edited(argv: readonly string[], from: string, to: string): string[] {
  const changed = argv.map(arg => arg.replace(from, to))
  assert.notDeepEqual(changed, argv, `"${from}" is not in the argv`)
  return changed
}

function refused(
  argv: readonly string[],
  platform: NodeJS.Platform,
  code: string,
  detail: RegExp,
): void {
  assert.throws(
    () => assertSandboxRuleVmArgv(argv, platform),
    (err: unknown) => {
      assert.ok(err instanceof SandboxRuleVmViolation, String(err))
      assert.equal(err.code, code, err.message)
      assert.match(err.message, detail)
      return true
    },
  )
}

describe('ARM64 machine spec', () => {
  test('a KVM guest names its CPU on aarch64 alone', () => {
    assert.deepEqual(kvmGuestShape('x86_64', SIZE), SIZE)
    assert.deepEqual(kvmGuestShape('aarch64', SIZE), KVM.shape)
  })

  test('the x86_64 digest and argv are what they were', () => {
    // Recorded from the x86_64-only builder: another value invalidates every template already captured.
    const digest = '69b17fc220abcb90ba35737a080ca4f4b085a090864823429d2ddc9cebefd0a5'
    assert.equal(topologyDigestOf(SIZE), digest)
    assert.equal(
      topologyDigestOf({ cpus: 4, memoryMiB: 4096 }),
      '08b1a168a8a614bc9e2c4ae23834e59dab8cd6333a79212a9e312558744e6299',
    )
    const named = { ...X86, shape: { ...SIZE, arch: 'x86_64', accel: 'kvm' } } as const
    assert.deepEqual(buildCanonicalVmArgv(named), buildCanonicalVmArgv(X86))
    assert.equal(buildCanonicalVmArgv(X86).topologyDigest, digest)
    const net =
      'user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:40123-:7000,guestfwd=tcp:10.0.2.100:8089-cmd:' +
      `${musl('x86_64').argv.join(' ')} - UNIX-CONNECT:/run/user/1000/kl-abc/egress.sock`
    const disk =
      'driver=qcow2,node-name=disk0,discard=unmap,file.driver=file,' +
      `file.filename=${RUN}/f1/disk.qcow2,backing.driver=qcow2,backing.read-only=on,` +
      `backing.file.driver=file,backing.file.filename=${RUN}/base.qcow2`
    assert.deepEqual(argvOf(X86), [
      ...['-nodefaults', '-no-user-config', '-L', `${ROOT}/usr/share/qemu`],
      ...['-object', `memory-backend-file,id=ram0,size=2048M,mem-path=${RUN}/ram,share=off`],
      ...['-blockdev', disk, '-netdev', net],
      ...['-machine', 'q35,memory-backend=ram0', '-accel', 'kvm', '-cpu', 'host'],
      ...['-smp', '2', '-m', '2048M', '-device', 'virtio-blk-pci,drive=disk0'],
      ...['-device', 'virtio-net-pci,netdev=net0', '-device', 'virtio-rng-pci'],
      ...['-device', `vmgenid,guid=${X86.generationId}`, '-serial', 'file:/dev/null'],
      ...['-qmp', 'unix:/run/user/1000/kl-abc/qmp.sock,server=on,wait=off'],
      ...['-display', 'none', '-run-with', 'exit-with-parent=on'],
      ...['-incoming', 'defer'],
    ])
  })

  test('aarch64 is a virt board on its accelerator with a direct kernel, and the grammar admits it', () => {
    for (const [spec, accel, platform] of [
      [KVM, 'kvm', 'linux'],
      [HVF, 'hvf', 'darwin'],
    ] as const) {
      const argv = argvOf(spec)
      assert.equal(valueOf(argv, '-machine'), 'virt,memory-backend=ram0')
      assert.equal(valueOf(argv, '-accel'), accel)
      assert.equal(valueOf(argv, '-cpu'), 'host')
      const at = argv.indexOf('-kernel')
      assert.deepEqual(argv.slice(at, at + 6), KERNEL_ARGV)
      // QEMU has the device on x86 boards only: with it, `qemu-system-aarch64` does not start.
      assert.equal(
        argv.some(arg => arg.startsWith('vmgenid')),
        false,
      )
      const ends = ['-run-with', 'exit-with-parent=on']
      assert.equal(argv.includes('-run-with'), accel === 'kvm')
      const other = accel === 'kvm' ? argv.filter(arg => !ends.includes(arg)) : [...argv, ...ends]
      refused(
        other,
        platform,
        accel === 'kvm' ? 'missing_required' : 'forbidden_value',
        /-run-with/,
      )
      assertSandboxRuleVmArgv(argv, platform)
      assertSandboxRuleVmArgv(argvOf({ ...spec, mode: 'capture', ramWrites: 'to_file' }), platform)
      const { directKernel: _, ...diskBoot } = spec
      assertSandboxRuleVmArgv(argvOf(diskBoot), platform)
    }
  })

  test('each platform has its own digest, which the booted kernel is no part of', () => {
    const digests = [X86, KVM, HVF].map(spec => buildCanonicalVmArgv(spec).topologyDigest)
    assert.equal(new Set(digests).size, 3)
    assert.deepEqual(
      digests,
      [X86, KVM, HVF].map(spec => topologyDigestOf(spec.shape)),
    )
    const { directKernel: _, ...diskBoot } = KVM
    assert.equal(buildCanonicalVmArgv(diskBoot).topologyDigest, digests[1])
  })
})

describe('VM argv grammar across platforms', () => {
  test('refuses a board, accelerator or device of another platform', () => {
    refused(edited(argvOf(KVM), 'virt,', 'q35,'), 'linux', 'missing_required', /vmgenid/)
    refused(edited(argvOf(X86), 'q35,', 'virt,'), 'linux', 'forbidden_value', /vmgenid on an aarch/)
    refused(argvOf(HVF), 'linux', 'forbidden_value', /"hvf" on a linux host/)
    const x86Hvf = edited(argvOf(X86), 'kvm', 'hvf')
    refused(x86Hvf, 'darwin', 'forbidden_value', /"hvf" on an x86_64 machine/)
    refused(x86Hvf, 'linux', 'forbidden_value', /"hvf" on a linux host/)
    for (const accel of ['tcg', 'whpx', 'hvf,x=y', 'kvm:tcg'])
      refused(edited(argvOf(HVF), 'hvf', accel), 'darwin', 'forbidden_value', /accelerator/)
    for (const machine of ['microvm,', 'virt,gic-version=2,', 'virt,dumpdtb=/data/x,'])
      refused(edited(argvOf(KVM), 'virt,', machine), 'linux', 'forbidden_value', /machine/)
    refused([...argvOf(KVM), '-device', 'virtio-rng-pci'], 'linux', 'repeated', /virtio-rng-pci/)
  })

  test("refuses another platform's relay launcher", () => {
    const native = { argv: ['/opt/homebrew/bin/socat'], env: {} }
    const cases: [VmMachineSpec, NodeJS.Platform][] = [
      [{ ...X86, socat: native }, 'linux'],
      [{ ...X86, socat: musl('aarch64') }, 'linux'],
      [{ ...KVM, socat: native }, 'linux'],
      [{ ...KVM, socat: musl('x86_64') }, 'linux'],
      [{ ...HVF, socat: musl('aarch64') }, 'darwin'],
      [{ ...HVF, socat: { argv: ['/bin/sh'], env: {} } }, 'darwin'],
      [{ ...HVF, socat: { argv: ['/opt/homebrew/bin/socat', '-v'], env: {} } }, 'darwin'],
      [{ ...HVF, socat: { argv: ['socat'], env: {} } }, 'darwin'],
    ]
    for (const [spec, platform] of cases)
      refused(argvOf(spec), platform, 'forbidden_value', /guestfwd/)
    // Only the last relay is wrong.
    const second = 'guestfwd=tcp:10.0.2.100:8090-cmd:/bin/sh - UNIX-CONNECT:/data/s'
    const both = argvOf(HVF).map(arg => (arg.startsWith('user,') ? `${arg},${second}` : arg))
    refused(both, 'darwin', 'forbidden_value', /launcher/)
  })

  test('refuses a kernel on x86_64, a partial one, and an unsafe path or command line', () => {
    refused(argvOf({ ...X86, directKernel }), 'linux', 'forbidden_value', /-kernel on an x86_64/)
    const argv = argvOf(KVM)
    for (const flag of ['-kernel', '-initrd', '-append']) {
      const at = argv.indexOf(flag)
      const partial = [...argv.slice(0, at), ...argv.slice(at + 2)]
      refused(partial, 'linux', 'missing_required', new RegExp(flag))
      refused([...argv, flag, argv[at + 1] ?? ''], 'linux', 'repeated', new RegExp(flag))
    }
    const boot = (change: Partial<typeof directKernel>) =>
      argvOf({ ...KVM, directKernel: { ...directKernel, ...change } })
    refused(boot({ kernelPath: '/tmp/vmlinuz' }), 'linux', 'forbidden_value', /\/tmp/)
    refused(boot({ kernelPath: 'vmlinuz' }), 'linux', 'forbidden_value', /absolute/)
    refused(boot({ initrdPath: '/data/../etc/x' }), 'linux', 'forbidden_value', /normalised/)
    refused(boot({ initrdPath: '/data/a,/data/b' }), 'linux', 'forbidden_value', /absolute/)
    for (const bad of ['; reboot', '$(id)', '`id`', '| sh', '& x', '> /x', '"a"', '\nx', ' x', ''])
      refused(boot({ kernelAppend: `console=ttyAMA0 ${bad}` }), 'linux', 'malformed', /-append/)
    refused(boot({ kernelAppend: 'console=ttyS0' }), 'linux', 'forbidden_value', /ttyAMA0/)
  })

  test('refuses host and network escapes on aarch64 as on x86_64', () => {
    for (const [spec, platform] of [
      [KVM, 'linux'],
      [HVF, 'darwin'],
    ] as const) {
      const argv = argvOf(spec)
      const extras = [
        ...[
          ['-virtfs', 'local,path=/data,mount_tag=h,security_model=none'],
          ['-bios', '/data/x'],
        ],
        ...[
          ['-chardev', 'socket,id=c,path=/data/s'],
          ['-monitor', 'stdio'],
          ['-dtb', '/data/x'],
        ],
        ...[
          ['-device', 'vhost-user-fs-pci'],
          ['-device', 'virtio-balloon-pci'],
          ['-nic', 'user'],
        ],
      ]
      for (const extra of extras)
        refused([...argv, ...extra], platform, 'flag_not_allowlisted', new RegExp(extra[0] ?? ''))
      refused(edited(argv, 'restrict=on', 'restrict=off'), platform, 'forbidden_value', /restrict/)
      refused(edited(argv, 'user,', 'vmnet-shared,'), platform, 'flag_not_allowlisted', /vmnet/)
      const open = edited(argv, 'hostfwd=tcp:127.0.0.1:', 'hostfwd=tcp:0.0.0.0:')
      refused(open, platform, 'forbidden_value', /hostfwd/)
      refused(edited(argv, 'share=off', 'share=on'), platform, 'forbidden_value', /share "on"/)
    }
  })
})
