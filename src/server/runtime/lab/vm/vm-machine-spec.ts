/**
 * The one machine every snapshot-fork VM is: a restored clone accepts its capture's device state only when both ran the
 * same devices, so the capture and the clone argv come from this one pure builder and differ only in host backends (files,
 * sockets, forwarded ports), the `vmgenid` value and `-incoming defer`. `topologyDigest` names the device part alone: a
 * snapshot whose digest differs from the running builder's must be recaptured, never restored.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../../shared/run-status.ts'
import {
  VM_DISK_NODE,
  VM_LIFETIME,
  VM_MACHINE,
  VM_NET_ID,
  VM_RAM_ID,
  VM_SERIAL,
} from '../sandbox-rule-vm.ts'
import type { VmAccel, VmArch } from '../sandbox-rule-vm.ts'

/** How to run a host executable (on Linux through its bundled musl loader): `argv` ends with the program itself. */
export interface VmLauncher {
  readonly argv: readonly string[]
  readonly env: Readonly<Record<string, string>>
}

/** The CPU and accelerator pairs a VM can have. One that names neither is x86_64 on KVM. */
type VmPlatform =
  | { readonly arch?: 'x86_64'; readonly accel?: 'kvm' }
  | { readonly arch: 'aarch64'; readonly accel: VmAccel }

/** What the guest's hardware is; part of {@link CanonicalVmArgv.topologyDigest}. */
export type VmMachineShape = VmPlatform & {
  readonly cpus: number
  readonly memoryMiB: number
}

/** The shape of a guest of `size` on a KVM host of this CPU. x86_64 stays the unnamed default it always was. */
export function kvmGuestShape(
  arch: VmArch,
  size: Pick<VmMachineShape, 'cpus' | 'memoryMiB'>,
): VmMachineShape {
  switch (arch) {
    case 'x86_64':
      return size
    case 'aarch64':
      return { ...size, arch, accel: 'kvm' }
    default:
      return assertNever(arch, 'VM arch')
  }
}

/** A kernel QEMU loads itself, for a guest whose board has no BIOS to read a boot sector with (aarch64 `virt`). */
export interface VmDirectKernel {
  readonly kernelPath: string
  readonly initrdPath: string
  /** The kernel command line; the grammar requires `console=ttyAMA0` in it. */
  readonly kernelAppend: string
}

/** A guest TCP address whose every connection starts one relay to `socketPath`. */
export interface VmGuestForward {
  readonly guestIp: string
  readonly guestPort: number
  readonly socketPath: string
}

export interface VmMachineSpec {
  /** `capture` boots from its disk; `restore` waits for `migrate-incoming`. */
  readonly mode: 'capture' | 'restore'
  readonly shape: VmMachineShape
  /** Absent: the disk's own boot sector. The grammar refuses one on x86_64. */
  readonly directKernel?: VmDirectKernel
  /** QEMU's data directory (SeaBIOS, option ROMs). */
  readonly firmwareDir: string
  readonly ramFile: string
  /**
   * `private`: guest writes stay in this VM (every clone). `to_file`: they land in {@link ramFile}, which is how a capture
   * writes the template's RAM; `x-ignore-shared` leaves only such a mapping out of the migration stream, so a `private`
   * capture would put all RAM in the stream and leave the file its clones map empty. The grammar refuses it on a restore.
   */
  readonly ramWrites: 'private' | 'to_file'
  readonly overlayDisk: string
  readonly backingDisk: string
  readonly qmpSocket: string
  /**
   * This VM's own generation id (UUID): the guest kernel reseeds when it changes. An aarch64 argv does not carry it (QEMU
   * has `vmgenid` on x86 boards only): such a guest gets it from its agent (`sendVmGuestGeneration`).
   */
  readonly generationId: string
  readonly hostForwards: readonly { readonly hostPort: number; readonly guestPort: number }[]
  readonly guestForwards: readonly VmGuestForward[]
  readonly socat: VmLauncher
}

export interface CanonicalVmArgv {
  /** Every argument after the QEMU launcher. */
  readonly argv: readonly string[]
  readonly topologyDigest: string
}

function generationDevices(arch: VmArch): readonly (readonly [string, string])[] {
  switch (arch) {
    case 'x86_64':
      return [['-device', 'vmgenid']]
    case 'aarch64':
      return []
    default:
      return assertNever(arch, 'VM arch')
  }
}

/**
 * The device topology, in bus order. `vmgenid` is listed without its per-VM value. The CPU and accelerator are in it as
 * `-machine` and `-accel`, so no two platforms share a digest.
 */
function deviceTopology(shape: VmMachineShape): readonly (readonly [string, string])[] {
  const { arch = 'x86_64', accel = 'kvm' } = shape
  return [
    ['-machine', VM_MACHINE[arch]],
    ['-accel', accel],
    ['-cpu', 'host'],
    ['-smp', String(shape.cpus)],
    ['-m', `${shape.memoryMiB}M`],
    ['-device', `virtio-blk-pci,drive=${VM_DISK_NODE}`],
    ['-device', `virtio-net-pci,netdev=${VM_NET_ID}`],
    ['-device', 'virtio-rng-pci'],
    ...generationDevices(arch),
    ['-serial', VM_SERIAL],
  ]
}

/** The device part of every VM of `shape`, as the running builder makes it. */
export const topologyDigestOf = (shape: VmMachineShape): string =>
  createHash('sha256')
    .update(JSON.stringify(deviceTopology(shape)))
    .digest('hex')

function directKernelArgv({ kernelPath, initrdPath, kernelAppend }: VmDirectKernel): string[] {
  return ['-kernel', kernelPath, '-initrd', initrdPath, '-append', kernelAppend]
}

/** QEMU ends with the process that started it: the kernel sees to it on Linux, and no other host starts a VM. */
function lifetimeArgv(accel: VmAccel): readonly string[] {
  switch (accel) {
    case 'kvm':
      return ['-run-with', VM_LIFETIME]
    case 'hvf':
      return []
    default:
      return assertNever(accel, 'VM accelerator')
  }
}

export function buildCanonicalVmArgv(spec: VmMachineSpec): CanonicalVmArgv {
  const topology = deviceTopology(spec.shape)
  const relay = [...spec.socat.argv, '-'].join(' ')
  const net = [
    `user,id=${VM_NET_ID},restrict=on`,
    ...spec.hostForwards.map(f => `hostfwd=tcp:127.0.0.1:${f.hostPort}-:${f.guestPort}`),
    ...spec.guestForwards.map(
      f => `guestfwd=tcp:${f.guestIp}:${f.guestPort}-cmd:${relay} UNIX-CONNECT:${f.socketPath}`,
    ),
  ]
  const disk = [
    `driver=qcow2,node-name=${VM_DISK_NODE},discard=unmap`,
    `file.driver=file,file.filename=${spec.overlayDisk}`,
    'backing.driver=qcow2,backing.read-only=on',
    `backing.file.driver=file,backing.file.filename=${spec.backingDisk}`,
  ]
  const ram = [
    `memory-backend-file,id=${VM_RAM_ID},size=${spec.shape.memoryMiB}M`,
    `mem-path=${spec.ramFile},share=${spec.ramWrites === 'to_file' ? 'on' : 'off'}`,
  ]
  return {
    argv: [
      ...['-nodefaults', '-no-user-config', '-L', spec.firmwareDir],
      ...['-object', ram.join(','), '-blockdev', disk.join(','), '-netdev', net.join(',')],
      ...topology.flatMap(([flag, value]) => [
        flag,
        value === 'vmgenid' ? `vmgenid,guid=${spec.generationId}` : value,
      ]),
      ...(spec.directKernel === undefined ? [] : directKernelArgv(spec.directKernel)),
      ...['-qmp', `unix:${spec.qmpSocket},server=on,wait=off`],
      ...['-display', 'none', ...lifetimeArgv(spec.shape.accel ?? 'kvm')],
      ...(spec.mode === 'restore' ? ['-incoming', 'defer'] : []),
    ],
    topologyDigest: topologyDigestOf(spec.shape),
  }
}
