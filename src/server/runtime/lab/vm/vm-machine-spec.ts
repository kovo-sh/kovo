/**
 * The one machine every snapshot-fork VM is: a restored clone accepts its capture's device state only when both ran the
 * same devices, so the capture and the clone argv come from this one pure builder and differ only in host backends (files,
 * sockets, forwarded ports), the `vmgenid` value and `-incoming defer`. `topologyDigest` names the device part alone: a
 * snapshot whose digest differs from the running builder's must be recaptured, never restored.
 */
import { createHash } from 'node:crypto'
import { VM_DISK_NODE, VM_NET_ID, VM_RAM_ID, VM_SERIAL } from '../sandbox-rule-vm.ts'

/** An executable run through its bundled musl loader: `argv` is the whole prefix, the program included. */
export interface VmLauncher {
  readonly argv: readonly string[]
  readonly env: Readonly<Record<string, string>>
}

/** What the guest's hardware is; part of {@link CanonicalVmArgv.topologyDigest}. */
export interface VmMachineShape {
  readonly cpus: number
  readonly memoryMiB: number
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
  readonly pidfile: string
  /** This VM's own generation id (UUID): the guest kernel reseeds when it changes. */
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

/** The device topology, in bus order. `vmgenid` is listed without its per-VM value. */
function deviceTopology(shape: VmMachineShape): readonly (readonly [string, string])[] {
  return [
    ['-machine', `q35,memory-backend=${VM_RAM_ID}`],
    ['-accel', 'kvm'],
    ['-cpu', 'host'],
    ['-smp', String(shape.cpus)],
    ['-m', `${shape.memoryMiB}M`],
    ['-device', `virtio-blk-pci,drive=${VM_DISK_NODE}`],
    ['-device', `virtio-net-pci,netdev=${VM_NET_ID}`],
    ['-device', 'virtio-rng-pci'],
    ['-device', 'vmgenid'],
    ['-serial', VM_SERIAL],
  ]
}

/** The device part of every VM of `shape`, as the running builder makes it. */
export const topologyDigestOf = (shape: VmMachineShape): string =>
  createHash('sha256')
    .update(JSON.stringify(deviceTopology(shape)))
    .digest('hex')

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
      ...['-qmp', `unix:${spec.qmpSocket},server=on,wait=off`],
      ...['-display', 'none', '-pidfile', spec.pidfile, '-daemonize'],
      ...(spec.mode === 'restore' ? ['-incoming', 'defer'] : []),
    ],
    topologyDigest: topologyDigestOf(spec.shape),
  }
}
