// The QEMU process of the Kovo VM (`linux-vm.mjs`): its command line, the seed its guest boots from, and which process it is.
import { commandLineOrNull } from './linux-host.mjs'
import { readOrNull } from './linux-vm-disk.mjs'

export const GUEST_NET_ID = 'net0'

/**
 * Machine type and boot firmware of each `qemu-system-<arch>`. `q35` loads SeaBIOS from the `-L` directory by itself.
 * `virt` has no default firmware: `-bios` names the UEFI image its own Alpine package puts in that directory.
 * @param {import('./vm-artifacts.mjs').VmArch} arch
 */
function machineArgs(arch) {
  switch (arch) {
    case 'x86_64':
      return ['-machine', 'q35']
    case 'aarch64':
      return ['-machine', 'virt', '-bios', 'edk2-aarch64-code.fd']
    default:
      return assertNever(arch)
  }
}

/** QEMU command-line arguments after the launcher prefix. */
export function qemuArgs(p, { arch, accel, cpus, memoryMb, sshPort, firmware }) {
  return [
    '-name', 'kovo',
    ...machineArgs(arch),
    '-accel', accel === 'kvm' ? 'kvm' : 'tcg,thread=multi',
    '-cpu', accel === 'kvm' ? 'host' : 'max',
    '-smp', String(cpus),
    '-m', String(memoryMb),
    // `firmware` is QEMU's data directory (SeaBIOS, UEFI, option ROMs): `-L` searches it, `-bios` takes a file in it.
    '-L', firmware,
    '-drive', `if=virtio,file=${optValue(p.disk)},format=qcow2,discard=unmap,detect-zeroes=unmap`,
    '-netdev', `user,id=${GUEST_NET_ID},hostfwd=tcp:127.0.0.1:${sshPort}-:22`,
    '-device', `virtio-net-pci,netdev=${GUEST_NET_ID}`,
    '-device', 'virtio-balloon-pci,free-page-reporting=on',
    '-device', 'virtio-rng-pci',
    '-qmp', `unix:${optValue(p.qmpSocket)},server=on,wait=off`,
    '-chardev', `file,id=serial0,path=${optValue(p.serialLog)},append=on`,
    '-serial', 'chardev:serial0',
    '-pidfile', p.pidfile,
    '-display', 'none',
    '-daemonize',
  ]
}

/**
 * NoCloud seed routes, served on every boot. Public data only (the routes are reachable from host loopback while the
 * VM boots): the guest's root authorized key, packages and service setup. JSON is valid YAML, so no YAML emitter is
 * needed. The image ships root locked (`root:!*`, which OpenSSH refuses even with a key) and `AllowTcpForwarding no`;
 * `bootcmd` (every boot, before sshd starts) unlocks root's key login so no failed login ever trips sshd's per-source
 * penalties, and the drop-in permits the local `-L` Docker-socket forward. Docker needs the OpenRC `cgroups` service.
 * @param {{ instanceId: string, publicKey: string }} input
 * @returns {Record<string, string>}
 */
export function cloudInitSeed({ instanceId, publicKey }) {
  const userData = {
    disable_root: false,
    ssh_pwauth: false,
    // `root:!*` -> `root:*`: still no password, but no longer "locked" for key logins.
    bootcmd: [['sed', '-i', 's/^root:!/root:/', '/etc/shadow']],
    package_update: true,
    packages: ['docker', 'docker-cli-compose', 'chrony'],
    write_files: [
      { path: '/root/.ssh/authorized_keys', permissions: '0600', content: `${publicKey}\n` },
      // First match wins and sshd_config includes sshd_config.d before its own `AllowTcpForwarding no`.
      {
        path: '/etc/ssh/sshd_config.d/10-kovo.conf',
        permissions: '0644',
        content: 'AllowTcpForwarding local\nAllowStreamLocalForwarding local\n',
      },
      // Step the clock on any large offset (the guest sleeps through host suspends).
      { path: '/etc/chrony/chrony.conf', append: true, content: 'makestep 1 -1\n' },
      // Disk grows until the guest trims; the drive passes discards through.
      { path: '/etc/periodic/daily/kovo-fstrim', permissions: '0755', content: '#!/bin/sh\nfstrim -a\n' },
    ],
    runcmd: [
      ['rc-update', 'add', 'cgroups', 'boot'],
      ['rc-update', 'add', 'docker', 'default'],
      ['rc-update', 'add', 'chronyd', 'default'],
      ['rc-update', 'add', 'acpid', 'default'],
      ['rc-service', 'chronyd', 'restart'],
      ['rc-service', 'acpid', 'start'],
      ['rc-service', 'cgroups', 'start'],
      ['rc-service', 'docker', 'start'],
      ['rc-service', 'sshd', 'restart'],
    ],
  }
  return {
    '/meta-data': `${JSON.stringify({ 'instance-id': instanceId, 'local-hostname': 'kovo' })}\n`,
    '/user-data': `#cloud-config\n${JSON.stringify(userData, null, 2)}\n`,
    '/vendor-data': '',
  }
}

/** QEMU option values double every comma. */
function optValue(value) {
  return value.replaceAll(',', ',,')
}

/** Is this the command line of a program on the VM's disk? @param {import('./linux-vm-disk.mjs').VmPaths} p @param {string} cmdline */
export const namesDisk = (p, cmdline) => cmdline.includes(optValue(p.disk))

/**
 * The QEMU pid from the pidfile, only while that process is alive AND is Kovo's VM (its argv names our disk).
 * @param {{ fs: Pick<import('./linux-vm.mjs').VmFs, 'readFile' | 'readlink'> }} ctx
 * @param {import('./linux-vm-disk.mjs').VmPaths} p @returns {Promise<number | null>}
 */
export async function livePid(ctx, p) {
  const text = (await readOrNull(ctx, p.pidfile))?.trim()
  if (!text || !/^\d+$/.test(text)) return null
  const cmdline = await commandLineOrNull(ctx, text)
  return cmdline !== null && namesDisk(p, cmdline) ? Number(text) : null
}

/** @param {never} value @returns {never} */
export function assertNever(value) {
  throw new Error(`unhandled value: ${JSON.stringify(value)}`)
}
