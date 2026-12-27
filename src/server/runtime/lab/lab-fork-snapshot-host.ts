/**
 * What this host can clone lab runs with (`layer: runtime`): KVM, the pinned QEMU / socat bundle under `~/.kovo/vm` and
 * the pinned guest image, probed once per process and only when a run forks.
 *
 * A host that has all of it still answers `cold_docker_only`: the pinned guest image is a bare Linux cloud image, with no
 * container engine and no Kovo guest agent in it, so nothing can start a run's stack there (`SnapshotPlan.pod`).
 */
import { homedir } from 'node:os'
import { join } from 'node:path'
import { SNAPSHOT_HOST_MANIFESTS } from '../../../../packages/cli/src/runtime/vm-artifacts.mjs'
import { VM_SNAPSHOT_ENGINE } from './lab-fork-snapshot.ts'
import type { ForkSnapshots } from './lab-fork-snapshot.ts'
import { probeHostVmCapability } from './vm/vm-capability.ts'
import type { HostVmCapability, HostVmProbeInput } from './vm/vm-capability.ts'

const VM_ARCHS: Partial<Record<NodeJS.Architecture, HostVmProbeInput['arch']>> = {
  x64: 'x86_64',
  arm64: 'aarch64',
}

let probed: Promise<HostVmCapability | null> | null = null

/** This host's capability, or `null` for a CPU no bundle is pinned for. */
async function probeThisHost(): Promise<HostVmCapability | null> {
  const arch = VM_ARCHS[process.arch]
  if (arch === undefined) return null
  const { qemuVersion, image } = SNAPSHOT_HOST_MANIFESTS[arch]
  const vmHome = join(homedir(), '.kovo', 'vm')
  return probeHostVmCapability({
    ...{ platform: process.platform, arch, kvmDevice: '/dev/kvm' },
    artifactRoot: join(vmHome, 'snapshot-host', qemuVersion),
    guestImage: { path: join(vmHome, 'images', image.file), sha256: image.sha256 },
  })
}

export const HOST_FORK_SNAPSHOTS: ForkSnapshots = {
  engine: VM_SNAPSHOT_ENGINE,
  eligibilityOf: async () => {
    const capability = await (probed ??= probeThisHost())
    const detail =
      capability === null
        ? `cpu_unsupported: no bundle is pinned for ${process.arch}`
        : capability.kind === 'cold_docker_only'
          ? `${capability.reason}: ${capability.detail}`
          : 'guest_image_without_engine: the pinned guest image runs no container engine'
    return { kind: 'cold_docker_only', detail }
  },
}
