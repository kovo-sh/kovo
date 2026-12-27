/**
 * What this host can clone lab runs with (`layer: runtime`): KVM, the pinned QEMU / socat bundle under `~/.kovo/vm` and
 * the guest image built beside it (`vm-guest-image.ts`), probed once per process and only when a run forks. The probe
 * hashes every file it would run or boot, and starts nothing.
 *
 * A host that has all of it clones the targets whose clone would be exactly what a cold fork is ({@link lossOf}). What a
 * guest cannot carry yet keeps the run on cold Docker, with the reason: a proof that needs it must not lose it silently.
 */
import * as fs from 'node:fs/promises'
import { availableParallelism, homedir } from 'node:os'
import { join } from 'node:path'
import {
  SNAPSHOT_HOST_MANIFESTS,
  snapshotBundleGaps,
  vmArch,
} from '../../../../packages/cli/src/runtime/vm-artifacts.mjs'
import { snapshotPodOf } from './lab-fork-snapshot-pod.ts'
import { VM_SNAPSHOT_ENGINE } from './lab-fork-snapshot.ts'
import type {
  EligibleRun,
  ForkSnapshots,
  SnapshotCandidate,
  SnapshotPlan,
} from './lab-fork-snapshot.ts'
import { probeHostVmCapability } from './vm/vm-capability.ts'
import { errorText } from './vm/vm-guest-engine.ts'
import type { ColdDockerFallback, KvmSnapshotHost } from './vm/vm-guest-engine.ts'
import { VM_GUEST_PORTS, readVmGuestImage } from './vm/vm-guest-image.ts'

const MIB = 1024 ** 2
/** What the guest's kernel, engine and agent use beside the run's containers. */
const GUEST_SYSTEM_MIB = 768

interface CloningHost {
  readonly kind: 'cloning_host'
  readonly vm: KvmSnapshotHost
  readonly agentKey: Buffer
}

const cold = (detail: string): ColdDockerFallback => ({ kind: 'cold_docker_only', detail })

/** Whether the artifacts in `kovoHome` let this host clone. Reads and hashes them; no process starts. */
export async function probeCloningHost(
  kovoHome: string,
): Promise<CloningHost | ColdDockerFallback> {
  const arch = vmArch(process.arch)
  if (arch === null) return cold(`cpu_unsupported: no bundle is pinned for ${process.arch}`)
  // Its boot sector and loader are BIOS code (`vm-guest-image.ts`).
  if (arch !== 'x86_64')
    return cold(`cpu_unsupported: the guest image boots on x86_64, not ${arch}`)
  const image = await readVmGuestImage(kovoHome)
  if (image.kind === 'not_provisioned') return cold(`guest_image_missing: ${image.detail}`)
  const { path, sha256, agentKey } = image
  const { qemuVersion } = SNAPSHOT_HOST_MANIFESTS[arch]
  const vm = await probeHostVmCapability({
    ...{ platform: process.platform, arch, kvmDevice: '/dev/kvm' },
    artifactRoot: join(kovoHome, 'vm', 'snapshot-host', qemuVersion),
    guestImage: { path, sha256 },
  })
  if (vm.kind === 'cold_docker_only') return cold(`${vm.reason}: ${vm.detail}`)
  const [gap] = await snapshotBundleGaps({ fs }, { kovoHome })
  if (gap !== undefined) return cold(`${gap.reason}: ${gap.detail}`)
  return { kind: 'cloning_host', vm, agentKey }
}

/** What a cold fork of the candidate has that its clone would lose, or `null`. */
async function lossOf({ target, sentinel, admit }: SnapshotCandidate): Promise<string | null> {
  if (sentinel === 'armed') return 'fs_sentinel: a guest mounts no directory of the host'
  if (target.resolver.kind !== 'engine_internal')
    return 'sinkhole: no resolver of the run answers inside a guest'
  if (target.originBase.bind !== '127.0.0.1')
    return `origin: a guest's app answers on 127.0.0.1, not ${target.originBase.bind}`
  const admission = await admit()
  if (admission.kind === 'unavailable') return `${admission.reason}: ${admission.detail}`
  const [peer] = admission.peers
  return peer === undefined ? null : `bridged_peer: ${peer.name} is not reachable from a guest`
}

/** The candidate's plan on `host`, or what its clones would lose. */
export async function eligibleOn(
  host: CloningHost,
  candidate: SnapshotCandidate,
): Promise<EligibleRun | ColdDockerFallback> {
  const loss = await lossOf(candidate)
  if (loss !== null) return cold(loss)
  const { key, env, io, memoryBytes, cpus } = candidate
  const { stateDir } = io.supervisor
  // Short (`sun_path`), and the grammar of a VM refuses the RAM-backed `/tmp`.
  const socketBaseDir = env.XDG_RUNTIME_DIR ?? '/var/tmp'
  const guest = {
    shape: {
      cpus: Math.min(availableParallelism(), Math.ceil(cpus) + 1),
      memoryMiB: Math.ceil(memoryBytes / MIB) + GUEST_SYSTEM_MIB,
    },
    ...{ ...VM_GUEST_PORTS, agentKey: host.agentKey },
  }
  const pod = snapshotPodOf(candidate, guest)
  const plan: SnapshotPlan = {
    kind: 'kvm_snapshot',
    ...{ host: host.vm, scratchBaseDir: stateDir, socketBaseDir, env, pod },
    relayed: { kind: 'none' },
  }
  return { kind: 'eligible', key, plan }
}

/** The snapshots of a host whose artifacts are in `kovoHome`, probed (and a named home read) for the first run that forks. */
export function hostForkSnapshots(kovoHome: string | (() => string)): ForkSnapshots {
  let probed: ReturnType<typeof probeCloningHost> | null = null
  return {
    engine: VM_SNAPSHOT_ENGINE,
    eligibilityOf: async candidate => {
      probed ??= probeCloningHost(typeof kovoHome === 'string' ? kovoHome : kovoHome()).catch(
        (err: unknown) => cold(`probe: ${errorText(err)}`),
      )
      const host = await probed
      return host.kind === 'cold_docker_only' ? host : eligibleOn(host, candidate)
    },
  }
}

export const HOST_FORK_SNAPSHOTS: ForkSnapshots = hostForkSnapshots(() => join(homedir(), '.kovo'))

/**
 * `snapshots` for the runs without external services. A run with some reads what its forks send them, and what they
 * execute, from captures and sensors bound to host containers: no clone's reach the prove host.
 */
export const snapshotsWithoutServices = (
  snapshots: ForkSnapshots,
  hasServices: (runId: string) => boolean,
): ForkSnapshots => ({
  engine: snapshots.engine,
  eligibilityOf: async candidate =>
    hasServices(candidate.runId)
      ? cold('external_services: the run observes its forks through host containers')
      : snapshots.eligibilityOf(candidate),
})
