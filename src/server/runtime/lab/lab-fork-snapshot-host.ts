/**
 * What this host can clone lab runs with (`layer: runtime`): KVM, the pinned QEMU / socat bundle under `~/.kovo/vm` and
 * the guest image built beside it (`vm-guest-image.ts`), probed once per process and only when a run forks. The probe
 * hashes every file it would run or boot, and starts nothing.
 *
 * A host that has all of it clones every target but those {@link lossOf} names, which stay on cold Docker with the reason.
 * A run's filesystem sentinel and sinkhole do not hold it back: no host-bound sensor counts as reaching a clone, so a
 * round that relies on one takes an independent boot (`prove-sensor-clone-reach.ts`). Each clone gets its own host streams
 * of what the run has ({@link relayedOf}), but no container of the guest is routed to them: a service the app itself dials
 * over the lab network (`kovo-ext`, a bound `kovo-egress`) would be gone in a clone ({@link peerLost}).
 */
import { channel } from 'node:diagnostics_channel'
import * as fs from 'node:fs/promises'
import { availableParallelism, homedir } from 'node:os'
import { join } from 'node:path'
import {
  SNAPSHOT_HOST_MANIFESTS,
  snapshotBundleGaps,
  vmArch,
} from '../../../../packages/cli/src/runtime/vm-artifacts.mjs'
import { readCanaryRelayConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import { snapshotPodOf } from './lab-fork-snapshot-pod.ts'
import { VM_SNAPSHOT_ENGINE } from './lab-fork-snapshot.ts'
import type {
  EligibleRun,
  ForkSnapshots,
  RelayedServices,
  SnapshotCandidate,
  SnapshotPlan,
} from './lab-fork-snapshot.ts'
import type { LabRunExtServices } from './lab-run-ext-services.ts'
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'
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

/** What the run serves its clones on the host, looked up once its snapshot is planned. */
export interface RunRelayLookup {
  sinkholeIpFor(runId: string): LabBridgeIpv4 | undefined
  readonly extServices: Pick<LabRunExtServices, 'extHostFor' | 'bindClone'>
}

/** Whether a clone has a stand-in for the resolver of a cold fork, or why it has none. */
function resolverLossOf(
  resolver: ForkPgResolverPlan,
  sinkholeIp: LabBridgeIpv4 | null,
): string | null {
  switch (resolver.kind) {
    case 'engine_internal':
      return null
    case 'fork_sinkhole':
      return sinkholeIp === null ? 'sinkhole: the run has none armed to relay' : null
    default:
      resolver satisfies never
      return 'resolver: no clone has a stand-in for it'
  }
}

/** Whether the app of a cold fork reaches a service through `peer` that no container of a guest can. */
function peerLost({ attestedBy }: PgForkBridgePeer, env: ConfigEnv): boolean {
  switch (attestedBy) {
    case 'run_ext_sidecar':
    case 'sensors_descriptor':
      return true
    case 'run_egress_sink':
      // Without a canary relay no sink is bound behind it: its listener drops every connection.
      return readCanaryRelayConfig(env).relaySocketPath !== null
    default:
      attestedBy satisfies never
      return true
  }
}

/** What a cold fork of the candidate has that keeps it from being cloned, or `null`. */
async function lossOf(
  { target, admit, env }: SnapshotCandidate,
  sinkholeIp: LabBridgeIpv4 | null,
): Promise<string | null> {
  const resolverLoss = resolverLossOf(target.resolver, sinkholeIp)
  if (resolverLoss !== null) return resolverLoss
  if (target.originBase.bind !== '127.0.0.1')
    return `origin: a guest's app answers on 127.0.0.1, not ${target.originBase.bind}`
  const admission = await admit()
  if (admission.kind === 'unavailable') return `${admission.reason}: ${admission.detail}`
  const peer = admission.peers.find(admitted => peerLost(admitted, env))
  return peer === undefined ? null : `bridged_peer: ${peer.name} is not reachable from a guest`
}

/** The streams the run has for its clones: its sinkhole's, its external services', or nothing at all. */
function relayedOf(
  { runId, target: { resolver }, env }: SnapshotCandidate,
  sinkholeIp: LabBridgeIpv4 | null,
  { extServices: services }: RunRelayLookup,
): RelayedServices {
  const host = services.extHostFor(runId)
  if (sinkholeIp === null && host === undefined) return { kind: 'none' }
  return {
    ...{ kind: 'run_services', sinkholeIp, env },
    ext: host === undefined ? null : { host, services },
    // A run without a sinkhole armed no event sink here: its relays report on their diagnostics channels.
    emit:
      resolver.kind === 'fork_sinkhole'
        ? resolver.spec.emit
        : (kind, _message, detail) => channel(kind).publish(detail),
  }
}

/** The candidate's plan on `host`, or what its clones would lose. */
export async function eligibleOn(
  host: CloningHost,
  candidate: SnapshotCandidate,
  relays: RunRelayLookup,
): Promise<EligibleRun | ColdDockerFallback> {
  const sinkholeIp = relays.sinkholeIpFor(candidate.runId) ?? null
  const loss = await lossOf(candidate, sinkholeIp)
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
    relayed: relayedOf(candidate, sinkholeIp, relays),
  }
  return { kind: 'eligible', key, plan }
}

/**
 * The snapshots of a host whose artifacts are in `kovoHome`, for the runs whose relays `relays` finds. The host is probed
 * (and a named home read) once, for the first run that forks, whoever looks its relays up.
 */
export function hostForkSnapshots(
  kovoHome: string | (() => string),
): (relays: RunRelayLookup) => ForkSnapshots {
  let probed: ReturnType<typeof probeCloningHost> | null = null
  return relays => ({
    engine: VM_SNAPSHOT_ENGINE,
    eligibilityOf: async candidate => {
      probed ??= probeCloningHost(typeof kovoHome === 'string' ? kovoHome : kovoHome()).catch(
        (err: unknown) => cold(`probe: ${errorText(err)}`),
      )
      const host = await probed
      return host.kind === 'cold_docker_only' ? host : eligibleOn(host, candidate, relays)
    },
  })
}

export const HOST_FORK_SNAPSHOTS = hostForkSnapshots(() => join(homedir(), '.kovo'))
