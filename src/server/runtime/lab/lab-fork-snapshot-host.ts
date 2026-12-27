/**
 * What this host can clone lab runs with (`layer: runtime`): KVM, the pinned QEMU / socat bundle under `~/.kovo/vm` and
 * the guest image built beside it (`vm-guest-image.ts`), probed once per process and only when a run forks. The probe
 * hashes every file it would run or boot, and starts nothing.
 *
 * A host that has all of it clones every target but those {@link lossOrPeersOf} names, which stay on cold Docker with the reason.
 * A run's filesystem sentinel and sinkhole do not hold it back: no host-bound sensor counts as reaching a clone, so a
 * round that relies on one takes an independent boot (`prove-sensor-clone-reach.ts`). Each clone gets its own host streams
 * of what the run has ({@link relayedOf}), but no container of the guest is routed to them: a service the app itself dials
 * over the lab network (`kovo-ext`, a bound `kovo-egress`, a sidecar of the sensors descriptor) would be gone in a clone
 * ({@link peerReachOf}, {@link GuestPeerRoute}). A relay with no canary listener behind it is no such service.
 */
import { channel } from 'node:diagnostics_channel'
import * as fs from 'node:fs/promises'
import { availableParallelism, homedir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { z } from 'zod'
import {
  SNAPSHOT_HOST_MANIFESTS,
  snapshotBundleGaps,
  vmArch,
} from '../../../../packages/cli/src/runtime/vm-artifacts.mjs'
import { readCanaryRelayConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import { networkEndpoint } from './lab-fork-pg-peers.ts'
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
import { probeAndCleanupStaleUnixSocket } from './lab-socket-dir.ts'
import { isRfc1918Ipv4 } from './sandbox-rule-add-host.ts'
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { probeHostVmCapability } from './vm/vm-capability.ts'
import type { ClonePeerTarget } from './vm/vm-clone-relays.ts'
import { errorText } from './vm/vm-guest-engine.ts'
import type { ColdDockerFallback, KvmSnapshotHost } from './vm/vm-guest-engine.ts'
import { VM_GUEST_PORTS, readVmGuestImage } from './vm/vm-guest-image.ts'

/** One message per attested peer the engine could not be asked about: `{ by, peer, detail }`. */
const peerUnresolved = channel('lab.fork.snapshot_peer_unresolved')

/**
 * No guest image leads a container to a host relay yet: a fork bridge is `--internal`, and only the guest's own network
 * namespace reaches `VM_GUEST_RELAY_IP`. An app that dials such a peer would be cloned without it, so its run stays cold.
 */
const PEER_ROUTE: GuestPeerRoute = { kind: 'none' }

/**
 * Where a farm's canary relay container has the host directory of its one upstream, and that socket's name in it: every
 * connection it accepts goes to this AF_UNIX socket, which the canary broker of a run binds.
 */
const CANARY_RELAY_MOUNT = { destination: '/run/oob', socket: 'canary.sock' } as const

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

/**
 * Whether a guest's app reaches a live peer that the operator's sensors descriptor attests.
 *
 *   - `none`: nothing in the guest answers the peer's names or routes to its relay, so the peer is lost.
 *   - `live_bridge_relay`: each clone relays the peer's exposed TCP ports to its address on the live bridge
 *     (`openCloneRelays`). The guest must lead the peer's names to those relays, and the host must have a route to the
 *     bridge (a rootless engine's is in a network namespace of its own).
 */
export type GuestPeerRoute = { readonly kind: 'none' } | { readonly kind: 'live_bridge_relay' }

/** What the run serves its clones on the host, looked up once its snapshot is planned. */
export interface RunRelayLookup {
  readonly peerRoute: GuestPeerRoute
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

/** What becomes of a live peer in a guest. */
type PeerReach =
  /** Its clones dial it through these streams. */
  | { readonly kind: 'relayed'; readonly targets: readonly ClonePeerTarget[] }
  /** Nothing answers behind it in this run, so a clone without it loses nothing. */
  | { readonly kind: 'idle' }
  /** The app of a cold fork reaches a service through it that no container of a guest can. */
  | { readonly kind: 'lost' }

const peerDoc = z.looseObject({
  Id: z.string(),
  Config: z.looseObject({ ExposedPorts: z.record(z.string(), z.unknown()).nullish() }),
  NetworkSettings: z.looseObject({ Ports: z.record(z.string(), z.unknown()).nullish() }),
  Mounts: z
    .array(z.looseObject({ Type: z.string(), Source: z.string(), Destination: z.string() }))
    .nullish(),
})
type PeerDoc = z.infer<typeof peerDoc>

/**
 * Whether the peer is a canary relay no broker listens behind: its bind at {@link CANARY_RELAY_MOUNT} says what it is (a
 * name or a label never does), and the run neither configures a relay socket nor does anything accept on the peer's own.
 * A run binds its canary listeners before it forks. Rejects when the host cannot tell.
 */
async function isIdleCanaryRelay({ Mounts }: PeerDoc, env: ConfigEnv): Promise<boolean> {
  const { destination, socket } = CANARY_RELAY_MOUNT
  const [mount, ...others] = (Mounts ?? []).filter(m => m.Destination === destination)
  if (mount === undefined || others.length > 0) return false
  if (mount.Type !== 'bind' || !isAbsolute(mount.Source)) return false
  if (readCanaryRelayConfig(env).relaySocketPath !== null) return false
  // An engine on another host names a directory that is not here: its socket would look absent.
  if (!(await fs.stat(mount.Source)).isDirectory()) return false
  return (await probeAndCleanupStaleUnixSocket(join(mount.Source, socket))).kind !== 'live'
}

/** `peer`'s exposed TCP endpoints on the live bridge; empty when the engine attests no private address or port of it. */
function liveBridgeTargets(
  doc: PeerDoc,
  networkName: string,
  { name }: PgForkBridgePeer,
): readonly ClonePeerTarget[] {
  const endpoint = networkEndpoint(doc, networkName)
  const ip = endpoint.kind === 'endpoint' ? endpoint.ep.IPAddress : null
  if (typeof ip !== 'string' || !isRfc1918Ipv4(ip)) return []
  const exposed = { ...doc.Config.ExposedPorts, ...doc.NetworkSettings.Ports }
  const ports = Object.keys(exposed).flatMap(key => {
    const [port, protocol] = key.split('/')
    return protocol === 'tcp' ? [Number(port)] : []
  })
  return ports.sort((a, b) => a - b).map(port => ({ name, ip, port }))
}

/** What becomes of a peer that the operator's sensors descriptor attests, as the engine describes it now. */
async function descriptorPeerReachOf(
  { io, target, env, signal }: SnapshotCandidate,
  peer: PgForkBridgePeer,
  route: GuestPeerRoute,
): Promise<PeerReach> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', peer.container]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = peerDoc.parse(JSON.parse(await io.live.exec.run(argv, signal)))
  if (doc.Id !== peer.container) return { kind: 'lost' }
  if (await isIdleCanaryRelay(doc, env)) return { kind: 'idle' }
  switch (route.kind) {
    case 'none':
      return { kind: 'lost' }
    case 'live_bridge_relay': {
      const targets = liveBridgeTargets(doc, target.networkName, peer)
      return targets.length === 0 ? { kind: 'lost' } : { kind: 'relayed', targets }
    }
    default:
      route satisfies never
      return { kind: 'lost' }
  }
}

async function peerReachOf(
  candidate: SnapshotCandidate,
  peer: PgForkBridgePeer,
  route: GuestPeerRoute,
): Promise<PeerReach> {
  const { attestedBy } = peer
  switch (attestedBy) {
    case 'run_ext_sidecar':
      return { kind: 'lost' }
    case 'sensors_descriptor':
      return descriptorPeerReachOf(candidate, peer, route).catch((err: unknown) => {
        candidate.signal.throwIfAborted()
        peerUnresolved.publish({ by: 1, peer: peer.name, detail: errorText(err) })
        return { kind: 'lost' }
      })
    case 'run_egress_sink':
      // Without a canary relay no sink is bound behind it: its listener drops every connection.
      return {
        kind: readCanaryRelayConfig(candidate.env).relaySocketPath === null ? 'idle' : 'lost',
      }
    default:
      attestedBy satisfies never
      return { kind: 'lost' }
  }
}

/** The streams that stand in for `peers`, or the first peer that has none and needs one. */
async function peerTargetsOf(
  candidate: SnapshotCandidate,
  peers: readonly PgForkBridgePeer[],
  route: GuestPeerRoute,
): Promise<
  | Extract<PeerReach, { readonly kind: 'relayed' }>
  | { readonly kind: 'lost'; readonly peer: string }
> {
  const targets: ClonePeerTarget[] = []
  for (const peer of peers) {
    const reach = await peerReachOf(candidate, peer, route)
    if (reach.kind === 'lost') return { kind: 'lost', peer: peer.name }
    if (reach.kind === 'relayed') targets.push(...reach.targets)
  }
  return { kind: 'relayed', targets }
}

/** What a cold fork of the candidate has that keeps it from being cloned, or the peers its clones relay. */
async function lossOrPeersOf(
  candidate: SnapshotCandidate,
  sinkholeIp: LabBridgeIpv4 | null,
  route: GuestPeerRoute,
): Promise<string | readonly ClonePeerTarget[]> {
  const { target, admit } = candidate
  const resolverLoss = resolverLossOf(target.resolver, sinkholeIp)
  if (resolverLoss !== null) return resolverLoss
  if (target.originBase.bind !== '127.0.0.1')
    return `origin: a guest's app answers on 127.0.0.1, not ${target.originBase.bind}`
  const admission = await admit()
  if (admission.kind === 'unavailable') return `${admission.reason}: ${admission.detail}`
  const reached = await peerTargetsOf(candidate, admission.peers, route)
  return reached.kind === 'lost'
    ? `bridged_peer: ${reached.peer} is not reachable from a guest`
    : reached.targets
}

/** The streams the run has for its clones: its sinkhole's, its external services', its peers', or nothing at all. */
function relayedOf(
  { runId, target: { resolver }, env }: SnapshotCandidate,
  sinkholeIp: LabBridgeIpv4 | null,
  { extServices: services }: RunRelayLookup,
  peers: readonly ClonePeerTarget[],
): RelayedServices {
  const host = services.extHostFor(runId)
  if (sinkholeIp === null && host === undefined && peers.length === 0) return { kind: 'none' }
  return {
    ...{ kind: 'run_services', sinkholeIp, env, peers },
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
  const peers = await lossOrPeersOf(candidate, sinkholeIp, relays.peerRoute)
  if (typeof peers === 'string') return cold(peers)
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
    relayed: relayedOf(candidate, sinkholeIp, relays, peers),
  }
  return { kind: 'eligible', key, plan }
}

/**
 * The snapshots of a host whose artifacts are in `kovoHome`, for the runs whose relays `relays` finds. The host is probed
 * (and a named home read) once, for the first run that forks, whoever looks its relays up.
 */
export function hostForkSnapshots(
  kovoHome: string | (() => string),
): (relays: Omit<RunRelayLookup, 'peerRoute'>) => ForkSnapshots {
  let probed: ReturnType<typeof probeCloningHost> | null = null
  return relays => ({
    engine: VM_SNAPSHOT_ENGINE,
    eligibilityOf: async candidate => {
      probed ??= probeCloningHost(typeof kovoHome === 'string' ? kovoHome : kovoHome()).catch(
        (err: unknown) => cold(`probe: ${errorText(err)}`),
      )
      const host = await probed
      return host.kind === 'cold_docker_only'
        ? host
        : eligibleOn(host, candidate, { ...relays, peerRoute: PEER_ROUTE })
    },
  })
}

export const HOST_FORK_SNAPSHOTS = hostForkSnapshots(() => join(homedir(), '.kovo'))
