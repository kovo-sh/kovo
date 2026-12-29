/**
 * What this host can clone lab runs with (`layer: runtime`): KVM, the pinned QEMU / socat bundle under `~/.kovo/vm` and
 * the guest image built beside it (`vm-guest-image.ts`), probed once per process and only when a run forks. The probe
 * hashes every file it would run or boot, and starts nothing.
 *
 * A host that has all of it clones every target but those {@link lossOrPeersOf} names, which stay on cold Docker with the reason.
 * A run's filesystem sentinel and sinkhole do not hold it back: no host-bound sensor counts as reaching a clone, so a
 * round that relies on one takes an independent boot (`prove-sensor-clone-reach.ts`). Each clone gets its own host streams
 * of what the run has ({@link relayedOf}). Of the services the app itself dials over the lab network, a sidecar of the
 * sensors descriptor gets a stand-in in the guest that leads to those streams ({@link GuestPeerRoute}); the run's own
 * `kovo-ext` and a bound `kovo-egress` get none, and would be gone in a clone ({@link peerReachOf}). A relay with no service
 * of this run behind it is no such service ({@link isIdleSocketRelay}).
 */
import { channel } from 'node:diagnostics_channel'
import * as fs from 'node:fs/promises'
import { availableParallelism, homedir, networkInterfaces } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { z } from 'zod'
import { LAB_EXT_DIR, LAB_EXT_PIPES } from '../../../../packages/cli/src/lab-ext.mjs'
import {
  SNAPSHOT_HOST_MANIFESTS,
  snapshotBundleGaps,
  snapshotHostTarget,
} from '../../../../packages/cli/src/runtime/vm-artifacts.mjs'
import { assertNever } from '../../../shared/run-status.ts'
import { readCanaryRelayConfig } from '../../core/config/index.ts'
import { hasActiveCanaryRelayBinding } from '../../core/ports/canary-relay-binding.ts'
import { shortId } from './lab-db-anchor.ts'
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
import { isPeerAddressOn, podmanNetnsRouteOf } from './lab-podman-peer-route.ts'
import type { PodmanNetnsRoute } from './lab-podman-peer-route.ts'
import { probeAndCleanupStaleUnixSocket } from './lab-socket-dir.ts'
import { isRfc1918Ipv4 } from './sandbox-rule-add-host.ts'
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { probeHostVmCapability } from './vm/vm-capability.ts'
import { VM_GUEST_RELAY_PORTS, peerRelayPorts } from './vm/vm-clone-relays.ts'
import type { ClonePeerTarget, ClonePeerTransport, GuestPeer } from './vm/vm-clone-relays.ts'
import { errorText } from './vm/vm-guest-engine.ts'
import type { ColdDockerFallback, KvmSnapshotHost } from './vm/vm-guest-engine.ts'
import { VM_GUEST_PORTS, readVmGuestImage } from './vm/vm-guest-image.ts'
import { kvmGuestShape } from './vm/vm-machine-spec.ts'
import { isTcpPort } from './vm/vm-podman-peer-relay.ts'

/** One message per attested peer the engine could not be asked about: `{ by, peer, detail }`. */
const peerUnresolved = channel('lab.fork.snapshot_peer_unresolved')

/**
 * The containers that only forward: each has one host directory bound at `destination`, and sends every connection it
 * accepts to one of the AF_UNIX `sockets` in it, which a process of this host serves.
 */
interface SocketRelay {
  readonly destination: string
  readonly sockets: readonly string[]
  /** Whether the run itself has a service behind it, listening yet or not. */
  readonly servedBy: (candidate: SnapshotCandidate, relays: RunRelayLookup) => boolean
  /** What a listener on one of the sockets means when {@link servedBy} knows of no service: nothing, or an unknown one. */
  readonly unservedListener: 'idle' | 'lost'
}

/**
 * Whether canary callbacks reach a broker over a relay socket: the environment names one (bound yet or not), or a broker
 * of this process holds one it was given directly. Any broker counts, since a binding does not say which run it serves.
 */
const canaryRelayServed = ({ env }: SnapshotCandidate): boolean =>
  readCanaryRelayConfig(env).relaySocketPath !== null || hasActiveCanaryRelayBinding()

const SOCKET_RELAYS: readonly SocketRelay[] = [
  {
    // A farm's canary relay: the canary broker of a run binds its socket. The farm's own demultiplexer may listen there
    // with no canary behind it, and drops what it gets.
    ...{ destination: '/run/oob', sockets: ['canary.sock'] },
    servedBy: canaryRelayServed,
    unservedListener: 'idle',
  },
  {
    // The mail catcher's front beside an attached stack (and the sign-in provider's and webhook sink's: one container).
    ...{ destination: LAB_EXT_DIR, sockets: LAB_EXT_PIPES.map(({ socket }) => socket) },
    servedBy: ({ runId }, { extServices }) => extServices.extHostFor(runId) !== undefined,
    unservedListener: 'lost',
  },
]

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
  // Only Linux on KVM: a Mac is refused here, Apple Silicon as `hvf_not_enabled`.
  const target = snapshotHostTarget(process.platform, process.arch)
  if (target.kind === 'unsupported') return cold(`${target.gap.reason}: ${target.gap.detail}`)
  const { arch } = target
  const image = await readVmGuestImage(kovoHome, arch)
  if (image.kind === 'not_provisioned') return cold(`guest_image_missing: ${image.detail}`)
  const { path, sha256, boot, agentKey } = image
  const { qemuVersion } = SNAPSHOT_HOST_MANIFESTS[arch]
  const vm = await probeHostVmCapability({
    ...{ platform: process.platform, arch, kvmDevice: '/dev/kvm' },
    artifactRoot: join(kovoHome, 'vm', 'snapshot-host', qemuVersion),
    guestImage: { path, sha256, boot },
  })
  if (vm.kind === 'cold_docker_only') return cold(`${vm.reason}: ${vm.detail}`)
  if (vm.kind === 'hvf_snapshot') return cold('hvf_not_enabled: no guest image is cloned under HVF')
  const [gap] = await snapshotBundleGaps({ fs }, { kovoHome })
  if (gap !== undefined) return cold(`${gap.reason}: ${gap.detail}`)
  return { kind: 'cloning_host', vm, agentKey }
}

/**
 * Whether a guest's app reaches a live peer that the operator's sensors descriptor attests.
 *
 *   - `none`: this host has no route to the live bridge, so a peer that must be dialed there is lost.
 *   - `live_bridge_relay`: each clone relays the peer's exposed TCP ports to its address on the live bridge
 *     (`openCloneRelays`), and a stand-in in the guest leads the peer's names to those relays (`snapshotPodOf`).
 *   - `podman_rootless_netns_relay`: the same, but the bridge is in rootless Podman's network namespace, and each clone's
 *     relay runs in there (`vm-podman-peer-relay.ts`).
 */
export type GuestPeerRoute =
  | { readonly kind: 'none' }
  | { readonly kind: 'live_bridge_relay' }
  | ({ readonly kind: 'podman_rootless_netns_relay' } & PodmanNetnsRoute)

type RelayedPeerRoute = Exclude<GuestPeerRoute, { readonly kind: 'none' }>

/** A network as Docker's API spells it, or Podman's own. */
const bridgeDoc = z.union([
  z.looseObject({ Id: z.hash('sha256'), Driver: z.literal('bridge') }).transform(({ Id }) => Id),
  z.looseObject({ id: z.hash('sha256'), driver: z.literal('bridge') }).transform(({ id }) => id),
])

/**
 * The route to `candidate`'s live peers. Docker names a bridge after its network's id, so a host interface of that name is
 * the bridge itself. A rootless Podman's is looked for in its own namespace, by the same id. Any other engine's is not on
 * this host, where its addresses may belong to something else.
 */
type PeerRouteInput = Pick<SnapshotCandidate, 'io' | 'target' | 'env' | 'signal'>

export async function peerRouteOf(
  { env, io, target: { networkName }, signal }: PeerRouteInput,
  interfaces: () => Readonly<Record<string, unknown>> = networkInterfaces,
): Promise<GuestPeerRoute> {
  const argv = ['network', 'inspect', '--format', '{{json .}}', networkName]
  assertSandboxRuleArgv(argv, 'lab')
  try {
    const networkId = bridgeDoc.parse(JSON.parse(await io.live.exec.run(argv, signal)))
    if (Object.hasOwn(interfaces(), `br-${shortId(networkId)}`))
      return { kind: 'live_bridge_relay' }
    const route = await podmanNetnsRouteOf({ networkName, networkId, env, signal })
    return route === null ? { kind: 'none' } : { kind: 'podman_rootless_netns_relay', ...route }
  } catch (err) {
    signal.throwIfAborted()
    peerUnresolved.publish({ by: 1, peer: networkName, detail: errorText(err) })
    return { kind: 'none' }
  }
}

/** What the run serves its clones on the host, looked up once its snapshot is planned. */
export interface RunRelayLookup {
  readonly peerRoute: GuestPeerRoute
  sinkholeIpFor(runId: string): LabBridgeIpv4 | undefined
  readonly extServices: Pick<LabRunExtServices, 'extHostFor' | 'servesSocketsIn' | 'bindClone'>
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
  /** The run's own external services are behind it: its clones dial their own scope of them, never the shared one. */
  | { readonly kind: 'own_services'; readonly ports: GuestPeer['ports'] }
  /** Nothing answers behind it in this run, so a clone without it loses nothing. */
  | { readonly kind: 'idle' }
  /** The app of a cold fork reaches a service through it that no container of a guest can, and `why`. */
  | LostPeer

interface LostPeer {
  readonly kind: 'lost'
  readonly why: string
}

const lost = (why: string): LostPeer => ({ kind: 'lost', why })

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
 * Whether the peer is a relay with no service behind it: its one bind at a {@link SOCKET_RELAYS} destination says what it
 * is (a name or a label never does), the run has no service behind it, and what accepts on its sockets, if anything, is
 * known to be none ({@link SocketRelay.unservedListener}). A run binds its canary listeners and its external services
 * before it forks. Rejects when the host cannot tell, as for a file that is no socket.
 */
async function isIdleSocketRelay(
  { Mounts }: PeerDoc,
  candidate: SnapshotCandidate,
  relays: RunRelayLookup,
): Promise<boolean> {
  const found = SOCKET_RELAYS.flatMap(relay =>
    (Mounts ?? [])
      .filter(m => m.Destination === relay.destination)
      .map(mount => ({ relay, mount })),
  )
  const [only, ...others] = found
  if (only === undefined || others.length > 0) return false
  const { relay, mount } = only
  if (mount.Type !== 'bind' || !isAbsolute(mount.Source)) return false
  if (relay.servedBy(candidate, relays)) return false
  // An engine on another host names a directory that is not here: its sockets would look absent.
  if (!(await fs.stat(mount.Source)).isDirectory()) return false
  for (const socket of relay.sockets) {
    const { kind } = await probeAndCleanupStaleUnixSocket(join(mount.Source, socket))
    if (kind === 'live' && relay.unservedListener === 'lost') return false
  }
  return true
}

/** The guest port of each clone's own stream for a front's socket (`openCloneRelays` binds them with these services). */
const EXT_RELAY_PORTS: Readonly<Record<string, number>> = {
  'oidc.sock': VM_GUEST_RELAY_PORTS.oidc,
  'smtp.sock': VM_GUEST_RELAY_PORTS.smtp,
  'http.sock': VM_GUEST_RELAY_PORTS.http,
}

/**
 * What becomes of a front of external services this run has bound. Relayed live, a clone's mail would be in the inbox the
 * whole run shares and missing from its own. `null` when the peer is no such front, or the run has none bound.
 */
function ownServicesOf(
  { Mounts }: PeerDoc,
  { runId }: SnapshotCandidate,
  { extServices }: RunRelayLookup,
): PeerReach | null {
  if (extServices.extHostFor(runId) === undefined) return null
  const fronts = (Mounts ?? []).filter(m => m.Destination === LAB_EXT_DIR)
  const [mount, ...others] = fronts
  if (mount === undefined) return null
  if (others.length > 0 || mount.Type !== 'bind')
    return lost(`${LAB_EXT_DIR} is not one bind mount`)
  // Another process serves this front: what a cold fork sends it, no scope of this run would hold.
  if (!extServices.servesSocketsIn(runId, mount.Source))
    return lost(`this run does not serve the sockets in its ${LAB_EXT_DIR}`)
  const ports = LAB_EXT_PIPES.flatMap(({ socket, port }) => {
    const relayPort = EXT_RELAY_PORTS[socket]
    return relayPort === undefined ? [] : [{ port, relayPort }]
  })
  return ports.length === LAB_EXT_PIPES.length
    ? { kind: 'own_services', ports }
    : lost('a clone has no stream for one of its sockets')
}

/** Why `route` does not lead to `ip`, or may lead to something else that has it; null when it leads to the peer. */
function addressLossOf(route: RelayedPeerRoute, ip: string): string | null {
  switch (route.kind) {
    case 'live_bridge_relay':
      return isRfc1918Ipv4(ip) ? null : `peer IP ${ip} is not a private address`
    case 'podman_rootless_netns_relay':
      return isPeerAddressOn(route, ip)
        ? null
        : `peer IP outside bridge subnet: ${ip} is no container address of ${route.subnet}`
    default:
      return assertNever(route)
  }
}

/** The TCP ports the engine attests that `doc` exposes, in order. */
function exposedTcpPorts({ Config, NetworkSettings }: PeerDoc): readonly number[] {
  const exposed = { ...Config.ExposedPorts, ...NetworkSettings.Ports }
  const ports = Object.keys(exposed).flatMap(key => {
    const [text, protocol] = key.split('/')
    const port = Number(text)
    return protocol === 'tcp' && isTcpPort(port) ? [port] : []
  })
  return ports.sort((a, b) => a - b)
}

/** `peer`'s exposed TCP endpoints on the live bridge, or what it lacks. Its own lack of a port comes before the route's. */
function liveBridgeReachOf(
  doc: PeerDoc,
  networkName: string,
  { name }: PgForkBridgePeer,
  route: GuestPeerRoute,
): PeerReach {
  const ports = exposedTcpPorts(doc)
  if (ports.length === 0) return lost('declares no TCP port')
  if (route.kind === 'none') return lost('no bridge route to guest')
  const endpoint = networkEndpoint(doc, networkName)
  const ip = endpoint.kind === 'endpoint' ? endpoint.ep.IPAddress : null
  if (typeof ip !== 'string' || ip === '') return lost(`no IP on network ${networkName}`)
  const why = addressLossOf(route, ip)
  return why === null
    ? { kind: 'relayed', targets: ports.map(port => ({ name, ip, port })) }
    : lost(why)
}

/** What becomes of a peer that the operator's sensors descriptor attests, as the engine describes it now. */
async function descriptorPeerReachOf(
  candidate: SnapshotCandidate,
  peer: PgForkBridgePeer,
  relays: RunRelayLookup,
): Promise<PeerReach> {
  const { io, target, signal } = candidate
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', peer.container]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = peerDoc.parse(JSON.parse(await io.live.exec.run(argv, signal)))
  if (doc.Id !== peer.container) return lost('unattested peer: the engine answered another id')
  if (await isIdleSocketRelay(doc, candidate, relays)) return { kind: 'idle' }
  // A clone has its own streams of these: no route to the live bridge is needed.
  const own = ownServicesOf(doc, candidate, relays)
  return own ?? liveBridgeReachOf(doc, target.networkName, peer, relays.peerRoute)
}

async function peerReachOf(
  candidate: SnapshotCandidate,
  peer: PgForkBridgePeer,
  relays: RunRelayLookup,
): Promise<PeerReach> {
  const { attestedBy } = peer
  switch (attestedBy) {
    case 'run_ext_sidecar':
      return lost("a sidecar of the run's own that no clone has")
    case 'sensors_descriptor':
      return descriptorPeerReachOf(candidate, peer, relays).catch((err: unknown) => {
        candidate.signal.throwIfAborted()
        const detail = errorText(err)
        peerUnresolved.publish({ by: 1, peer: peer.name, detail })
        return lost(`unresolved: ${detail.replace(/\s+/g, ' ')}`)
      })
    case 'run_egress_sink':
      // Without a canary relay no sink is bound behind it: its listener drops every connection.
      return canaryRelayServed(candidate)
        ? lost('an egress sink with a canary relay that no clone has')
        : { kind: 'idle' }
    default:
      attestedBy satisfies never
      return lost('unattested peer')
  }
}

/** What the clones have in place of the live peers: the streams to relay, and the guest's stand-ins that lead to them. */
interface ReachedPeers {
  readonly kind: 'reached'
  readonly targets: readonly ClonePeerTarget[]
  readonly standIns: readonly GuestPeer[]
}

/** What stands in for `peers`, or every peer that has nothing and needs it, as `name (why)`. */
async function peerTargetsOf(
  candidate: SnapshotCandidate,
  peers: readonly PgForkBridgePeer[],
  relays: RunRelayLookup,
): Promise<ReachedPeers | { readonly kind: 'lost'; readonly unreachable: string }> {
  const reached: {
    readonly peer: PgForkBridgePeer
    readonly reach: Exclude<PeerReach, LostPeer>
  }[] = []
  const unreachable: string[] = []
  for (const peer of peers) {
    const reach = await peerReachOf(candidate, peer, relays)
    if (reach.kind === 'lost') unreachable.push(`${peer.name} (${reach.why})`)
    else reached.push({ peer, reach })
  }
  if (unreachable.length > 0) return { kind: 'lost', unreachable: unreachable.join(', ') }
  const targets = reached.flatMap(({ reach }) => (reach.kind === 'relayed' ? reach.targets : []))
  // The rows `openCloneRelays` binds for the same targets.
  const rows = peerRelayPorts(targets)
  const standIns = reached.flatMap(({ peer: { name, aliases }, reach }): GuestPeer[] => {
    switch (reach.kind) {
      case 'relayed': {
        const own = rows.filter(({ target }) => reach.targets.includes(target))
        const ports = own.map(row => ({ port: row.target.port, relayPort: row.guestPort }))
        return [{ name, aliases, ports }]
      }
      case 'own_services':
        return [{ name, aliases, ports: reach.ports }]
      case 'idle':
        return []
      default:
        return assertNever(reach)
    }
  })
  return { kind: 'reached', targets, standIns }
}

/**
 * What a cold fork of the candidate has that keeps it from being cloned, or what they have for its peers. Whether the live
 * stack would admit a cold fork at this moment is not asked: a clone is made of `S_0` alone and shares nothing with it.
 */
async function lossOrPeersOf(
  candidate: SnapshotCandidate,
  sinkholeIp: LabBridgeIpv4 | null,
  relays: RunRelayLookup,
): Promise<string | ReachedPeers> {
  const { target, peers } = candidate
  const resolverLoss = resolverLossOf(target.resolver, sinkholeIp)
  if (resolverLoss !== null) return resolverLoss
  if (target.originBase.bind !== '127.0.0.1')
    return `origin: a guest's app answers on 127.0.0.1, not ${target.originBase.bind}`
  const reached = await peerTargetsOf(candidate, peers, relays)
  return reached.kind === 'lost' ? `bridged_peer: ${reached.unreachable}` : reached
}

/** How a clone's relays reach the peers that `route` leads to. */
function peerTransportOf(route: GuestPeerRoute): ClonePeerTransport {
  switch (route.kind) {
    case 'none': // it leads to no peer, so nothing is dialed
    case 'live_bridge_relay':
      return { kind: 'host_bridge' }
    case 'podman_rootless_netns_relay': {
      const { podmanBinary, bridgeIf, bridgeMac, gatewayIp } = route
      return { kind: 'podman_rootless_netns', podmanBinary, bridgeIf, bridgeMac, gatewayIp }
    }
    default:
      return assertNever(route)
  }
}

/** The streams the run has for its clones: its sinkhole's, its external services', its peers', or nothing at all. */
function relayedOf(
  { runId, target: { resolver }, env }: SnapshotCandidate,
  sinkholeIp: LabBridgeIpv4 | null,
  { extServices: services, peerRoute }: RunRelayLookup,
  peers: readonly ClonePeerTarget[],
): RelayedServices {
  const host = services.extHostFor(runId)
  if (sinkholeIp === null && host === undefined && peers.length === 0) return { kind: 'none' }
  return {
    ...{ kind: 'run_services', sinkholeIp, env, peers },
    peerTransport: peerTransportOf(peerRoute),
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
  const peers = await lossOrPeersOf(candidate, sinkholeIp, relays)
  if (typeof peers === 'string') return cold(peers)
  const { key, env, io, memoryBytes, cpus } = candidate
  const { stateDir } = io.supervisor
  // Short (`sun_path`), and the grammar of a VM refuses the RAM-backed `/tmp`.
  const socketBaseDir = env.XDG_RUNTIME_DIR ?? '/var/tmp'
  const guest = {
    shape: kvmGuestShape(host.vm.arch, {
      cpus: Math.min(availableParallelism(), Math.ceil(cpus) + 1),
      memoryMiB: Math.ceil(memoryBytes / MIB) + GUEST_SYSTEM_MIB,
    }),
    ...{ ...VM_GUEST_PORTS, agentKey: host.agentKey },
  }
  const pod = snapshotPodOf(candidate, guest, peers.standIns)
  const plan: SnapshotPlan = {
    kind: 'kvm_snapshot',
    ...{ host: host.vm, scratchBaseDir: stateDir, socketBaseDir, env, pod },
    relayed: relayedOf(candidate, sinkholeIp, relays, peers.targets),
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
        : eligibleOn(host, candidate, {
            ...relays,
            peerRoute: await peerRouteOf(candidate),
          })
    },
  })
}

export const HOST_FORK_SNAPSHOTS = hostForkSnapshots(() => join(homedir(), '.kovo'))
