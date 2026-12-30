/**
 * The host sockets of one snapshot-fork clone. Sibling clones wake with identical guest IPs, so a shared host listener
 * could not tell them apart; here every clone has its own AF_UNIX sockets, reached only through its own QEMU's `guestfwd`
 * relays, and the socket a connection arrives on is the clone's identity (`vm-fork:<forkId>`).
 *
 * The sockets live in their own short directory, never in the clone's disk directory: a run's overlay path is long, and
 * `sun_path` holds 107 bytes. The relay (socat) runs as this uid, so the directory is 0700.
 */
import { chmodSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { posix } from 'node:path'
import type { ConfigEnv } from '../../../core/config/index.ts'
import { RunScope } from '../../../core/fx/run-scope.ts'
import { assertNever } from '../../../../shared/run-status.ts'
import { listenDisposableStream } from '../../disposable-handles.ts'
import { bindVmCloneSinkholeHost } from '../lab-net-sinkhole-sidecar.ts'
import {
  LAB_EGRESS_SINK_PORT,
  LAB_EGRESS_SINK_SOCKET_FILE,
  bindVmCloneEgressSink,
  vmCloneListener,
} from '../lab-proxy-egress-sink.ts'
import type { VmCloneListener } from '../lab-proxy-egress-sink.ts'
import { SINKHOLE_SOCKET_FILE } from '../lab-proxy-spec.ts'
import type { LabExtCloneHost, LabRunExtServices } from '../lab-run-ext-services.ts'
import { createLabSocketDir } from '../lab-socket-dir.ts'
import type { LabBridgeIpv4 } from '../sandbox-rule-dns.ts'
import { assertVmHostPath } from '../sandbox-rule-vm.ts'
import type { VmGuestForward } from './vm-machine-spec.ts'
import { openPodmanPeerRelay } from './vm-podman-peer-relay.ts'
import type { PodmanNetnsBridge, PodmanPeerSegment } from './vm-podman-peer-relay.ts'

/** Where every guest reaches its clone's host relays (inside slirp's own 10.0.2.0/24). */
export const VM_GUEST_RELAY_IP = '10.0.2.100'
/** One guest port per host stream; frozen into the guest image like the address. */
export const VM_GUEST_RELAY_PORTS = {
  egress: LAB_EGRESS_SINK_PORT,
  sinkhole: 8090,
  oidc: 8091,
  smtp: 8092,
  http: 8093,
} as const

/** One TCP endpoint of a host-attested live peer, on the bridge the live primary dials it on. */
export interface ClonePeerTarget {
  /** The live network whose bridge {@link ip} is on. */
  readonly networkName: string
  readonly name: string
  readonly ip: string
  readonly port: number
}

/**
 * How the host reaches the bridge of one live network's peers.
 *
 *   - `host_bridge`: it is an interface of this host, and this process dials the peers itself.
 *   - `podman_rootless_netns`: it is in rootless Podman's network namespace, and a child of each clone dials them there.
 */
export type ClonePeerTransport =
  | { readonly kind: 'host_bridge' }
  | ({ readonly kind: 'podman_rootless_netns' } & PodmanNetnsBridge)

/** The way to the peers of each live network, by its name: no network's peers are dialed over another's bridge. */
export type ClonePeerTransports = ReadonlyMap<string, ClonePeerTransport>

/** A live peer as a guest's containers find it on one network: its live names there, and the relay behind each port. */
export interface GuestPeer {
  /** The live network it is a peer on: only the guest bridge that mirrors this one has it. */
  readonly networkName: string
  readonly name: string
  readonly aliases: readonly string[]
  readonly ports: readonly { readonly port: number; readonly relayPort: number }[]
}

/** The first guest port of the peers' streams. */
const PEER_RELAY_BASE_PORT = 8100
const LAST_TCP_PORT = 65_535

/** One guest port per target, in order: the capture and every clone of it get the same rows. */
export function peerRelayPorts(
  peers: readonly ClonePeerTarget[],
): readonly { readonly target: ClonePeerTarget; readonly guestPort: number }[] {
  const taken = new Set<number>(Object.values(VM_GUEST_RELAY_PORTS))
  let next = PEER_RELAY_BASE_PORT
  return peers.map(target => {
    while (taken.has(next)) next += 1
    if (next > LAST_TCP_PORT) throw new Error(`no guest port is left for peer ${target.name}`)
    return { target, guestPort: next++ }
  })
}

/** Splice one connection of a guest to `target`; each direction ends on its own, and an error ends both. */
function splicePeer(client: Socket, { ip, port }: ClonePeerTarget): void {
  const peer = connect({ host: ip, port, allowHalfOpen: true })
  client.on('error', () => client.destroy())
  peer.on('error', () => client.destroy())
  client.once('close', () => peer.destroy())
  // A peer that ended its side already ended the client's, whose last bytes may still be on their way.
  peer.once('close', () => {
    if (!peer.readableEnded) client.destroy()
  })
  client.pipe(peer)
  peer.pipe(client)
}

export interface VmCloneRelays {
  readonly clone: VmCloneListener
  readonly socketDir: string
  /** The clone's `guestfwd` rows: one per stream the run has and per peer endpoint; egress only with a canary relay. */
  readonly guestForwards: readonly VmGuestForward[]
  /** End the processes that serve some of the streams, before a teardown kills whatever names the VM. Idempotent. */
  endHelpers(): Promise<void>
  /** Stop every listener and remove the socket directory. Idempotent. */
  close(): Promise<void>
}

const contains = (parent: string, child: string): boolean =>
  child === parent || child.startsWith(`${parent}/`)

/** The socket directory of a VM that reaches nothing on the host: QEMU's own sockets, and no `guestfwd` at all. */
export async function openSealedVm(input: {
  readonly socketBaseDir: string
}): Promise<Pick<VmCloneRelays, 'socketDir' | 'guestForwards' | 'endHelpers' | 'close'>> {
  const { socketBaseDir: baseDir } = input
  const dir = createLabSocketDir({ baseDir, access: { kind: 'owner_only' } })
  return {
    ...{ socketDir: dir.dir, guestForwards: [] },
    endHelpers: async () => undefined,
    close: async () => dir.remove(),
  }
}

/** What a run serves its clones: each arm is `null` (or empty) where the run has none (with none, {@link openSealedVm}). */
export interface CloneRelaySources {
  /** The address the run's sinkhole answers foreign names with. */
  readonly sinkholeIp: LabBridgeIpv4 | null
  readonly ext: {
    readonly host: LabExtCloneHost
    readonly services: Pick<LabRunExtServices, 'bindClone'>
  } | null
  /** Every endpoint of the live peers the operator's sensors descriptor attests: nothing else of the host is relayed. */
  readonly peers: readonly ClonePeerTarget[]
  /** The way to {@link peers}, which has an entry for the network of each. */
  readonly peerTransports: ClonePeerTransports
}

/** Listen on each peer's socket for as long as `scope` lives, and answer what ends the processes that do. */
async function servePeers(
  scope: RunScope,
  { peerTransports, env }: Pick<CloneRelaySources, 'peerTransports'> & { env: ConfigEnv },
  rows: readonly { readonly target: ClonePeerTarget; readonly socketPath: string }[],
): Promise<() => Promise<void>> {
  const segments: PodmanPeerSegment[] = []
  for (const networkName of new Set(rows.map(({ target }) => target.networkName))) {
    const own = rows.filter(({ target }) => target.networkName === networkName)
    const transport = peerTransports.get(networkName)
    if (transport === undefined) throw new Error(`no way leads to the peers on ${networkName}`)
    switch (transport.kind) {
      case 'host_bridge':
        for (const { target, socketPath } of own) {
          const onConnection = (client: Socket): void => splicePeer(client, target)
          await listenDisposableStream(scope, onConnection, { socketPath, allowHalfOpen: true })
          chmodSync(socketPath, 0o600)
        }
        break
      case 'podman_rootless_netns': {
        const { kind: _, ...bridge } = transport
        const peers = own.map(({ socketPath, target: { ip, port } }) => ({ socketPath, ip, port }))
        segments.push({ bridge, peers })
        break
      }
      default:
        assertNever(transport)
    }
  }
  return segments.length === 0
    ? async () => undefined
    : openPodmanPeerRelay(scope, { segments, env })
}

/** Bind every host stream the run has for one clone; a failure leaves nothing listening and no directory behind. */
export async function openCloneRelays(
  input: CloneRelaySources & {
    readonly runId: string
    readonly forkId: string
    /** A short directory outside {@link overlayDir} (`$XDG_RUNTIME_DIR` on most hosts). */
    readonly socketBaseDir: string
    /** The clone's disk-backed directory. */
    readonly overlayDir: string
    readonly env: ConfigEnv
    readonly emit: (kind: string, message: string, detail: Record<string, unknown>) => void
  },
): Promise<VmCloneRelays> {
  const { emit } = input
  const clone = vmCloneListener(input.runId, input.forkId)
  assertVmHostPath(input.socketBaseDir, 'clone socket base')
  if (contains(posix.normalize(input.overlayDir), input.socketBaseDir))
    throw new Error(`Clone sockets must live outside the overlay dir ${input.overlayDir}.`)
  const scope = new RunScope()
  try {
    const dir = createLabSocketDir({
      baseDir: input.socketBaseDir,
      access: { kind: 'owner_only' },
    })
    scope.defer(() => dir.remove())
    const forwards: VmGuestForward[] = []
    const forward = (service: keyof typeof VM_GUEST_RELAY_PORTS, socketPath: string): void => {
      const guestPort = VM_GUEST_RELAY_PORTS[service]
      forwards.push({ guestIp: VM_GUEST_RELAY_IP, guestPort, socketPath })
    }

    const egressSocket = dir.socketPath(LAB_EGRESS_SINK_SOCKET_FILE)
    const egress = await bindVmCloneEgressSink({
      clone,
      socketPath: egressSocket,
      env: input.env,
      emit,
    })
    if (egress.kind === 'bound') {
      scope.defer(() => egress.sink.close())
      forward('egress', egressSocket)
    }

    const { sinkholeIp, ext } = input
    if (sinkholeIp !== null) {
      const socketPath = dir.socketPath(SINKHOLE_SOCKET_FILE)
      const sinkhole = await bindVmCloneSinkholeHost({ clone, sinkholeIp, socketPath, emit })
      scope.defer(() => sinkhole.close())
      forward('sinkhole', socketPath)
    }

    if (ext !== null) {
      const sockets = {
        oidc: dir.socketPath('oidc.sock'),
        smtp: dir.socketPath('smtp.sock'),
        http: dir.socketPath('http.sock'),
      }
      const cloneScope = await ext.host.openCloneScope(clone, sockets)
      scope.defer(() => cloneScope.close())
      scope.defer(ext.services.bindClone(cloneScope))
      for (const service of ['oidc', 'smtp', 'http'] as const) forward(service, sockets[service])
      const { containerId } = clone
      emit('lab.ext_mock.vm_clone_scoped', `External services scoped to ${containerId}`, {
        by: 1,
        containerId,
      })
    }

    const rows = peerRelayPorts(input.peers).map(({ target, guestPort }) => {
      return { target, guestPort, socketPath: dir.socketPath(`peer-${guestPort}.sock`) }
    })
    const endHelpers = await servePeers(scope, input, rows)
    for (const { guestPort, socketPath } of rows)
      forwards.push({ guestIp: VM_GUEST_RELAY_IP, guestPort, socketPath })
    return {
      clone,
      socketDir: dir.dir,
      guestForwards: forwards,
      endHelpers,
      close: () => scope.dispose(),
    }
  } catch (err) {
    await scope.dispose()
    throw err
  }
}
