/**
 * The life of one fork's isolation (`lab-fork-cloned-server.ts`): its own `--internal` bridge with a clone of every
 * frozen server and sibling on it, the ledger of all it created, and the phased reap of that ledger.
 */
import { rmSync } from 'node:fs'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import { forkEndpointsOf, mirroredBridges } from './lab-fork-cloned-server-contracts.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
  ForkIo,
  MirroredBridges,
} from './lab-fork-cloned-server-contracts.ts'
import { covers } from './lab-fork-cloned-server-inspect.ts'
import {
  hex,
  labelArgs,
  removeContainer,
  removeVolume,
  throwAll,
} from './lab-fork-cloned-server-s0.ts'
import {
  connectForkBridgePeers,
  disconnectForkBridgePeer,
  removeForkBridge,
  startForkSinkhole,
} from './lab-fork-pg-bridge.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import { startOpaqueSiblingClones } from './lab-fork-opaque-clone.ts'
import type { OpaqueSiblingClone } from './lab-fork-opaque-clone.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { readyOrExit } from './lab-fork-ready.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  copyIntoLabVolumeClone,
  copyMountIntoLabVolumeClone,
  createLabVolumeClone,
  dataCloneMount,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import { createLabNetworkOnSubnetSlot, labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import type { LabContainerResolver } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { LOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/**
 * One resource a fork's isolation created, in creation order: an engine object, a live peer's or the run proxy's endpoint
 * on the fork bridge (`attachment`, named before it connects), or the fork sinkhole's private sensor dir and host stream.
 */
type ForkResource =
  | { readonly kind: 'network'; readonly name: string }
  | { readonly kind: 'container'; readonly name: string }
  | { readonly kind: 'volume'; readonly name: string }
  | { readonly kind: 'attachment'; readonly network: string; readonly container: string }
  | { readonly kind: 'sensor_dir'; readonly path: string }
  | { readonly kind: 'host_stream'; readonly close: () => Promise<void> }

/** A fork's isolation resources: every step records what it created, {@link stopForkIsolation} reaps them all. */
export interface ForkLedger {
  readonly runId: string
  readonly created: ForkResource[]
}

/**
 * A started fork isolation: its bridge, per frozen live server the clone answering its names there, and the resolver
 * the fork primary launches with (the bridge's own sinkhole, or the engine's).
 */
export interface ForkIsolation {
  readonly network: string
  readonly clones: readonly { readonly live: ClonedServerLive; readonly container: string }[]
  /** Per frozen sibling the clone answering its names there. */
  readonly siblings: readonly OpaqueSiblingClone[]
  readonly resolver: LabContainerResolver
}

/** An isolation as it starts: the siblings in the primary's network namespace are still to join the fork's app. */
export interface StartedForkIsolation extends ForkIsolation {
  /** Once the fork app `container` runs and before it is waited for: the isolation with every sibling clone serving. */
  readonly joinPrimary: (container: string) => Promise<ForkIsolation>
}

/** {@link readyOrExit} on one fixed probe; a clone that never answers is fatal to the fork. */
async function requireReady(
  io: ForkIo,
  input: { readonly containerName: string; readonly argv: string[]; readonly timeoutMs: number },
  signal: AbortSignal,
): Promise<void> {
  const { containerName, timeoutMs } = input
  const outcome = await readyOrExit(io.pod.docker, {
    containerName,
    probeArgv: async () => input.argv,
    timeoutMs,
    attemptTimeoutMs: timeoutMs,
    signal,
  })
  if (outcome.kind === 'timed_out')
    throw new Error(`lab fork server: ${containerName} not ready after ${timeoutMs}ms`, {
      cause: outcome.lastError,
    })
}

/**
 * The hardened `docker run` argv of one cloned server, only on the bridge that mirrors its live network, answering
 * every live name there. `/tmp` and every
 * socket dir outside the data mount are tmpfs (one inside it already lives on the clone volume: a second mount at or
 * under it would collide).
 */
function clonedServerRunArgs(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly name: string
    readonly bridges: MirroredBridges
    readonly volume: string
    readonly s0: ClonedServerS0
  },
): string[] {
  const { spec, adapter, layout } = input.s0
  const ownDirs = spec.socketDirs.filter(dir => dir !== '/tmp' && !covers(spec.dataMount, dir))
  const tmpfs = ['/tmp', ...ownDirs].flatMap(dir => ['--tmpfs', dir])
  const { entrypoint, args } = adapter.serverCommand(spec)
  const [endpoint, ...others] = forkEndpointsOf(spec.networks, input.bridges)
  if (endpoint === undefined || others.length > 0)
    throw new Error(
      `lab fork server: ${input.name} is on ${spec.networks.length} networks, not one`,
    )
  return [
    ...['run', '-d', '--pull=never', '--name', input.name, '--network', endpoint.bridge],
    ...endpoint.aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--user', spec.user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', ...tmpfs, ...labelArgs(io, input.runId, adapter.names.cloneRole)],
    ...LOGGED,
    ...['--mount', dataCloneMount(input.volume, spec.dataMount, layout)],
    ...['--entrypoint', entrypoint, '--', spec.image, ...args],
  ]
}

/** Copy a server's `S_0` into the fresh `volume`, laid out as `S_0` is and owned by the server's own user. */
async function cloneServerS0(
  { pod: { docker } }: ForkIo,
  input: {
    readonly s0: ClonedServerS0
    readonly volume: string
    readonly labels: readonly string[]
    readonly context: string
    readonly helperImage: string
  },
  signal: AbortSignal,
): Promise<void> {
  const { s0, volume: volumeName, labels, context, helperImage } = input
  const { image, user, dataMount: dataDir } = s0.spec
  switch (s0.layout) {
    case 'volume_root': {
      const into = {
        kind: 'volume',
        ...{ volumeName, volumeNonce: '', baselineVolume: null, dataDir, user },
      } as const
      const content = { kind: 'whole' } as const
      const copy = { into, fromVolume: s0.volume, imageName: image, labels, context, content }
      return copyIntoLabVolumeClone(docker, copy, signal)
    }
    case 'clone_subpath': {
      const source = `type=volume,source=${s0.volume},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`
      const copy = { volumeName, user, source, imageName: helperImage, labels, context }
      return copyMountIntoLabVolumeClone(docker, copy, signal)
    }
    default:
      return assertNever(s0.layout)
  }
}

/**
 * Create the fork's `--internal` bridge, start its own sinkhole first when the plan names one, and, for every frozen
 * server at once, clone its `S_0` volume, serve the clone ONLY on that bridge and wait until it is ready; then
 * dual-home every attested bridgeable live peer onto it (`lab-fork-pg-bridge.ts`), and start a clone of every frozen
 * sibling, which may dial any of them as it starts (`lab-fork-opaque-sibling.ts`). One that lives in the primary's network
 * namespace starts only with {@link StartedForkIsolation.joinPrimary}. Every resource lands in `ledger`
 * (the caller reaps it with {@link stopForkIsolation} whatever fails).
 */
export async function startForkIsolation(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly servers: readonly ClonedServerS0[]
    /** Frozen siblings, each image by its ref on the pod's engine. */
    readonly siblings: readonly OpaqueSiblingS0[]
    /** The relay image on the pod's engine: it copies `clone_subpath` volumes and probes the siblings' ports. */
    readonly helperImage: string
    readonly env: NodeJS.ProcessEnv
    /** Live peers the bridge carries (`attestPgForkPeers`); never a live server or a front of one. */
    readonly peers: readonly PgForkBridgePeer[]
    readonly resolver: ForkPgResolverPlan
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<StartedForkIsolation> {
  const { runId, signal } = input
  const network = `kovo-lab-forknet-${hex()}`
  // One bridge mirrors one live network: servers on two of them are refused before anything is created.
  const mirrored = new Set(
    input.servers.flatMap(({ spec }) => spec.networks.map(({ networkName }) => networkName)),
  )
  const bridges = mirroredBridges(
    [...mirrored].map(networkName => ({ networkName, bridge: network })),
  )
  // The one lab-bridge path: an allocator-pinned `10.220.0.0/18` block, `inhibit_ipv4` (no host gateway address).
  // The bridge holds the fork app, one clone per server and sibling, and each bridged peer (run proxy + sinkhole ride the infra headroom).
  const owner = labOwnerLabelArgs(io.supervisor.ownerExtraLabels())
  // Claimed and ledgered before it is created: an aborted `network create` may still leave the bridge to remove.
  io.supervisor.claimArtifact(runId, { kind: 'fork_network', name: network, scope: 'fork' })
  ledger.created.push({ kind: 'network', name: network })
  const { subnet } = await createLabNetworkOnSubnetSlot({
    docker: io.pod.docker,
    runId,
    networkName: network,
    serviceCount: 1 + input.servers.length + input.siblings.length + input.peers.length,
    extraLabelArgs: ['--label', `${LAB_LABELS.role}=fork`, ...owner],
    signal,
  })
  let resolver: LabContainerResolver
  switch (input.resolver.kind) {
    case 'engine_internal':
      resolver = { kind: 'engine_internal', reason: 'sinkhole_not_bound' }
      break
    case 'fork_sinkhole': {
      const { spec } = input.resolver
      resolver = await startForkSinkhole(io, { runId, network, subnet, spec, signal }, ledger)
      break
    }
    default:
      resolver = assertNever(input.resolver)
  }
  const serve = async (s0: ClonedServerS0): Promise<ForkIsolation['clones'][number]> => {
    const { spec, adapter } = s0
    const volume = `${adapter.names.cloneVolume}${hex()}`
    const labels = labelArgs(io, runId, adapter.names.cloneRole)
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volume, scope: 'fork' })
    ledger.created.push({ kind: 'volume', name: volume })
    await createLabVolumeClone(io.pod.docker, { volumeName: volume, labels }, signal)
    const context = `lab fork ${adapter.engine} S_0 clone`
    await cloneServerS0(io, { s0, volume, labels, context, helperImage: input.helperImage }, signal)
    const name = `${adapter.names.clone}${hex()}`
    const argv = clonedServerRunArgs(io, { runId, name, bridges, volume, s0 })
    assertSandboxRuleArgv(argv, 'lab')
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    await io.pod.docker(argv, signal)
    const probe = adapter.readinessProbe(name, spec)
    const wait = { containerName: name, argv: probe, timeoutMs: input.readyTimeoutMs }
    await requireReady(io, wait, signal)
    return { live: spec.live, container: name }
  }
  const clones = await settleForkSteps(input.servers.map(serve), 'lab fork server clones', signal)
  await connectForkBridgePeers(io, { network, peers: input.peers, signal }, ledger)
  const { helperImage, env, readyTimeoutMs } = input
  const beside = { siblings: input.siblings, network, helperImage, env, readyTimeoutMs, signal }
  const started = await startOpaqueSiblingClones(io, beside, ledger)
  const isolation = { network, clones, siblings: started.clones, resolver }
  const joinPrimary = async (container: string): Promise<ForkIsolation> => {
    const joined = await started.joinPrimary(container)
    return { ...isolation, siblings: [...isolation.siblings, ...joined] }
  }
  return { ...isolation, joinPrimary }
}

/** The image of an attach run's proxy and of the mount copy helper: the lab proxy's own, or an operator override. */
export type LabForkRelayImage =
  | { readonly kind: 'lab_proxy_default' }
  | { readonly kind: 'override'; readonly image: string }

export function relayImageOf(image: LabForkRelayImage): string {
  switch (image.kind) {
    case 'lab_proxy_default':
      return LAB_PROXY_IMAGE_DEFAULT
    case 'override':
      return image.image
    default:
      return assertNever(image)
  }
}

/** The reap order by kind: servers clone side by side, so the ledger's own order says nothing across kinds. */
const REAP_PHASE: Readonly<Record<ForkResource['kind'], number>> = {
  host_stream: 0,
  attachment: 1,
  container: 2,
  volume: 3,
  sensor_dir: 3,
  network: 4,
}

const REAP_PHASES: readonly number[] = [...new Set(Object.values(REAP_PHASE))].sort((a, b) => a - b)

/**
 * Reap every resource `ledger` holds, phase by phase ({@link REAP_PHASE}), those of one phase side by side: the sinkhole's
 * host stream closed, bridged peers and the run's proxy detached, containers through the supervisor, then volumes and the
 * sensor dir, then the bridge, which every endpoint has left by then. A phase starts once the one before it settled whole.
 * Each resource leaves the ledger and the run record once gone; rejects with every failure (idempotent). A bridge whose
 * peer failed to detach stays ledgered for a retry or recovery.
 */
export async function stopForkIsolation(io: ForkIo, ledger: ForkLedger): Promise<void> {
  const failures: unknown[] = []
  const pinned = new Set<string>()
  for (const phase of REAP_PHASES) {
    const due = ledger.created.filter(resource => REAP_PHASE[resource.kind] === phase)
    const settled = await Promise.allSettled(
      due.map(async resource => {
        await reapForkResource(io, ledger.runId, resource, pinned)
        ledger.created.splice(ledger.created.indexOf(resource), 1)
      }),
    )
    for (const step of settled) if (step.status === 'rejected') failures.push(step.reason)
  }
  throwAll(failures, `lab fork server: reaping the isolation of a run ${ledger.runId} fork failed`)
}

/** Remove one resource; a peer that failed to detach pins its bridge, which is then never removed in this pass. */
async function reapForkResource(
  io: ForkIo,
  runId: string,
  resource: ForkResource,
  pinned: Set<string>,
): Promise<void> {
  switch (resource.kind) {
    case 'container':
      return removeContainer(io, runId, resource.name)
    case 'volume':
      return removeVolume(io, runId, resource.name)
    case 'network':
      if (pinned.has(resource.name))
        throw new Error(`network rm ${resource.name} skipped: a bridged peer failed to detach`)
      return removeForkBridge(io, runId, resource.name)
    case 'attachment': {
      const { network, container } = resource
      try {
        return await disconnectForkBridgePeer(io, network, container, new AbortController().signal)
      } catch (err) {
        pinned.add(network)
        throw err
      }
    }
    case 'sensor_dir':
      rmSync(resource.path, { recursive: true, force: true })
      return
    case 'host_stream':
      return resource.close()
    default:
      return assertNever(resource)
  }
}
