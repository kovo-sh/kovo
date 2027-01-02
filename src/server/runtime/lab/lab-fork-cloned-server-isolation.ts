/**
 * The life of one fork's isolation (`lab-fork-cloned-server.ts`): one `--internal` bridge of its own for each live network
 * of the stack, a clone of every frozen server and sibling on the bridges that mirror its networks (so whatever two
 * services could not reach live, their clones cannot either), the ledger of all it created, and the phased reap of that
 * ledger.
 */
import { rmSync } from 'node:fs'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { ForkStatementJournalSpec } from '../../core/ports/guest-witness-ports.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import {
  bridgeMirroring,
  forkEndpointsOf,
  mirroredBridges,
} from './lab-fork-cloned-server-contracts.ts'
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
  runOnBridges,
  startForkSinkhole,
} from './lab-fork-pg-bridge.ts'
import type { BridgeEndpoint, ForkBridgePeer, ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import { startOpaqueSiblingClones } from './lab-fork-opaque-clone.ts'
import type { ForkSources, OpaqueSiblingClone } from './lab-fork-opaque-clone.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { readyOrExit } from './lab-fork-ready.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  copyIntoLabVolumeClone,
  copyMountIntoLabVolumeClone,
  createLabVolumeClone,
  dataCloneMount,
  settleCloneSteps,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { witnessMountsOn } from './lab-fork-witness-mount.ts'
import { createLabNetworkOnSubnetSlot, labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import type { LabContainerResolver } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { LOGGED } from './sandbox-rule-log-driver.ts'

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
 * A started fork isolation: its bridges, per frozen live server the clone answering its names there, and the resolver
 * the fork primary launches with (its bridge's own sinkhole, or the engine's).
 */
export interface ForkIsolation {
  /** The bridge the fork's app is launched on and its ingress dials: in place of the primary's first network. */
  readonly network: string
  /** The bridges in place of the primary's other networks, which its app joins before it starts (`runOnBridges`). */
  readonly appBridges: readonly BridgeEndpoint[]
  /** Which bridge stands in for each live network. */
  readonly bridges: MirroredBridges
  readonly clones: readonly {
    readonly live: ClonedServerLive
    readonly container: string
    /** The clone's own statement journal. */
    readonly journal: ForkStatementJournalSpec
  }[]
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
 * The hardened `docker run` argv of one cloned server on the bridge `at` that mirrors its first live network, answering
 * every name it answers there. `/tmp` and every
 * socket dir outside the data mount are tmpfs (one inside it already lives on the clone volume: a second mount at or
 * under it would collide).
 */
function clonedServerRunArgs(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly name: string
    readonly at: BridgeEndpoint
    readonly volume: string
    readonly s0: ClonedServerS0
  },
): string[] {
  const { spec, adapter, layout } = input.s0
  const ownDirs = spec.socketDirs.filter(dir => dir !== '/tmp' && !covers(spec.dataMount, dir))
  const tmpfs = ['/tmp', ...ownDirs].flatMap(dir => ['--tmpfs', dir])
  const { entrypoint, args } = adapter.serverCommand(spec)
  return [
    ...['run', '-d', '--pull=never', '--name', input.name, '--network', input.at.bridge],
    ...input.at.aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--user', spec.user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', ...tmpfs, ...labelArgs(io, input.runId, adapter.names.cloneRole)],
    ...LOGGED,
    ...['--mount', dataCloneMount(input.volume, spec.dataMount, layout)],
    ...witnessMountsOn(io.pod.endpoint, [{ target: spec.dataMount }]).flatMap(v => ['--mount', v]),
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
): Promise<Result<void, VolumeCloneFault>> {
  const { s0, volume: volumeName, labels, context, helperImage } = input
  const { image, user, dataMount: dataDir } = s0.spec
  switch (s0.layout) {
    case 'volume_root': {
      const into = {
        kind: 'volume',
        ...{ volumeName, volumeNonce: '', baselineVolume: null, dataDir, user },
      } as const
      const copy = { into, fromVolume: s0.volume, imageName: image, labels, context }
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

/** The bridges of a fork: one in place of each live network, and the one its app is launched on. */
interface ForkBridges {
  readonly bridges: MirroredBridges
  readonly ingress: string
  readonly appBridges: readonly BridgeEndpoint[]
  /** Every bridge to create, with how many containers of the fork join it. */
  readonly toCreate: readonly { readonly network: string; readonly containers: number }[]
}

/** Plan one bridge for each live network of the app, a server or a sibling; nothing is created yet. */
function planBridges(input: {
  readonly appNetworks: readonly string[]
  readonly servers: readonly ClonedServerS0[]
  readonly siblings: readonly OpaqueSiblingS0[]
  readonly peers: readonly ForkBridgePeer[]
}): ForkBridges {
  const mint = (): string => `kovo-lab-forknet-${hex()}`
  const { appNetworks } = input
  const joins: readonly (readonly string[])[] = [
    appNetworks,
    ...input.servers.map(({ spec }) => spec.networks.map(({ networkName }) => networkName)),
    ...input.siblings.map(({ netnsOwner }) =>
      netnsOwner.kind === 'own' ? netnsOwner.endpoints.map(({ network }) => network) : [],
    ),
  ]
  const live = [...new Set(joins.flat())]
  const bridges = mirroredBridges(live.map(networkName => ({ networkName, bridge: mint() })))
  const joining = [...joins, ...input.peers.map(p => p.endpoints.map(({ network }) => network))]
  const toCreate = [...bridges].map(([network, bridge]) => ({
    ...{ network: bridge, containers: joining.filter(on => on.includes(network)).length },
  }))
  const [first, ...others] = appNetworks.map(network => bridgeMirroring(bridges, network))
  const appBridges = others.map(bridge => ({ bridge, aliases: [] }))
  if (first !== undefined) return { bridges, ingress: first, appBridges, toCreate }
  // An app on no engine network (rootless Podman's `pasta`): its ingress still needs a bridge to dial it on.
  const ingress = mint()
  toCreate.push({ network: ingress, containers: 1 })
  return { bridges, ingress, appBridges, toCreate }
}

/**
 * Create the fork's `--internal` bridges ({@link planBridges}), start its own sinkhole first when the plan names one, and,
 * for every frozen server at once, clone its `S_0` volume, serve the clone ONLY on the bridges of its networks and wait
 * until it is ready; then join every attested live peer to the bridges it belongs on (`lab-fork-pg-bridge.ts`), and
 * start a clone of every frozen sibling over the fork's own `sources`, which may dial any of them as it starts
 * (`lab-fork-opaque-clone.ts`). One that lives in the primary's network namespace starts only with
 * {@link StartedForkIsolation.joinPrimary}. Every resource lands in `ledger` (the caller reaps it with
 * {@link stopForkIsolation} whatever fails).
 */
export async function startForkIsolation(
  io: ForkIo,
  input: {
    readonly runId: string
    /** The live networks the primary is on, as the servers and siblings name them (none: `pasta`). */
    readonly appNetworks: readonly string[]
    readonly servers: readonly ClonedServerS0[]
    /** Frozen siblings, each image by its ref on the pod's engine. */
    readonly siblings: readonly OpaqueSiblingS0[]
    /** The fork's own copy of everything the siblings mount, which may still be on its way. */
    readonly sources: Promise<Result<ForkSources, VolumeCloneFault>>
    /** The relay image on the pod's engine: it copies `clone_subpath` volumes and probes the siblings' ports. */
    readonly helperImage: string
    readonly env: NodeJS.ProcessEnv
    /** Live peers the bridges carry (`bridgePeersOf`); never a live server or a front of one. */
    readonly peers: readonly ForkBridgePeer[]
    readonly resolver: ForkPgResolverPlan
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<Result<StartedForkIsolation, VolumeCloneFault>> {
  const { runId, signal } = input
  const { bridges, ingress: network, appBridges, toCreate } = planBridges(input)
  // A sinkhole answers on one bridge: with another beside it, a name asked there would go unwitnessed.
  if (input.resolver.kind === 'fork_sinkhole' && toCreate.length > 1)
    throw new Error(`lab fork: one sinkhole cannot answer for ${toCreate.length} networks`)
  const owner = labOwnerLabelArgs(io.supervisor.ownerExtraLabels())
  /** An allocator-pinned `10.220.0.0/18` block, `inhibit_ipv4` (no host gateway address); proxy and sinkhole ride the headroom. */
  const create = async ({ network, containers }: ForkBridges['toCreate'][number]) => {
    // Claimed and ledgered before it is created: an aborted `network create` may still leave the bridge to remove.
    io.supervisor.claimArtifact(runId, { kind: 'fork_network', name: network, scope: 'fork' })
    ledger.created.push({ kind: 'network', name: network })
    const { subnet } = await createLabNetworkOnSubnetSlot({
      ...{ docker: io.pod.docker, runId, networkName: network, serviceCount: containers },
      extraLabelArgs: ['--label', `${LAB_LABELS.role}=fork`, ...owner],
      signal,
    })
    return { network, subnet }
  }
  const created = await settleForkSteps(toCreate.map(create), 'lab fork bridges', signal)
  let resolver: LabContainerResolver
  switch (input.resolver.kind) {
    case 'engine_internal':
      resolver = { kind: 'engine_internal', reason: 'sinkhole_not_bound' }
      break
    case 'fork_sinkhole': {
      const { spec } = input.resolver
      const [bridge] = created
      if (bridge === undefined) throw new Error('lab fork: its sinkhole has no bridge')
      resolver = await startForkSinkhole(io, { runId, ...bridge, spec, signal }, ledger)
      break
    }
    default:
      resolver = assertNever(input.resolver)
  }
  type Served = ForkIsolation['clones'][number]
  const serve = async (s0: ClonedServerS0): Promise<Result<Served, VolumeCloneFault>> => {
    const { spec, adapter } = s0
    const volume = `${adapter.names.cloneVolume}${hex()}`
    const labels = labelArgs(io, runId, adapter.names.cloneRole)
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volume, scope: 'fork' })
    ledger.created.push({ kind: 'volume', name: volume })
    const made = await createLabVolumeClone(io.pod.docker, { volumeName: volume, labels }, signal)
    if (isErr(made)) return made
    const context = `lab fork ${adapter.engine} S_0 clone`
    const clone = { s0, volume, labels, context, helperImage: input.helperImage }
    const filled = await cloneServerS0(io, clone, signal)
    if (isErr(filled)) return filled
    const name = `${adapter.names.clone}${hex()}`
    const [at, ...further] = forkEndpointsOf(spec.networks, bridges)
    if (at === undefined) throw new Error(`lab fork server: ${name} is on no network`)
    const argv = clonedServerRunArgs(io, { runId, name, at, volume, s0 })
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    await runOnBridges(io.pod.docker, argv, { name, further }, signal)
    const probe = adapter.readinessProbe(name, spec)
    const wait = { containerName: name, argv: probe, timeoutMs: input.readyTimeoutMs }
    await requireReady(io, wait, signal)
    const journal = Object.freeze(adapter.statementJournal(name, spec))
    return ok({ live: spec.live, container: name, journal })
  }
  const copied = await settleCloneSteps(
    [settleCloneSteps(input.servers.map(serve), 'lab fork server clones', signal), input.sources],
    'lab fork isolation',
    signal,
  )
  if (isErr(copied)) return copied
  const [clones, sources] = copied.value
  await connectForkBridgePeers(io, { bridges, peers: input.peers, signal }, ledger)
  const { helperImage, env, readyTimeoutMs, siblings } = input
  const beside = { siblings, bridges, sources, helperImage, env, readyTimeoutMs, signal }
  const started = await startOpaqueSiblingClones(io, beside, ledger)
  const isolation = { network, appBridges, bridges, clones, siblings: started.clones, resolver }
  const joinPrimary = async (container: string): Promise<ForkIsolation> => {
    const networks = [network, ...appBridges.map(({ bridge }) => bridge)]
    const joined = await started.joinPrimary(container, networks)
    return { ...isolation, siblings: [...isolation.siblings, ...joined] }
  }
  return ok({ ...isolation, joinPrimary })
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
