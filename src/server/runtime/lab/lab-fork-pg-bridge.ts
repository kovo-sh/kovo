/**
 * What an isolated fork's own bridges carry beside its clones (`layer: runtime`, the `startForkIsolation` /
 * `stopForkIsolation` steps of `lab-fork-cloned-server-isolation.ts`). Each bridge stands in for one live network.
 *
 *   - {@link bridgePeersOf}: of the containers a closed stack stops at, those a fork's bridges carry live. ONLY this run's
 *     own relays, by the role the host stamped at launch (the lab proxy's `kovo-egress` sink, the `kovo-ext` pipes), and an
 *     external sidecar whose full engine id the operator's 0600 `KOVO_LAB_SENSORS_FILE` descriptor attests. Any other one
 *     with a name on a network of the stack refuses the fork, and so does whatever answers a cloned server's name: it
 *     could forward a fork's writes into a live server. One every name of which a clone answers (a server's
 *     `kovo-db-tap` front), or a relay of the run without a service name, is nothing a fork could miss.
 *   - {@link connectForkBridgePeers}: each carried peer joins every bridge that mirrors a network it is on, under exactly
 *     the names it answers there. Each attachment is in the fork's ledger BEFORE its `network connect`.
 *     {@link disconnectForkBridgePeer} detaches it again (`network disconnect --force`) before the bridge is removed; a
 *     supervisor crash is covered by the recovery sweep detaching every endpoint of a run-owned network before
 *     `network rm`.
 *   - {@link runOnBridges}: a container of the fork on several bridges is on all of them before its first process runs.
 *   - {@link startForkSinkhole}: a booted lab whose live launch names the run's `kovo-net-sinkhole` (Layer 6C) gets a
 *     hardened per-fork sinkhole pinned on the fork bridge, its host stream on a private sensor dir inside the run's
 *     proxy dir, attesting peers on the fork bridge and emitting through the run's own witness sink. It answers every
 *     name the engine's embedded resolver forwards (anything no container on the fork bridge answers) with its own
 *     fork-bridge address only, so no answer ever names a live server.
 *
 * No live server or front ever joins a fork bridge. A container never forwards packets between its networks, so no live
 * server becomes reachable through a carried peer.
 */
import { chownSync, mkdtempSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { removeDockerArtifact } from '../sandbox/container-supervisor-proxy-denial.ts'
import type { WorkerPortabilityPlan } from '../sandbox/container-runtime-profile.ts'
import { shortId } from './lab-db-anchor.ts'
import { startLabNetSinkhole } from './lab-net-sinkhole-sidecar.ts'
import { parseNetworkInspectContainers } from './lab-network-inspect.ts'
import type { ClonedServerS0, ForkIo, MirroredBridges } from './lab-fork-cloned-server-contracts.ts'
import type { ForkLedger } from './lab-fork-cloned-server-isolation.ts'
import { unjoinableOwnerOf } from './lab-fork-netns-peers.ts'
import type { ClosedStack, StackBoundary, StackEndpoint } from './lab-fork-stack-closure.ts'
import { releaseLabNetworkSubnet } from './lab-proxy-container-args.ts'
import type { LabContainerResolver } from './lab-proxy-container-args.ts'
import { LAB_RELAY_ROLES } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The run's armed Layer 6C sensor plane a fork's own sinkhole reuses: sensor dir, image, uid and witness sink. */
export interface LabForkSinkholeSpec {
  readonly sensorDir: string
  readonly image: string
  readonly user: string
  readonly portability: WorkerPortabilityPlan
  readonly emit: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** The resolver a fork primary launches with: the engine's, or its own bridge's sinkhole (the live launch's kind). */
export type ForkPgResolverPlan =
  | { readonly kind: 'engine_internal' }
  | { readonly kind: 'fork_sinkhole'; readonly spec: LabForkSinkholeSpec }

/** A live peer the fork's bridges carry. */
export interface ForkBridgePeer {
  /** The engine's full container id. */
  readonly container: string
  readonly name: string
  /** Every name it answers on any network of the stack, beyond its own name and id (sorted, plain host aliases). */
  readonly aliases: readonly string[]
  /** What attests it: the role the host stamped on the run's relay, or its engine id in the operator's descriptor. */
  readonly attestedBy: 'run_egress_sink' | 'run_ext_sidecar' | 'sensors_descriptor'
  /** The networks of the stack it is on, each with those of `aliases` it answers there. */
  readonly endpoints: readonly StackEndpoint[]
}

/** What attests a boundary of the stack as a peer its bridges may carry, or null. */
function attestationOf({ kind, role }: StackBoundary): ForkBridgePeer['attestedBy'] | null {
  // A tap forwards to a live server, whoever attests it.
  if (role === 'db-tap') return null
  switch (kind) {
    case 'external_bridge_peer':
      return 'sensors_descriptor'
    case 'run_infrastructure':
      if (role === LAB_RELAY_ROLES.proxy) return 'run_egress_sink'
      return role === LAB_RELAY_ROLES.extSidecar ? 'run_ext_sidecar' : null
    case 'other_kovo_run':
      return null
    default:
      return assertNever(kind)
  }
}

/** The live peers every fork's bridges carry, and all of `stack` that no fork can stand in for (non-empty: refuse it). */
export function bridgePeersOf(
  stack: ClosedStack,
  servers: readonly Pick<ClonedServerS0, 'spec'>[],
): { readonly peers: readonly ForkBridgePeer[]; readonly refused: readonly string[] } {
  const cloned = new Set(
    servers.flatMap(({ spec }) => spec.networks.flatMap(({ aliases }) => aliases)),
  )
  const mirrored = new Set<string>(stack.networks)
  const peers: ForkBridgePeer[] = []
  const refused: string[] = []
  for (const peer of stack.boundary) {
    const { id, name, kind, role } = peer
    const here = peer.endpoints.filter(({ network }) => mirrored.has(network))
    // It only mounts what the stack does, and writes none of it.
    if (here.length === 0) continue
    const answered = new Set(here.flatMap(({ aliases }) => aliases))
    if ([...answered].every(alias => cloned.has(alias))) continue
    const own = new Set([name, id, shortId(id)])
    const served = [...answered].filter(alias => !own.has(alias)).sort()
    const isRelay = kind === 'run_infrastructure' && role !== 'db-tap'
    if (isRelay && served.length === 0) continue
    const attestedBy = attestationOf(peer)
    if (attestedBy === null || [...answered].some(alias => cloned.has(alias))) {
      refused.push(kind === 'other_kovo_run' ? `${name} (another Kovo run)` : name)
      continue
    }
    const endpoints = here.map(({ network, aliases }) => ({
      ...{ network, aliases: aliases.filter(alias => !own.has(alias)) },
    }))
    peers.push({ container: id, name, aliases: served, attestedBy, endpoints })
  }
  for (const member of stack.members) {
    const { role, name, netns } = member
    const owner = unjoinableOwnerOf(member, stack)
    if (owner !== null) refused.push(`${name} (no clone can join the network of ${owner.name})`)
    if (role !== 'sibling' || netns.kind !== 'segments') continue
    // It may be a pooler in front of the server: its clone would answer beside the server's own.
    if (netns.endpoints.some(({ aliases }) => aliases.some(alias => cloned.has(alias))))
      refused.push(name)
  }
  const reached = new Set<string>(stack.members.map(({ id }) => id))
  for (const { spec } of servers)
    if (!reached.has(spec.liveId))
      refused.push(`${spec.live.container} (on no network of the stack now)`)
  peers.sort((a, b) => a.container.localeCompare(b.container))
  return { peers, refused: refused.sort() }
}

/** Join every peer to each bridge that mirrors a network it is on, under its names there (each in `ledger` first). */
export async function connectForkBridgePeers(
  io: ForkIo,
  input: {
    readonly bridges: MirroredBridges
    readonly peers: readonly ForkBridgePeer[]
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<void> {
  for (const { container, endpoints } of input.peers)
    for (const { network: live, aliases } of endpoints) {
      const network = input.bridges.get(live)
      // A network the stack joined after its freeze: nothing of the fork is on it.
      if (network === undefined) continue
      const named = aliases.flatMap(alias => ['--alias', alias])
      const argv = ['network', 'connect', ...named, network, container]
      assertSandboxRuleArgv(argv, 'lab')
      ledger.created.push({ kind: 'attachment', network, container })
      await io.pod.docker(argv, input.signal)
    }
}

/** One bridge a container of the fork is on, and the names it answers there. */
export interface BridgeEndpoint {
  readonly bridge: string
  readonly aliases: readonly string[]
}

/**
 * Start the container `name` as its detached `run` argv says, which puts it on one bridge, and on every one of `further`
 * too: created, connected, then started, so its first process already finds each of its networks.
 */
export async function runOnBridges(
  docker: DockerRunner,
  argv: readonly string[],
  { name, further }: { readonly name: string; readonly further: readonly BridgeEndpoint[] },
  signal: AbortSignal,
): Promise<void> {
  assertSandboxRuleArgv(argv, 'lab')
  if (further.length === 0) {
    await docker([...argv], signal)
    return
  }
  const [verb, detach, ...spec] = argv
  if (verb !== 'run' || (detach !== '-d' && detach !== '--detach'))
    throw new Error(`lab fork: ${name} is not launched by a detached run`)
  const steps = [
    ['create', ...spec],
    ...further.map(({ bridge, aliases }) => [
      ...['network', 'connect', ...aliases.flatMap(alias => ['--alias', alias])],
      ...[bridge, name],
    ]),
    ['start', name],
  ]
  for (const step of steps) {
    assertSandboxRuleArgv(step, 'lab')
    await docker(step, signal)
  }
}

/**
 * Detach `container` (engine id or name) from the fork bridge; a failed disconnect counts as done only when the engine
 * no longer lists it on that bridge (a connect that never landed), else it rejects.
 */
export async function disconnectForkBridgePeer(
  io: ForkIo,
  network: string,
  container: string,
  signal: AbortSignal,
): Promise<void> {
  const argv = ['network', 'disconnect', '--force', network, container]
  assertSandboxRuleArgv(argv, 'lab')
  try {
    await io.pod.docker(argv, signal)
  } catch (err) {
    const inspect = ['network', 'inspect', '--format', '{{json .Containers}}', network]
    assertSandboxRuleArgv(inspect, 'lab')
    const listed = parseNetworkInspectContainers(await io.pod.docker(inspect, signal))
    if (listed.kind === 'malformed')
      throw new Error(`network inspect ${network}: ${listed.detail}`, { cause: err })
    if (listed.members.some(m => m.id === container || m.name === container)) throw err
  }
}

/**
 * Remove a fork's emptied bridge, return its subnet block and release its claim. One that is already missing (its
 * `network create` never landed) is gone; any other failure rejects and keeps it claimed.
 */
export async function removeForkBridge(io: ForkIo, runId: string, network: string): Promise<void> {
  const outcome = await removeDockerArtifact(io.pod.docker, ['network', 'rm', network], new Set())
  if (outcome === 'retained') throw new Error(`lab fork server: network ${network} was not removed`)
  releaseLabNetworkSubnet(network)
  io.supervisor.releaseArtifact(
    runId,
    { kind: 'fork_network', name: network, scope: 'fork' },
    outcome,
  )
}

/**
 * Start the fork bridge's own sinkhole on `subnet` (before any other container claims an address there): a private
 * sensor dir under the run's, the sinkhole container named write-ahead and in `ledger`, its host stream closed by
 * `stopForkIsolation`. Resolves the fork primary's `--dns` resolver.
 */
export async function startForkSinkhole(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly network: string
    readonly subnet: string
    readonly spec: LabForkSinkholeSpec
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<Extract<LabContainerResolver, { readonly kind: 'lab_sinkhole' }>> {
  const { runId, spec } = input
  // Short on purpose (`sun_path`): `<proxyDir>/f<6>/sink.sock`.
  const sensorDir = mkdtempSync(join(spec.sensorDir, 'f'))
  ledger.created.push({ kind: 'sensor_dir', path: sensorDir })
  // The run's sensor dir is the sinkhole uid's (`createLabProxyDir`); a root host hands its own subdir over the same.
  if (process.getuid?.() === 0) {
    const { uid, gid } = statSync(spec.sensorDir)
    chownSync(sensorDir, uid, gid)
  }
  const sinkhole = await startLabNetSinkhole(io.pod.docker, {
    runId,
    networkName: input.network,
    subnet: input.subnet,
    sensorDir,
    image: spec.image,
    user: spec.user,
    portability: spec.portability,
    ownerLabels: io.supervisor.ownerExtraLabels(),
    signal: input.signal,
    onContainerNamed: name => {
      io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
      ledger.created.push({ kind: 'container', name })
    },
    emit: spec.emit,
  })
  ledger.created.push({ kind: 'host_stream', close: () => sinkhole.close() })
  return { kind: 'lab_sinkhole', ip: sinkhole.ip }
}
