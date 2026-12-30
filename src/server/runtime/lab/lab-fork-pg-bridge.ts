/**
 * What an isolated PostgreSQL fork's own bridge carries beside its cloned servers (`layer: runtime`, the
 * `startForkIsolation` / `stopForkIsolation` steps of `lab-fork-cloned-server-isolation.ts`):
 *
 *   - {@link connectForkBridgePeers}: every attested bridgeable live peer (`lab-fork-pg-peers.ts`: the lab proxy's
 *     `kovo-egress` sink, a `kovo-ext` pipe; never a live compose sibling) is dual-homed onto the fork bridge under
 *     exactly the names it answers on the live network, each attachment recorded in the fork's ledger BEFORE its
 *     `network connect`. {@link disconnectForkBridgePeer} detaches it again (`network disconnect --force`) before the
 *     bridge is removed; a supervisor crash is covered by the recovery sweep detaching every endpoint of a run-owned
 *     network before `network rm`.
 *   - {@link startForkSinkhole}: a booted lab whose live launch names the run's `kovo-net-sinkhole` (Layer 6C) gets a
 *     hardened per-fork sinkhole pinned on the fork bridge, its host stream on a private sensor dir inside the run's
 *     proxy dir, attesting peers on the fork bridge and emitting through the run's own witness sink. It answers every
 *     name the engine's embedded resolver forwards (anything no container on the fork bridge answers) with its own
 *     fork-bridge address only, so no answer ever names a live server.
 *
 * No live PostgreSQL server or front ever joins the fork bridge: only peers the attestation classified bridgeable do.
 */
import { chownSync, mkdtempSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { removeDockerArtifact } from '../sandbox/container-supervisor-proxy-denial.ts'
import type { WorkerPortabilityPlan } from '../sandbox/container-runtime-profile.ts'
import { startLabNetSinkhole } from './lab-net-sinkhole-sidecar.ts'
import { parseNetworkInspectContainers } from './lab-network-inspect.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import type { ForkIo } from './lab-fork-cloned-server-contracts.ts'
import type { ForkLedger } from './lab-fork-cloned-server-isolation.ts'
import { releaseLabNetworkSubnet } from './lab-proxy-container-args.ts'
import type { LabContainerResolver } from './lab-proxy-container-args.ts'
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

/** Dual-home every bridgeable peer onto `network` under its live names (each named in `ledger` before it connects). */
export async function connectForkBridgePeers(
  io: ForkIo,
  input: {
    readonly network: string
    readonly peers: readonly PgForkBridgePeer[]
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<void> {
  const { network } = input
  for (const { container, aliases } of input.peers) {
    const argv = ['network', 'connect', ...aliases.flatMap(a => ['--alias', a]), network, container]
    assertSandboxRuleArgv(argv, 'lab')
    ledger.created.push({ kind: 'attachment', network, container })
    await io.pod.docker(argv, input.signal)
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
