/**
 * How the host reaches a lab fork (`layer: runtime`): one `fork.sock` mux per run, never a container or a published port
 * per fork. The proxy container joins the fork's own bridge, the host writes the fork app's address on it into
 * `fork-<forkId>.target`, and a host loopback forwarder prefixes each connection with the fork's id.
 *
 *   - Booted run: the lab's own `kovo-lab-proxy`. Admission already carries it onto most fork bridges as an attested peer
 *     (its `kovo-egress` sink), so {@link exposeFork} joins it only when the bridge the app is dialed on is none of them. An
 *     app on no live network (rootless Podman's `pasta`) is dialed on a bridge that stands in for none.
 *   - Attach run: {@link AttachRunIngress} starts one `kovo-lab-attachproxy` with the run's first fork. It listens on
 *     `fork.sock` alone (`forks_only`: no TCP listener, no live target), sits on its own `--internal` holder bridge and
 *     the fork bridges, and never joins the operator's network. Its dir, bridge and container are claimed in the run's
 *     ledger before they exist, and go with the run's universe.
 */
import type { LabForkId } from '../../../shared/brands.ts'
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import {
  buildLabProxyRunArgs,
  createLabProxyDir,
  resolveLabContainerUser,
} from '../../lab-proxy.ts'
import { isErr, tryResultAsync } from '../../core/fx/result.ts'
import type { AnyOf } from '../../interlock/machine.ts'
import { keep } from '../../interlock/memory.ts'
import { closeForwarderBounded } from '../sandbox/container-supervisor-reaper.ts'
import { cachedWorkerPortabilityPlan } from '../sandbox/worker-backend-portability.ts'
import { endpointOn, relayImageOf, stopForkIsolation } from './lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger, LabForkRelayImage } from './lab-fork-cloned-server.ts'
import { readForkVitality } from './lab-fork-lifetime.ts'
import { forkOriginAt } from './lab-fork-origin.ts'
import type { ForkOriginBase } from './lab-fork-origin.ts'
import type { MirroredBridges } from './lab-fork-cloned-server-contracts.ts'
import type { ForkBridgePeer } from './lab-fork-pg-bridge.ts'
import type { ForkLifetime } from './lab-fork-pool-types.ts'
import { createLabNetworkOnSubnetSlot, labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import {
  createForkLoopbackForwarder,
  LAB_FORK_SOCKET_FILE,
  LAB_PROXY_SOCKET_WAIT_MS,
  removeLabForkTarget,
  removeLabTempDirs,
  waitForLabProxySocket,
  writeLabForkTarget,
} from './lab-proxy-relay.ts'
import { isRfc1918Ipv4 } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { No, On, Proxy, proxy, ProxyFailure } from './lab-attach-proxy-machine.ts'
import type {
  AttachProxyBinding,
  ProxyCaller,
  ProxyHoldings,
  ProxyTools,
} from './lab-attach-proxy-machine.ts'
import { untilAborted } from './until-aborted.ts'

/** The proxy container serving a run's `fork.sock`, and the host dir its sockets and target files live in. */
export type ForkIngressBinding =
  | {
      readonly kind: 'booted_run_proxy'
      readonly proxyDir: string
      readonly proxyContainer: string
    }
  | AttachProxyBinding

/** One message per fork the run's proxy reaches: `{ runId, forkId, ingress, proxyContainer }`. */
const ingressAttached = channel('lab.fork.ingress_proxy_attached')

/**
 * Open the running fork `container` to the host on its own loopback origin. The proxy's endpoint on the fork bridge goes
 * into `ledger` before it connects; the forwarder and the target file go as `lifetime` ends, before any container does.
 */
export async function exposeFork(
  io: Pick<ForkIo, 'pod'>,
  input: {
    readonly runId: string
    readonly forkId: LabForkId
    readonly container: string
    readonly forkNetwork: string
    /** The live peers the fork's bridges already carry, each on those that stand in for its networks. */
    readonly peers: readonly ForkBridgePeer[]
    readonly bridges: MirroredBridges
    readonly binding: ForkIngressBinding
    readonly port: number
    readonly originBase: ForkOriginBase
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
  lifetime: ForkLifetime,
): Promise<{ readonly origin: string }> {
  const { runId, forkId, container, forkNetwork, binding, port, originBase, signal } = input
  const { proxyContainer, proxyDir } = binding
  const format = '{{json .NetworkSettings.Networks}}'
  const raw = await io.pod.docker(
    ['inspect', '--type', 'container', '--format', format, container],
    signal,
  )
  const endpoint = endpointOn(JSON.parse(raw.trim()) as unknown, forkNetwork, container)
  const address = endpoint.IPAddress
  if (typeof address !== 'string' || !isRfc1918Ipv4(address))
    throw new Error(`lab fork ingress: ${container} has no private IPv4 on ${forkNetwork}`)
  // On a bridge beside this one, the proxy would not reach the address above.
  const isCarried = input.peers.some(
    ({ name, container: id, endpoints }) =>
      (name === proxyContainer || id === proxyContainer) &&
      endpoints.some(({ network }) => input.bridges.get(network) === forkNetwork),
  )
  if (!isCarried) {
    const connect = ['network', 'connect', forkNetwork, proxyContainer]
    assertSandboxRuleArgv(connect, 'lab')
    ledger.created.push({ kind: 'attachment', network: forkNetwork, container: proxyContainer })
    await io.pod.docker(connect, signal)
  }
  lifetime.onBeforeTeardown(() => removeLabForkTarget(proxyDir, forkId))
  writeLabForkTarget(proxyDir, forkId, address, port)
  const { server, port: hostPort } = await createForkLoopbackForwarder(
    proxyDir,
    forkId,
    originBase.bind,
    AbortSignal.any([signal, lifetime.signal]),
  )
  lifetime.onBeforeTeardown(async () => void (await closeForwarderBounded(server)))
  ingressAttached.publish({ runId, forkId, ingress: binding.kind, proxyContainer })
  return { origin: forkOriginAt(originBase, hostPort) }
}

/**
 * The attach runs' `fork.sock` proxies: one per run, started by its first fork and dropped with its universe. While one is
 * being removed none is opened (`lab-attach-proxy-machine.ts`).
 */
export class AttachRunIngress {
  readonly #io: ForkIo
  readonly #image: LabForkRelayImage
  readonly #env: NodeJS.ProcessEnv
  readonly #runs = keep(proxy, {
    born: Proxy.None(),
    together: () => {},
    tools: {
      start: (runId, held, stop) =>
        tryResultAsync(
          () => this.#start(runId, held, stop),
          error => ProxyFailure.NotOpened({ error }),
        ),
      remove: (runId, held) =>
        tryResultAsync(
          () => this.#reap(runId, held),
          error => ProxyFailure.NotRemoved({ error }),
        ),
    } satisfies ProxyTools,
    crashed: (runId, error) => {
      console.error(`[lab] run ${runId}: a bug in the work of its attach proxy`, error)
    },
  })

  constructor(io: ForkIo, image: LabForkRelayImage, env: NodeJS.ProcessEnv) {
    this.#io = io
    this.#image = image
    this.#env = env
  }

  /** The run's running proxy; one that died since (its forks died with it) is replaced. */
  async open(runId: string, signal: AbortSignal): Promise<ForkIngressBinding> {
    signal.throwIfAborted()
    const caller: ProxyCaller = { runId }
    const binding = await this.#opened(caller, On.Ask({ caller }), signal)
    const vitality = await readForkVitality(this.#io.pod.docker, [binding.proxyContainer], signal)
    if (vitality.kind === 'alive') return binding
    console.warn(`[lab] attach proxy ${vitality.container} died: ${vitality.detail}; replacing it`)
    return this.#opened(caller, On.Died({ caller, binding }), signal)
  }

  #send(runId: string, event: AnyOf<typeof On>): void {
    const sent = this.#runs.send(runId, event)
    if (isErr(sent)) throw new Error(`lab attach proxy of run ${runId} ${sent.error}`)
  }

  /** What the start that `event` asks for ends in. A caller's abort ends only its own wait; the last one's ends the start. */
  async #opened(
    caller: ProxyCaller,
    event: AnyOf<typeof On>,
    signal: AbortSignal,
  ): Promise<AttachProxyBinding> {
    const { runId } = caller
    const isWaiting = (s: Proxy) => s.kind === 'Opening' && s.callers.has(caller)
    this.#send(runId, event)
    const end = this.#runs.until(runId, s => !isWaiting(s))
    const now = await untilAborted(end, signal).finally(() =>
      this.#send(runId, On.Leave({ caller })),
    )
    if (now.kind === 'Open') return now.binding
    if (now.kind === 'Failed') throw now.failure.error
    throw new Error(`lab attach proxy of run ${runId} ${No.Dropping}`)
  }

  /** Remove the run's proxy, its holder bridge and its dir; what a failure leaves is retried by the next call. */
  async drop(runId: string): Promise<void> {
    this.#send(runId, On.Drop())
    const end = await this.#runs.until(runId, s => s.kind !== 'Dropping')
    if (end.kind === 'Failed') throw end.failure.error
  }

  async #start(
    runId: string,
    held: ProxyHoldings,
    signal: AbortSignal,
  ): Promise<AttachProxyBinding> {
    await this.#reap(runId, held) // a dead proxy's, or what a failed start could not remove
    try {
      signal.throwIfAborted()
      return await this.#launch(runId, held, signal)
    } catch (error) {
      await this.#reap(runId, held).catch((reapError: unknown) => {
        throw new AggregateError(
          [error, reapError],
          `lab attach proxy of run ${runId}: start and cleanup both failed`,
        )
      })
      throw error
    }
  }

  async #launch(
    runId: string,
    held: ProxyHoldings,
    signal: AbortSignal,
  ): Promise<AttachProxyBinding> {
    const { pod, supervisor } = this.#io
    const { docker } = pod
    const { created } = held.ledger
    const id = randomBytes(6).toString('hex')
    const user = resolveLabContainerUser(this.#env)
    const claimDir = (path: string): void => {
      held.dirs.push(path)
      supervisor.claimArtifact(runId, { kind: 'proxy_dir', path, scope: 'fork' })
    }
    const proxyDir = createLabProxyDir(runId, claimDir, user)
    const ownerLabels = supervisor.ownerExtraLabels()
    const holderNetwork = `kovo-lab-attachhold-${id}`
    supervisor.claimArtifact(runId, { kind: 'fork_network', name: holderNetwork, scope: 'fork' })
    created.push({ kind: 'network', name: holderNetwork })
    await createLabNetworkOnSubnetSlot({
      docker,
      runId,
      networkName: holderNetwork,
      serviceCount: 1,
      extraLabelArgs: labOwnerLabelArgs(ownerLabels),
      signal,
    })
    const proxyContainer = `kovo-lab-attachproxy-${id}`
    const argv = buildLabProxyRunArgs({
      containerName: proxyContainer,
      networkName: holderNetwork,
      runId,
      proxyDir,
      image: relayImageOf(this.#image),
      user,
      portability: cachedWorkerPortabilityPlan(this.#env),
      ingress: { kind: 'forks_only' },
      ownerLabels,
    })
    assertSandboxRuleArgv(argv, 'relay')
    supervisor.claimArtifact(runId, { kind: 'container', name: proxyContainer, scope: 'fork' })
    created.push({ kind: 'container', name: proxyContainer })
    await docker(argv, signal, 'relay')
    await waitForLabProxySocket(proxyDir, [LAB_FORK_SOCKET_FILE], LAB_PROXY_SOCKET_WAIT_MS, signal)
    return { kind: 'attach_run_proxy', proxyDir, proxyContainer, holderNetwork }
  }

  /** Remove everything the run's proxy holds: the container, then its bridge, then the dir it had mounted. */
  async #reap(runId: string, held: ProxyHoldings): Promise<void> {
    await stopForkIsolation(this.#io, held.ledger)
    const { supervisor } = this.#io
    for (const proxyDir of [...held.dirs]) {
      // The run may open another proxy: a dir that could not be removed gives up the one `proxy_dir` slot, not its name.
      for (const path of removeLabTempDirs([proxyDir]).left)
        supervisor.claimArtifact(runId, { kind: 'left_dir', path, scope: 'fork' })
      const artifact = { kind: 'proxy_dir', path: proxyDir, scope: 'fork' } as const
      supervisor.releaseArtifact(runId, artifact, 'removed')
      held.dirs.splice(held.dirs.indexOf(proxyDir), 1)
    }
  }
}
