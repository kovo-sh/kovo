/**
 * c65 W0-H2 offline reverse egress sink: lets lab target containers on the run's `--internal` network reach the
 * host canary sink with zero internet egress, attributing every connection to one attested container of this run.
 *
 * Wire path: target container -> `kovo-egress:<LAB_EGRESS_SINK_PORT>` (a second listener inside the trusted lab
 * proxy container, `LAB_PROXY_SCRIPT`) -> host AF_UNIX `egress.sock` in the run's 0700 proxy handshake dir -> this
 * module -> the canary relay socket (`KOVO_CANARY_RELAY_SOCKET`). Before any peer byte the proxy writes one HTTP
 * `CONNECT <peer-ip>:<port>` preamble carrying the kernel-observed peer IP, so the peer cannot forge it; the host
 * takes the raw tunnel from the `connect` event (its leftover `head` bytes are the peer's first bytes).
 *
 * Peer-to-container attestation: the host resolves the peer IP across every network the proxy container is attached
 * to (the run's own network and any fork bridge it was dual-homed onto; `docker inspect` + `docker network inspect`)
 * to exactly one container, then admits it only when that container carries this run's host-stamped lab labels
 * (`dev.kovo.lab=1`, `dev.kovo.run=<runId>`). A warm-farm co-tenant attached to the network, an unknown IP, or a
 * docker failure is refused before any byte reaches the canary sink (fail closed), and every outcome is reported.
 *
 * Attribution reaches the canary sink in-band: right after the admitted peer's request line the host injects a
 * host-HMAC'd preamble header binding `{ runId, containerId, connId }` (`labEgressPreambleHeaderLine`), which the
 * callback capture verifies; a peer cannot mint it, and a forged or duplicated one is recorded `unattested`.
 *
 * Snapshot-fork clones all wake with the same frozen container IPs, and their containers are unknown to the host engine,
 * so an IP attributes nothing there. Each clone gets its own listener ({@link bindVmCloneEgressSink}) and every peer on it
 * is that clone ({@link LabPeerAttributionSource}); the preamble's IP is only reported.
 */
import { randomUUID } from 'node:crypto'
import { chmodSync } from 'node:fs'
import { Server as HttpServer, maxHeaderSize } from 'node:http'
import type { IncomingMessage } from 'node:http'
import { connect, isIP } from 'node:net'
import type { Socket } from 'node:net'
import { Transform } from 'node:stream'
import type { Duplex, TransformCallback } from 'node:stream'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { labEgressPreambleHeaderLine } from '../../boundary/transport/canary-broker-egress-capture.ts'
import { readCanaryRelayConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { listenDisposable } from '../disposable-handles.ts'
import { isMissingDockerObjectError } from '../sandbox/container-supervisor-proxy-denial.ts'
import { parseNetworkInspectContainers } from './lab-network-inspect.ts'
import { LAB_LABELS, SAFE_LABEL_VALUE } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

/** Host socket the proxy container dials, inside the bind-mounted proxy handshake dir. */
export const LAB_EGRESS_SINK_SOCKET_FILE = 'egress.sock'
/** Lab-network alias of the proxy container's egress listener. */
export const LAB_EGRESS_SINK_ALIAS = 'kovo-egress'
/** TCP port the proxy container's egress listener binds on the lab network. */
export const LAB_EGRESS_SINK_PORT = 8089
/** `Host` the trusted proxy names on its `CONNECT <peer-ip>:<port>` preamble. */
export const LAB_EGRESS_PREAMBLE_HOST = 'kovo-egress.internal'
// kovo-cap: physical: liveness guard on each `docker inspect` attestation call (a hung daemon refuses the peer).
const LAB_EGRESS_ATTEST_TIMEOUT_MS = 5_000

/** Where admitted connections are spliced: the canary relay socket, or nothing configured (sink not bound). */
type LabEgressSinkUpstream =
  | { kind: 'unix_socket'; path: string }
  | { kind: 'absent'; reason: 'canary_relay_socket_unconfigured' }

/** Resolve the egress upstream from the canary relay config (an invalid `KOVO_CANARY_RELAY_SOCKET` throws). */
function resolveLabEgressSinkUpstream(env: ConfigEnv): LabEgressSinkUpstream {
  const { relaySocketPath } = readCanaryRelayConfig(env)
  return relaySocketPath === null
    ? { kind: 'absent', reason: 'canary_relay_socket_unconfigured' }
    : { kind: 'unix_socket', path: relaySocketPath }
}

type LabEgressRejectReason =
  | 'preamble_malformed'
  | 'peer_unattributed'
  | 'peer_foreign_run'
  | 'attestation_failed'
  | 'request_line_unbounded'

type LabEgressSinkEvent =
  | {
      kind: 'attributed'
      peerIp: string
      containerName: string
      containerId: string
      connId: string
    }
  | { kind: 'rejected'; peerIp: string | null; reason: LabEgressRejectReason; detail: string }
  | { kind: 'upstream_failed'; peerIp: string; containerName: string; detail: string }

/** Kernel-observed peer IP resolved to one container of this run (shared by every lab-bridge sensor). */
export type LabNetworkPeerAttestation =
  | { kind: 'attested'; containerId: string; containerName: string }
  | { kind: 'rejected'; reason: LabEgressRejectReason; detail: string }

export interface LabProxyEgressSink {
  readonly socketPath: string
  /** Stop accepting, sever live relays, and unlink the socket. Idempotent. */
  close(): Promise<void>
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Where a sensor's peers can reach it: a fixed set of lab networks (the `kovo-db-tap` / `kovo-net-sinkhole` bridge), or
 * every network the trusted proxy container is attached to right now (the egress sink: the run's live network plus each
 * fork bridge a fork dual-homed it onto, `lab-fork-pg-bridge.ts`).
 */
export type LabPeerNetworks =
  | { readonly kind: 'fixed'; readonly networks: readonly string[] }
  | { readonly kind: 'proxy_attached'; readonly proxyContainer: string }

/** One network member holding a peer IP. */
interface PeerHolder {
  readonly network: string
  readonly id: string
  readonly name: string
}

/** One host read of the peer map: every member IP across the networks it read, stamped with when the read began. */
type PeerMapSnapshot =
  | {
      readonly kind: 'mapped'
      readonly startedNs: bigint
      readonly networks: readonly string[]
      readonly holders: ReadonlyMap<string, readonly PeerHolder[]>
    }
  | { readonly kind: 'failed'; readonly startedNs: bigint; readonly detail: string }

/**
 * An attestor's peer map. `held`, the last finished map, is independent of whether a read runs: it keeps answering the
 * peers it is fresh enough for while a newer read is under way, and a failed read leaves it in place.
 */
type PeerMapState = {
  readonly held: Extract<PeerMapSnapshot, { kind: 'mapped' }> | { readonly kind: 'none' }
} & (
  | { readonly phase: 'settled' }
  | {
      readonly phase: 'reading'
      readonly startedNs: bigint
      readonly read: Promise<PeerMapSnapshot>
    }
)

/**
 * Resolves a kernel-observed peer IP to exactly one container of this run; the egress sink, the `kovo-db-tap` and the
 * `kovo-net-sinkhole` host streams all attribute their peers through it. An IP held on two networks, or by two
 * containers, fails closed as `peer_unattributed`; a container without this run's host-stamped lab labels is
 * `peer_foreign_run`.
 */
export interface LabNetworkPeerAttestor {
  attest(peerIp: string): Promise<LabNetworkPeerAttestation>
  /** Drop the cached peer map and labels (the owning sensor's run-scoped teardown). */
  clear(): void
}

/** The one identity of everything inside a snapshot-fork VM. */
export type VmForkContainerId = `vm-fork:${string}`

/** A listener only one clone's relay reaches: whoever connects is that clone. */
export interface VmCloneListener {
  readonly kind: 'vm_clone_listener'
  readonly runId: string
  readonly forkId: string
  readonly containerId: VmForkContainerId
}

/** How a host stream learns which container of the run its peer is. */
export type LabPeerAttributionSource =
  | {
      readonly kind: 'docker_network_ip'
      readonly docker: DockerRunner
      readonly runId: string
      readonly networks: LabPeerNetworks
    }
  | VmCloneListener

export function vmCloneListener(runId: string, forkId: string): VmCloneListener {
  if (!SAFE_LABEL_VALUE.test(forkId)) throw new Error(`Unsafe VM fork id "${forkId}" rejected.`)
  return { kind: 'vm_clone_listener', runId, forkId, containerId: `vm-fork:${forkId}` }
}

/** The attestor of one host stream. */
export function createLabPeerAttestor(source: LabPeerAttributionSource): LabNetworkPeerAttestor {
  switch (source.kind) {
    case 'docker_network_ip':
      return createLabNetworkPeerAttestor(source.docker, source)
    case 'vm_clone_listener': {
      const { containerId } = source
      const attested = { kind: 'attested', containerId, containerName: containerId } as const
      return { attest: () => Promise.resolve(attested), clear: () => {} }
    }
    default:
      return assertNever(source, 'lab peer attribution source')
  }
}

const nowNs = (): bigint => process.hrtime.bigint()
const ATTEST_WINDOW_NS = BigInt(LAB_EGRESS_ATTEST_TIMEOUT_MS) * 1_000_000n

/**
 * One sensor's peer attestor. Every UDP datagram / TCP stream used to cost two `docker` CLI spawns (`network inspect`
 * + label `inspect`); now:
 *
 *   - Peer map: single-flight (at most one read in flight; concurrent peers share it) and reused for a peer observed at
 *     most {@link LAB_EGRESS_ATTEST_TIMEOUT_MS} after the read began, the same staleness a fresh read already carries
 *     (a fresh read answers up to that liveness bound after the observation). A peer IP the reused map does not hold
 *     exactly once forces a read begun after the observation (a just-started container), never a stale refusal.
 *   - Labels: cached per container id; Docker container ids are never reused and labels are immutable after create.
 *
 * A fork bridge its own teardown removes while the read walks the proxy's networks is skipped, but only once a fresh
 * read confirms the proxy left it: no peer reaches the sink over a bridge the proxy is not on. Every other failure, and
 * any failure on a `fixed` network, fails the whole read.
 *
 * Docker failures are never cached: their joiners fail closed (`attestation_failed`), the next peer reads afresh.
 */
export function createLabNetworkPeerAttestor(
  docker: DockerRunner,
  input: { readonly runId: string; readonly networks: LabPeerNetworks },
): LabNetworkPeerAttestor {
  let state: PeerMapState = { phase: 'settled', held: { kind: 'none' } }
  const labels = new Map<string, Promise<unknown>>()

  /** `network`'s member map, or `null` when it is a sibling fork's bridge removed since the proxy's networks were read. */
  const membersRaw = async (network: string): Promise<string | null> => {
    try {
      return await docker(
        ['network', 'inspect', '--format', '{{json .Containers}}', network],
        AbortSignal.timeout(LAB_EGRESS_ATTEST_TIMEOUT_MS),
      )
    } catch (err) {
      if (input.networks.kind !== 'proxy_attached' || !isMissingDockerObjectError(err)) throw err
      const now = await labProxyNetworks(docker, input.networks.proxyContainer)
      if (now.kind === 'failed' || now.networks.includes(network)) throw err
      return null
    }
  }

  const readPeerMap = async (startedNs: bigint): Promise<PeerMapSnapshot> => {
    const failed = (detail: string): PeerMapSnapshot => ({ kind: 'failed', startedNs, detail })
    try {
      const reach =
        input.networks.kind === 'fixed'
          ? ({ kind: 'resolved', networks: [...input.networks.networks] } as const)
          : await labProxyNetworks(docker, input.networks.proxyContainer)
      if (reach.kind === 'failed') return failed(reach.detail)
      if (reach.networks.length === 0) return failed('no lab network to attest on')
      const holders = new Map<string, PeerHolder[]>()
      const read: string[] = []
      for (const network of reach.networks) {
        const raw = await membersRaw(network)
        if (raw === null) continue
        read.push(network)
        const members = parseNetworkInspectContainers(raw)
        if (members.kind === 'malformed') return failed(`network ${network}: ${members.detail}`)
        for (const m of members.members)
          for (const ip of m.ips) holders.set(ip, [...(holders.get(ip) ?? []), { network, ...m }])
      }
      if (read.length === 0) return failed('every lab network was removed while attesting')
      return { kind: 'mapped', startedNs, networks: read, holders }
    } catch (err) {
      return failed(err instanceof Error ? err.message : String(err))
    }
  }

  /** A peer-map read that began at or after `notBeforeNs` (cached, joined in flight, or started now). */
  const peerMapSince = async (notBeforeNs: bigint): Promise<PeerMapSnapshot> => {
    for (;;) {
      const { held } = state
      if (held.kind === 'mapped' && held.startedNs >= notBeforeNs) return held
      switch (state.phase) {
        case 'reading':
          if (state.startedNs >= notBeforeNs) return state.read
          await state.read
          continue
        case 'settled': {
          const startedNs = nowNs()
          const read = readPeerMap(startedNs).then(snapshot => {
            state = { phase: 'settled', held: snapshot.kind === 'mapped' ? snapshot : state.held }
            return snapshot
          })
          state = { phase: 'reading', held, startedNs, read }
          return read
        }
        default:
          return assertNever(state, 'peer map state')
      }
    }
  }

  const labelsOf = (containerId: string): Promise<unknown> => {
    const cached = labels.get(containerId)
    if (cached !== undefined) return cached
    const read = docker(
      ['inspect', '--type', 'container', '--format', '{{json .Config.Labels}}', containerId],
      AbortSignal.timeout(LAB_EGRESS_ATTEST_TIMEOUT_MS),
    ).then(raw => JSON.parse(raw.trim() || 'null') as unknown)
    labels.set(containerId, read)
    read.catch(() => labels.delete(containerId))
    return read
  }

  const attest = async (peerIp: string): Promise<LabNetworkPeerAttestation> => {
    const fail = (reason: LabEgressRejectReason, detail: string): LabNetworkPeerAttestation => ({
      kind: 'rejected',
      reason,
      detail,
    })
    const observedNs = nowNs()
    let map = await peerMapSince(observedNs - ATTEST_WINDOW_NS)
    const holdersOf = (m: PeerMapSnapshot) =>
      m.kind === 'mapped' ? (m.holders.get(peerIp) ?? []) : []
    if (map.kind === 'mapped' && holdersOf(map).length !== 1 && map.startedNs < observedNs)
      map = await peerMapSince(observedNs)
    if (map.kind === 'failed') return fail('attestation_failed', map.detail)
    const hits = holdersOf(map)
    const [hit] = hits
    if (hits.length !== 1 || !hit) {
      return fail(
        'peer_unattributed',
        `${hits.length} containers on ${map.networks.join(', ')} hold ${peerIp}`,
      )
    }
    let found: unknown
    try {
      found = await labelsOf(hit.id)
    } catch (err) {
      return fail('attestation_failed', err instanceof Error ? err.message : String(err))
    }
    if (
      !isRecord(found) ||
      found[LAB_LABELS.lab] !== '1' ||
      found[LAB_LABELS.run] !== input.runId
    ) {
      const owner = isRecord(found)
        ? String(found[LAB_LABELS.run] ?? '<unlabelled>')
        : '<no labels>'
      return fail('peer_foreign_run', `container ${hit.name || hit.id} belongs to run ${owner}`)
    }
    return { kind: 'attested', containerId: hit.id, containerName: hit.name }
  }

  return {
    attest,
    clear: () => {
      state = { ...state, held: { kind: 'none' } }
      labels.clear()
    },
  }
}

/** Peer IP from the proxy's `CONNECT` authority (`a.b.c.d:port` or `[v6]:port`); `null` when not an IP literal. */
function connectPeerIp(req: IncomingMessage): string | null {
  const url = req.url ?? ''
  const colon = url.lastIndexOf(':')
  const host = colon > 0 ? url.slice(0, colon).replace(/^\[(.*)\]$/, '$1') : ''
  const ip = host.startsWith('::ffff:') && isIP(host.slice(7)) === 4 ? host.slice(7) : host
  return isIP(ip) === 0 ? null : ip
}

/**
 * Pass-through that inserts `headerLine` right after the peer's first request line (its first LF). A peer that sends
 * no LF within Node's HTTP header ceiling (`http.maxHeaderSize`) is not HTTP and errors the stream (fail closed).
 */
class RequestLinePreambleInjector extends Transform {
  private pending: Buffer[] = []
  private pendingBytes = 0
  private injected = false
  private readonly headerLine: string

  constructor(headerLine: string) {
    super()
    this.headerLine = headerLine
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, done: TransformCallback): void {
    if (this.injected) return done(null, chunk)
    this.pending.push(chunk)
    this.pendingBytes += chunk.length
    const buffered = Buffer.concat(this.pending, this.pendingBytes)
    const lf = buffered.indexOf(0x0a)
    if (lf < 0) {
      if (this.pendingBytes <= maxHeaderSize) return done()
      return done(new Error(`no request line within ${maxHeaderSize} bytes`))
    }
    this.injected = true
    this.pending = []
    const line = Buffer.from(this.headerLine, 'latin1')
    done(null, Buffer.concat([buffered.subarray(0, lf + 1), line, buffered.subarray(lf + 1)]))
  }

  /** A peer that ends before any LF relays its bytes unchanged (no request line, so nothing is attested). */
  override _flush(done: TransformCallback): void {
    done(null, this.injected ? undefined : Buffer.concat(this.pending, this.pendingBytes))
  }
}

/**
 * Every network the trusted proxy container is attached to (`docker inspect`): a peer can reach `kovo-egress` only on
 * one of them, so attribution spans exactly these.
 */
async function labProxyNetworks(
  docker: DockerRunner,
  proxyContainer: string,
): Promise<{ kind: 'resolved'; networks: string[] } | { kind: 'failed'; detail: string }> {
  try {
    const raw = await docker(
      [
        'inspect',
        '--type',
        'container',
        '--format',
        '{{json .NetworkSettings.Networks}}',
        proxyContainer,
      ],
      AbortSignal.timeout(LAB_EGRESS_ATTEST_TIMEOUT_MS),
    )
    const networks: unknown = JSON.parse(raw.trim() || 'null')
    if (!isRecord(networks) || Object.keys(networks).length === 0)
      return { kind: 'failed', detail: `proxy ${proxyContainer} is attached to no network` }
    return { kind: 'resolved', networks: Object.keys(networks).sort() }
  } catch (err) {
    return { kind: 'failed', detail: err instanceof Error ? err.message : String(err) }
  }
}

/**
 * Bind one run's egress sink at `socketPath` (inside the 0700 proxy handshake dir, so the 0666 inode is reachable
 * only by the proxy container's uid and the host). Each tunnel is attested before it is spliced upstream; any
 * non-`CONNECT` request or unparsable preamble is not the trusted proxy and is dropped.
 */
async function startLabProxyEgressSink(input: {
  attribution: LabPeerAttributionSource
  socketPath: string
  upstream: { kind: 'unix_socket'; path: string }
  onEvent: (event: LabEgressSinkEvent) => void
}): Promise<LabProxyEgressSink> {
  const scope = new RunScope()
  const upstreams = new Set<Socket>()
  const { runId } = input.attribution
  const attestor = createLabPeerAttestor(input.attribution)
  scope.defer(() => attestor.clear())
  const malformed = (socket: Duplex, detail: string) => {
    input.onEvent({ kind: 'rejected', peerIp: null, reason: 'preamble_malformed', detail })
    socket.destroy()
  }
  const tunnel = async (req: IncomingMessage, client: Duplex, head: Buffer) => {
    client.on('error', () => client.destroy())
    const peerIp = connectPeerIp(req)
    if (peerIp === null)
      return malformed(client, `CONNECT authority ${String(req.url).slice(0, 64)} is not an IP`)
    const attestation = await attestor.attest(peerIp)
    if (attestation.kind === 'rejected') {
      input.onEvent({
        kind: 'rejected',
        peerIp,
        reason: attestation.reason,
        detail: attestation.detail,
      })
      client.destroy()
      return
    }
    if (client.destroyed) return
    const { containerName, containerId } = attestation
    const connId = randomUUID()
    input.onEvent({ kind: 'attributed', peerIp, containerName, containerId, connId })
    const preamble = labEgressPreambleHeaderLine({ runId, containerId, connId })
    const injector = new RequestLinePreambleInjector(preamble)
    injector.once('error', (err: Error) => {
      input.onEvent({
        kind: 'rejected',
        peerIp,
        reason: 'request_line_unbounded',
        detail: err.message,
      })
      client.destroy()
      upstream.destroy()
    })
    const upstream = connect({ path: input.upstream.path })
    upstreams.add(upstream)
    upstream.once('error', (err: NodeJS.ErrnoException) => {
      input.onEvent({
        kind: 'upstream_failed',
        peerIp,
        containerName,
        detail: `${err.code ?? 'unknown'}: ${err.message}`,
      })
      client.destroy()
    })
    upstream.once('close', () => {
      upstreams.delete(upstream)
      client.destroy()
    })
    client.once('close', () => upstream.destroy())
    if (head.length > 0) injector.write(head)
    client.pipe(injector).pipe(upstream)
    upstream.pipe(client)
  }
  const server = new HttpServer((req, res) => {
    malformed(res.socket ?? req.socket, `non-CONNECT ${String(req.method)} request`)
  })
  server.on(
    'connect',
    (req: IncomingMessage, client: Duplex, head: Buffer) => void tunnel(req, client, head),
  )
  server.on('clientError', (err: Error, socket: Duplex) => malformed(socket, err.message))
  // LIFO: the listener (and its tracked raw tunnel sockets) closes first, then every upstream splice is severed.
  scope.defer(() => {
    server.closeAllConnections()
    for (const socket of upstreams) socket.destroy()
    upstreams.clear()
  })
  const listener = await listenDisposable(scope, server, { socketPath: input.socketPath })
  chmodSync(listener.socketPath, 0o666)
  return { socketPath: listener.socketPath, close: () => scope.dispose() }
}

export type LabProxyEgressSinkBinding =
  | { kind: 'bound'; sink: LabProxyEgressSink }
  | { kind: 'absent'; reason: 'canary_relay_socket_unconfigured' }

type LabEgressEmit = (kind: string, message: string, detail: Record<string, unknown>) => void

/** Bind one attributed egress sink; every outcome is reported through `emit` as a `lab.egress_sink.*` run event. */
async function bindEgressSink(input: {
  attribution: LabPeerAttributionSource
  socketPath: string
  env: ConfigEnv
  emit: LabEgressEmit
  onEvent: (event: LabEgressSinkEvent) => void
}): Promise<LabProxyEgressSinkBinding> {
  const upstream = resolveLabEgressSinkUpstream(input.env)
  if (upstream.kind === 'absent') {
    input.emit('lab.egress_sink.absent', 'Egress sink not bound: no canary relay socket', {
      reason: upstream.reason,
    })
    return upstream
  }
  const sink = await startLabProxyEgressSink({
    attribution: input.attribution,
    socketPath: input.socketPath,
    upstream,
    onEvent: event => {
      input.emit(
        `lab.egress_sink.${event.kind}`,
        `Egress peer ${event.peerIp ?? '<none>'} ${event.kind}`,
        { ...event },
      )
      input.onEvent(event)
    },
  })
  input.emit('lab.egress_sink.bound', 'Egress sink bound', {
    internalBaseUrl: `http://${LAB_EGRESS_SINK_ALIAS}:${LAB_EGRESS_SINK_PORT}`,
    upstream: upstream.path,
  })
  return { kind: 'bound', sink }
}

/** Bind the run's egress sink in its proxy handshake dir when a canary relay socket is configured. */
export function bindLabProxyEgressSink(input: {
  runId: string
  /** The trusted lab proxy container whose `kovo-egress` listener dials this sink. */
  proxyContainer: string
  proxyDir: string
  env: ConfigEnv
  docker: DockerRunner
  emit: LabEgressEmit
}): Promise<LabProxyEgressSinkBinding> {
  return bindEgressSink({
    attribution: {
      kind: 'docker_network_ip',
      docker: input.docker,
      runId: input.runId,
      networks: { kind: 'proxy_attached', proxyContainer: input.proxyContainer },
    },
    socketPath: join(input.proxyDir, LAB_EGRESS_SINK_SOCKET_FILE),
    env: input.env,
    emit: input.emit,
    onEvent: () => {},
  })
}

/** Bind one clone's own egress sink; each connection it attributes also counts `lab.egress.vm_clone_attributed`. */
export function bindVmCloneEgressSink(input: {
  clone: VmCloneListener
  socketPath: string
  env: ConfigEnv
  emit: LabEgressEmit
}): Promise<LabProxyEgressSinkBinding> {
  const { clone, emit } = input
  return bindEgressSink({
    attribution: clone,
    socketPath: input.socketPath,
    env: input.env,
    emit,
    onEvent: event => {
      if (event.kind !== 'attributed') return
      const { containerId, connId } = event
      const message = `Egress attributed to ${containerId}`
      emit('lab.egress.vm_clone_attributed', message, { by: 1, containerId, connId })
    },
  })
}
