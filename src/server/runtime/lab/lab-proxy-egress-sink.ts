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
import { labEgressPreambleHeaderLine } from '../../boundary/transport/canary-broker-egress-capture.ts'
import { readCanaryRelayConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { listenDisposable } from '../disposable-handles.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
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

function addressIp(raw: unknown): string {
  return typeof raw === 'string' ? (raw.split('/')[0] ?? '') : ''
}

/**
 * Resolve `peerIp` to exactly one container across `networks` (every network the sensor's listener is reachable on) and
 * require this run's host-stamped lab labels; the egress sink, the `kovo-db-tap` and the `kovo-net-sinkhole` host
 * streams all attribute their peers through this one check. An IP held on two networks, or by two containers, fails
 * closed as `peer_unattributed`.
 */
export async function attestLabNetworkPeer(
  docker: DockerRunner,
  input: { runId: string; networks: readonly string[]; peerIp: string },
): Promise<LabNetworkPeerAttestation> {
  const fail = (reason: LabEgressRejectReason, detail: string): LabNetworkPeerAttestation => ({
    kind: 'rejected',
    reason,
    detail,
  })
  if (input.networks.length === 0) return fail('attestation_failed', 'no lab network to attest on')
  let labels: unknown
  let match: { id: string; name: string }
  try {
    const hits: { network: string; id: string; name: string }[] = []
    for (const network of input.networks) {
      const raw = await docker(
        ['network', 'inspect', '--format', '{{json .Containers}}', network],
        AbortSignal.timeout(LAB_EGRESS_ATTEST_TIMEOUT_MS),
      )
      const members: unknown = JSON.parse(raw.trim() || 'null')
      if (!isRecord(members))
        return fail('attestation_failed', `network ${network} has no container map`)
      for (const [id, m] of Object.entries(members)) {
        if (!isRecord(m)) continue
        if (addressIp(m.IPv4Address) !== input.peerIp && addressIp(m.IPv6Address) !== input.peerIp)
          continue
        hits.push({ network, id, name: typeof m.Name === 'string' ? m.Name : '' })
      }
    }
    const [hit] = hits
    if (hits.length !== 1 || !hit) {
      return fail(
        'peer_unattributed',
        `${hits.length} containers on ${input.networks.join(', ')} hold ${input.peerIp}`,
      )
    }
    match = { id: hit.id, name: hit.name }
    const labelRaw = await docker(
      ['inspect', '--format', '{{json .Config.Labels}}', match.id],
      AbortSignal.timeout(LAB_EGRESS_ATTEST_TIMEOUT_MS),
    )
    labels = JSON.parse(labelRaw.trim() || 'null')
  } catch (err) {
    return fail('attestation_failed', err instanceof Error ? err.message : String(err))
  }
  if (
    !isRecord(labels) ||
    labels[LAB_LABELS.lab] !== '1' ||
    labels[LAB_LABELS.run] !== input.runId
  ) {
    const owner = isRecord(labels)
      ? String(labels[LAB_LABELS.run] ?? '<unlabelled>')
      : '<no labels>'
    return fail('peer_foreign_run', `container ${match.name || match.id} belongs to run ${owner}`)
  }
  return { kind: 'attested', containerId: match.id, containerName: match.name }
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
 * Every network the trusted proxy container is attached to right now (`docker inspect`): the run's live network plus
 * each fork bridge a fork dual-homed it onto (`lab-fork-pg-bridge.ts`). A peer can reach `kovo-egress` only on one of
 * them, so attribution spans exactly these.
 */
async function labProxyNetworks(
  docker: DockerRunner,
  proxyContainer: string,
): Promise<{ kind: 'resolved'; networks: string[] } | { kind: 'failed'; detail: string }> {
  try {
    const raw = await docker(
      ['inspect', '--format', '{{json .NetworkSettings.Networks}}', proxyContainer],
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
  runId: string
  proxyContainer: string
  socketPath: string
  upstream: { kind: 'unix_socket'; path: string }
  docker: DockerRunner
  onEvent: (event: LabEgressSinkEvent) => void
}): Promise<LabProxyEgressSink> {
  const scope = new RunScope()
  const upstreams = new Set<Socket>()
  const malformed = (socket: Duplex, detail: string) => {
    input.onEvent({ kind: 'rejected', peerIp: null, reason: 'preamble_malformed', detail })
    socket.destroy()
  }
  const tunnel = async (req: IncomingMessage, client: Duplex, head: Buffer) => {
    client.on('error', () => client.destroy())
    const peerIp = connectPeerIp(req)
    if (peerIp === null)
      return malformed(client, `CONNECT authority ${String(req.url).slice(0, 64)} is not an IP`)
    const reach = await labProxyNetworks(input.docker, input.proxyContainer)
    const attestation =
      reach.kind === 'failed'
        ? ({ kind: 'rejected', reason: 'attestation_failed', detail: reach.detail } as const)
        : await attestLabNetworkPeer(input.docker, {
            runId: input.runId,
            networks: reach.networks,
            peerIp,
          })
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
    const preamble = labEgressPreambleHeaderLine({ runId: input.runId, containerId, connId })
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

/**
 * Bind the run's egress sink in its proxy handshake dir when a canary relay socket is configured; every attribution,
 * rejection, and upstream failure is reported through `emit` as a `lab.egress_sink.*` run event.
 */
export async function bindLabProxyEgressSink(input: {
  runId: string
  /** The trusted lab proxy container whose `kovo-egress` listener dials this sink. */
  proxyContainer: string
  proxyDir: string
  env: ConfigEnv
  docker: DockerRunner
  emit: (kind: string, message: string, detail: Record<string, unknown>) => void
}): Promise<LabProxyEgressSinkBinding> {
  const upstream = resolveLabEgressSinkUpstream(input.env)
  if (upstream.kind === 'absent') {
    input.emit('lab.egress_sink.absent', 'Egress sink not bound: no canary relay socket', {
      reason: upstream.reason,
    })
    return upstream
  }
  const sink = await startLabProxyEgressSink({
    runId: input.runId,
    proxyContainer: input.proxyContainer,
    socketPath: join(input.proxyDir, LAB_EGRESS_SINK_SOCKET_FILE),
    upstream,
    docker: input.docker,
    onEvent: event =>
      input.emit(
        `lab.egress_sink.${event.kind}`,
        `Egress peer ${event.peerIp ?? '<none>'} ${event.kind}`,
        { ...event },
      ),
  })
  input.emit('lab.egress_sink.bound', 'Egress sink bound', {
    internalBaseUrl: `http://${LAB_EGRESS_SINK_ALIAS}:${LAB_EGRESS_SINK_PORT}`,
    upstream: upstream.path,
  })
  return { kind: 'bound', sink }
}
