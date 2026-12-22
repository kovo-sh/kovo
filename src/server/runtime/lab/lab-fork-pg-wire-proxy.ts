/**
 * Per-fork PostgreSQL v3 wire proxy (`layer: runtime`, attach-fork sibling): a fork reaches its own copy of a live
 * PostgreSQL database by rewriting the ONE field of the wire protocol that binds a session to a database, the
 * `StartupMessage` `database` parameter, instead of guessing which app env key carries a DSN.
 *
 *   - Wire codec (`pgStartupStep`, `pgFatalErrorResponse`, `handlePgWireClient`): reads the client's startup phase
 *     (optional `SSLRequest` / `GSSENCRequest` answered `N`, a `CancelRequest` forwarded verbatim, then the v3
 *     `StartupMessage`), resolves the effective database exactly as the server does (`database`, else `user`), and
 *     rewrites it to its fork through an own-property map lookup. Every other parameter is re-emitted byte-for-byte.
 *     Anything else (an unmapped / empty database, a protocol version other than 3.0, a malformed, duplicate-keyed,
 *     `replication` or over-long packet, bytes pipelined behind an encryption request) is answered with a FATAL
 *     `ErrorResponse` (SQLSTATE 28000) and the client is closed BEFORE any upstream connection is opened.
 *     After the startup packet the proxy only moves bytes: trust / password / MD5 / SCRAM never bind the database.
 *   - One implementation, two hosts: the codec functions are self-contained (globals only), so the in-process server
 *     (`startPgWireProxyServer`, loopback-tested) and the sidecar script (`LAB_FORK_PG_WIRE_PROXY_SCRIPT`, their
 *     verbatim source) run the same code.
 *   - Sidecar: an unprivileged relay container on the fork's network (SANDBOX-RULE hardened, zero published ports,
 *     lab + run + role + owner labels, named write-ahead in the run record before it is created). The fork container
 *     is pointed at it with `--add-host <alias>:<proxy IPv4>` for every engine-attested DNS name of the live
 *     PostgreSQL container on that network (`inspectPgServerEndpoint`): `/etc/hosts` answers before engine DNS.
 *   - `envContainsLivePgIp`: an env value naming the live server by IPv4 would bypass every alias pin, so the caller
 *     fails closed on it.
 */
import { createHash } from 'node:crypto'
import * as net from 'node:net'
import type { Socket } from 'node:net'
import { assertNever } from '../../../shared/run-status.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER, LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import { listenDisposableStream } from '../disposable-handles.ts'
import { sqlRunner } from './db-plant.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { forgetAttachForkArtifact, writeAheadAttachFork } from './lab-attach-fork-launch.ts'
import { shortId } from './lab-db-anchor.ts'
import { labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import { waitForContainerPort } from './lab-proxy-relay.ts'
import {
  LAB_LABELS,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { isPlainHostAlias, isRfc1918Ipv4 } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

// ===========================================================================
// Wire codec (self-contained: the sidecar script embeds these functions' source verbatim)
// ===========================================================================

/** An encryption negotiation the client may open with (each at most once, as the server allows). */
export type PgEncryptionRequest = 'ssl' | 'gssenc'

/** The proxy's next move over the client bytes buffered so far (startup phase only). */
export type PgStartupStep =
  | { readonly kind: 'need_more' }
  | { readonly kind: 'negotiate'; readonly request: PgEncryptionRequest }
  | { readonly kind: 'cancel'; readonly packet: Buffer }
  | {
      readonly kind: 'forward'
      readonly packet: Buffer
      readonly rest: Buffer
      readonly database: string
      readonly forkDatabase: string
    }
  | { readonly kind: 'refuse'; readonly reason: string }

/** Live database name -> its fork's database name on the same server (own properties only). */
export type PgForkDbRecord = Readonly<Record<string, string>>

/**
 * Decide the next startup-phase step from `buf` (PostgreSQL `ProcessStartupPacket` semantics). `negotiated` lists the
 * encryption requests already answered `N` on this connection.
 */
export function pgStartupStep(
  buf: Buffer,
  dbMap: PgForkDbRecord,
  negotiated: readonly PgEncryptionRequest[],
): PgStartupStep {
  // PostgreSQL `MAX_STARTUP_PACKET_LENGTH` (src/include/libpq/pqcomm.h) and the startup request codes.
  // kovo-cap: physical:PG_PROTOCOL_MAX_STARTUP_PACKET_LENGTH
  const maxStartupPacketLength = 10000
  const protocolV3 = 196608
  const cancelCode = 80877102
  const sslCode = 80877103
  const gssencCode = 80877104
  const refuse = (reason: string): PgStartupStep => ({ kind: 'refuse', reason })
  if (buf.length < 4) return { kind: 'need_more' }
  const len = buf.readUInt32BE(0)
  if (len < 8 || len > maxStartupPacketLength) return refuse(`invalid startup packet length ${len}`)
  if (buf.length < len) return { kind: 'need_more' }
  const code = buf.readUInt32BE(4)
  const extra = buf.length - len
  if (code === sslCode || code === gssencCode) {
    const request: PgEncryptionRequest = code === sslCode ? 'ssl' : 'gssenc'
    if (len !== 8) return refuse(`invalid ${request} request length ${len}`)
    if (negotiated.includes(request)) return refuse(`repeated ${request} request`)
    if (extra > 0) return refuse(`unencrypted data after ${request} request`)
    return { kind: 'negotiate', request }
  }
  if (code === cancelCode) {
    if (len !== 16 || extra > 0) return refuse('invalid cancel request')
    return { kind: 'cancel', packet: Buffer.from(buf.subarray(0, 16)) }
  }
  if (code !== protocolV3)
    return refuse(`unsupported frontend protocol ${code >>> 16}.${code & 0xffff}`)
  const packet = buf.subarray(0, len)
  const pairs: [string, Buffer, Buffer][] = []
  let at = 8
  for (;;) {
    if (at >= len) return refuse('startup packet has no terminator')
    if (packet[at] === 0) {
      if (at !== len - 1) return refuse('data after the startup packet terminator')
      break
    }
    const keyEnd = packet.indexOf(0, at)
    const valueEnd = keyEnd < 0 ? -1 : packet.indexOf(0, keyEnd + 1)
    if (valueEnd < 0) return refuse('startup parameter without a value')
    const keyBytes = packet.subarray(at, keyEnd)
    const key = keyBytes.toString('latin1')
    if (pairs.some(([k]) => k === key)) return refuse(`duplicate startup parameter ${key}`)
    pairs.push([key, keyBytes, packet.subarray(keyEnd + 1, valueEnd)])
    at = valueEnd + 1
  }
  const valueOf = (key: string): string =>
    pairs.find(([k]) => k === key)?.[2].toString('utf8') ?? ''
  if (pairs.some(([k]) => k === 'replication')) return refuse('replication connections are refused')
  const database = valueOf('database') || valueOf('user')
  if (database === '') return refuse('no database or user name specified')
  const forkDatabase = Object.hasOwn(dbMap, database) ? dbMap[database] : undefined
  if (typeof forkDatabase !== 'string' || forkDatabase === '')
    return refuse(`database "${database}" has no fork`)
  const nul = Buffer.alloc(1)
  const body: Buffer[] = []
  for (const [key, keyBytes, value] of pairs)
    body.push(keyBytes, nul, key === 'database' ? Buffer.from(forkDatabase, 'utf8') : value, nul)
  if (!pairs.some(([k]) => k === 'database'))
    body.push(Buffer.from('database', 'latin1'), nul, Buffer.from(forkDatabase, 'utf8'), nul)
  body.push(nul)
  const head = Buffer.alloc(8)
  const out = Buffer.concat([head, ...body])
  out.writeUInt32BE(out.length, 0)
  out.writeUInt32BE(protocolV3, 4)
  return {
    kind: 'forward',
    packet: out,
    rest: Buffer.from(buf.subarray(len)),
    database,
    forkDatabase,
  }
}

/** A FATAL `ErrorResponse` (severity, SQLSTATE 28000, message) as the server sends one during startup. */
function pgFatalErrorResponse(message: string): Buffer {
  const field = (tag: string, text: string): Buffer =>
    Buffer.concat([Buffer.from(tag, 'latin1'), Buffer.from(text, 'utf8'), Buffer.alloc(1)])
  const fields = Buffer.concat([
    field('S', 'FATAL'),
    field('V', 'FATAL'),
    field('C', '28000'),
    field('M', `kovo fork proxy: ${message.split('\u0000').join(' ')}`),
    Buffer.alloc(1),
  ])
  const head = Buffer.alloc(5)
  head.write('E', 0, 'latin1')
  head.writeUInt32BE(fields.length + 4, 1)
  return Buffer.concat([head, fields])
}

/** Where one proxy forwards: the live server's endpoint and the live -> fork database map. */
export interface PgWireProxyRoute {
  readonly upstreamHost: string
  readonly upstreamPort: number
  readonly dbMap: PgForkDbRecord
}

/**
 * Own one client connection: run the startup phase through `pgStartupStep`, refuse before dialing upstream, else dial
 * once, send the rewritten startup packet (plus any bytes already buffered behind it) and pipe both directions.
 */
function handlePgWireClient(
  dial: (port: number, host: string) => Socket,
  route: PgWireProxyRoute,
  client: Socket,
): void {
  let buffered = Buffer.alloc(0)
  const negotiated: PgEncryptionRequest[] = []
  client.on('error', () => client.destroy())
  const connect = (head: Buffer): void => {
    const upstream = dial(route.upstreamPort, route.upstreamHost)
    const kill = (): void => {
      client.destroy()
      upstream.destroy()
    }
    upstream.on('error', kill)
    client.on('error', kill)
    client.on('close', () => upstream.destroy())
    upstream.on('close', () => client.destroy())
    upstream.on('connect', () => {
      upstream.write(head)
      client.pipe(upstream)
      upstream.pipe(client)
    })
  }
  const onData = (chunk: Buffer): void => {
    buffered = Buffer.concat([buffered, chunk])
    const step = pgStartupStep(buffered, route.dbMap, negotiated)
    switch (step.kind) {
      case 'need_more':
        return
      case 'negotiate':
        negotiated.push(step.request)
        buffered = Buffer.alloc(0)
        client.write(Buffer.from('N', 'latin1'))
        return
      case 'refuse':
        client.off('data', onData)
        client.pause()
        client.end(pgFatalErrorResponse(step.reason), () => client.destroy())
        return
      case 'cancel':
      case 'forward':
        client.off('data', onData)
        client.pause()
        connect(step.kind === 'cancel' ? step.packet : Buffer.concat([step.packet, step.rest]))
        return
      default:
        client.destroy()
    }
  }
  client.on('data', onData)
}

/**
 * The sidecar's script: the codec functions above verbatim, listening on every interface of its network. Its one
 * argument is the JSON config (`PgWireProxyRoute` + `listenPort`).
 */
export const LAB_FORK_PG_WIRE_PROXY_SCRIPT = [
  "'use strict'",
  pgStartupStep.toString(),
  pgFatalErrorResponse.toString(),
  handlePgWireClient.toString(),
  "const net=require('net')",
  'const cfg=JSON.parse(process.argv[1])',
  'net.createServer(c=>handlePgWireClient((p,h)=>net.connect(p,h),cfg,c))',
  "  .listen(cfg.listenPort,'0.0.0.0')",
].join('\n')

/**
 * Validate a live -> fork database map: non-empty NUL-free names, every fork distinct, never a live name itself (so
 * a client naming a fork database directly is refused, and no two live databases share one fork).
 */
function pgForkDbRecord(dbMap: ReadonlyMap<string, string>): PgForkDbRecord {
  if (dbMap.size === 0) throw new Error('pg wire proxy: empty database map')
  const forks = new Set<string>()
  for (const [live, fork] of dbMap) {
    for (const name of [live, fork])
      if (name === '' || name.includes('\u0000'))
        throw new Error(`pg wire proxy: database name ${JSON.stringify(name)} is not plain`)
    if (dbMap.has(fork) || forks.has(fork))
      throw new Error(`pg wire proxy: fork database ${fork} is a live name or shared`)
    forks.add(fork)
  }
  return Object.fromEntries(dbMap)
}

/** A loopback-bound in-process proxy (same codec as the sidecar); `close()` destroys every client stream. */
export async function startPgWireProxyServer(input: {
  readonly listenHost: string
  readonly listenPort: number
  readonly upstreamHost: string
  readonly upstreamPort: number
  readonly dbMap: ReadonlyMap<string, string>
}): Promise<{ readonly port: number; close(): Promise<void> }> {
  const route: PgWireProxyRoute = {
    upstreamHost: input.upstreamHost,
    upstreamPort: input.upstreamPort,
    dbMap: pgForkDbRecord(input.dbMap),
  }
  const scope = new RunScope()
  const listener = await listenDisposableStream(
    scope,
    client => handlePgWireClient((port, host) => net.connect(port, host), route, client),
    { host: input.listenHost, port: input.listenPort },
  )
  if (listener.kind !== 'tcp') throw new Error('pg wire proxy: expected a TCP listener')
  return { port: listener.port, close: () => scope.dispose() }
}

// ===========================================================================
// Engine-attested endpoints
// ===========================================================================

/** The live PostgreSQL container as the fork's network sees it. */
export interface PgServerEndpoint {
  /** Every DNS name the engine answers for it on the network (`Aliases`, `DNSNames`, name, 12-char short id). */
  readonly aliases: readonly string[]
  /** Its IPv4 address on every network it is attached to. */
  readonly ipv4s: readonly string[]
  /** The port the server listens on (`SHOW port`). */
  readonly port: number
  /** Its IPv4 address on the fork's network (what the proxy dials). */
  readonly upstreamHost: string
}

interface NetworkEndpointFacts {
  readonly key: string
  readonly networkId: string
  readonly ipv4: string
  readonly names: readonly string[]
}

const stringList = (raw: unknown): string[] =>
  Array.isArray(raw) ? raw.filter((s): s is string => typeof s === 'string' && s !== '') : []

function parseNetworkEndpoints(raw: unknown): NetworkEndpointFacts[] {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    throw new Error('container engine: .NetworkSettings.Networks is not an object')
  return Object.entries(raw as Record<string, unknown>).map(([key, value]) => {
    const ep = (value ?? {}) as Record<string, unknown>
    return {
      key,
      networkId: typeof ep.NetworkID === 'string' ? ep.NetworkID : '',
      ipv4: typeof ep.IPAddress === 'string' ? ep.IPAddress : '',
      names: [...stringList(ep.Aliases), ...stringList(ep.DNSNames)],
    }
  })
}

/** The ONE endpoint on `networkName` (by name or id) with a private bridge IPv4; anything else throws. */
function endpointOn(
  endpoints: readonly NetworkEndpointFacts[],
  networkName: string,
  who: string,
): NetworkEndpointFacts {
  const matches = endpoints.filter(ep => ep.key === networkName || ep.networkId === networkName)
  const [ep] = matches
  if (matches.length !== 1 || ep === undefined)
    throw new Error(`pg wire proxy: ${who} has ${matches.length} endpoints on ${networkName}`)
  if (!isRfc1918Ipv4(ep.ipv4))
    throw new Error(`pg wire proxy: ${who} has no private IPv4 on ${networkName}`)
  return ep
}

/** One container's engine-attested DNS names on `networkName` and its IPv4s on every network it joins. */
async function inspectNetworkNames(
  exec: DbPlantExecutor,
  networkName: string,
  container: string,
  who: string,
  signal: AbortSignal,
): Promise<{ readonly aliases: string[]; readonly ipv4s: string[]; readonly ipv4: string }> {
  const argv = [
    'inspect',
    '--format',
    '[{{json .Id}},{{json .Name}},{{json .NetworkSettings.Networks}}]',
    container,
  ]
  assertSandboxRuleArgv(argv, 'lab')
  const raw = JSON.parse((await exec.run(argv, signal)).trim()) as unknown
  if (!Array.isArray(raw) || raw.length !== 3)
    throw new Error('container engine: unexpected inspect shape')
  const [id, name, networks] = raw as unknown[]
  if (typeof id !== 'string' || id.length < 12 || typeof name !== 'string')
    throw new Error('container engine: inspect has no container id / name')
  const endpoints = parseNetworkEndpoints(networks)
  const target = endpointOn(endpoints, networkName, `${who} ${shortId(id)}`)
  const aliases = [
    ...new Set([...target.names, name.startsWith('/') ? name.slice(1) : name, shortId(id)]),
  ]
  const unpinnable = aliases.filter(alias => !isPlainHostAlias(alias))
  if (unpinnable.length > 0)
    throw new Error(
      `pg wire proxy: DNS names ${unpinnable.join(', ')} cannot be pinned in /etc/hosts`,
    )
  const ipv4s = [...new Set(endpoints.map(ep => ep.ipv4).filter(ip => ip !== ''))]
  return { aliases, ipv4s, ipv4: target.ipv4 }
}

/** Read the live PostgreSQL container's endpoint facts (engine inspect + `SHOW port` through its own client). */
export async function inspectPgServerEndpoint(
  exec: DbPlantExecutor,
  networkName: string,
  dbConn: Extract<DbConnection, { engine: 'postgres' | 'mysql' | 'mariadb' }> & {
    readonly engine: 'postgres'
  },
  signal: AbortSignal,
): Promise<PgServerEndpoint> {
  const names = await inspectNetworkNames(
    exec,
    networkName,
    dbConn.container,
    'postgres container',
    signal,
  )
  const portText = (await sqlRunner(dbConn, exec)('SHOW port', 'read', signal)).trim()
  const port = Number(portText)
  if (!Number.isInteger(port) || port < 1 || port > 65535 || String(port) !== portText)
    throw new Error(`pg wire proxy: SHOW port answered ${JSON.stringify(portText)}`)
  return {
    aliases: names.aliases.sort(),
    ipv4s: names.ipv4s.sort(),
    port,
    upstreamHost: names.ipv4,
  }
}

/**
 * Fold a front of the live server into its endpoint: a container that answers DNS names on `networkName` for the
 * server and forwards to it (a booted lab's `kovo-db-tap`). Its names are pinned to the proxy too and its IPv4s join
 * the bypass guard, so the fork never reaches the live server through it.
 */
export async function withPgServerFront(
  exec: DbPlantExecutor,
  networkName: string,
  endpoint: PgServerEndpoint,
  front: string,
  signal: AbortSignal,
): Promise<PgServerEndpoint> {
  const names = await inspectNetworkNames(exec, networkName, front, 'postgres front', signal)
  return {
    ...endpoint,
    aliases: [...new Set([...endpoint.aliases, ...names.aliases])].sort(),
    ipv4s: [...new Set([...endpoint.ipv4s, ...names.ipv4s])].sort(),
  }
}

const isDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9'

/**
 * Whether any env value carries one of `ipv4s` as a distinct address (not a prefix / suffix of a longer dotted
 * number: `172.18.0.2` matches `@172.18.0.2:5432` but not `172.18.0.20`).
 */
export function envContainsLivePgIp(
  env: Readonly<Record<string, string>>,
  ipv4s: readonly string[],
): boolean {
  return Object.values(env).some(value =>
    ipv4s.some(ip => {
      for (let at = value.indexOf(ip); at >= 0; at = value.indexOf(ip, at + 1)) {
        const before = value[at - 1]
        const after = value[at + ip.length]
        const joinedBefore = isDigit(before) || (before === '.' && isDigit(value[at - 2]))
        const joinedAfter = isDigit(after) || (after === '.' && isDigit(value[at + ip.length + 1]))
        if (!joinedBefore && !joinedAfter) return true
      }
      return false
    }),
  )
}

// ===========================================================================
// Sidecar launch
// ===========================================================================

/** The hardened `docker run` argv of one proxy sidecar (role `relay`: `--log-driver none`). */
export function buildPgWireProxyRunArgs(input: {
  readonly runId: string
  readonly containerName: string
  readonly networkName: string
  readonly listenPort: number
  readonly upstreamHost: string
  readonly upstreamPort: number
  readonly dbMap: ReadonlyMap<string, string>
  readonly proxyImage: string
  readonly ownerLabels: Readonly<Record<string, string>>
}): string[] {
  const image = assertSafeLabImageReference(input.proxyImage, 'kovo pg wire proxy')
  const user = assertValidNonRootNumericUser(
    DEFAULT_UNPRIVILEGED_LAB_USER,
    'kovo pg wire proxy user',
  )
  if (!isRfc1918Ipv4(input.upstreamHost))
    throw new Error(`pg wire proxy: upstream ${input.upstreamHost} is not a private bridge IPv4`)
  const config = {
    listenPort: input.listenPort,
    upstreamHost: input.upstreamHost,
    upstreamPort: input.upstreamPort,
    dbMap: pgForkDbRecord(input.dbMap),
  }
  return [
    ...['run', '-d', '--pull=never', '--name', input.containerName, '--network', input.networkName],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', '--log-driver', 'none'],
    ...['--label', `${LAB_LABELS.lab}=1`, '--label', `${LAB_LABELS.run}=${input.runId}`],
    ...['--label', `${LAB_LABELS.role}=pg-wire-proxy`, ...labOwnerLabelArgs(input.ownerLabels)],
    ...['--', image, 'node', '-e', LAB_FORK_PG_WIRE_PROXY_SCRIPT, JSON.stringify(config)],
  ]
}

/** The sidecar's image: the lab proxy's own Node image (the script needs only `node`), or an operator override. */
export type PgWireProxyImage =
  | { readonly kind: 'lab_proxy_default' }
  | { readonly kind: 'override'; readonly image: string }

/** What the proxy sidecar needs from the run's supervisor: its write-ahead ledger, owner labels and reaper. */
export type PgWireProxySupervisor = Pick<
  ContainerSupervisor,
  'stateDir' | 'ownerPid' | 'ownerExtraLabels' | 'removeContainerOutcome'
>

/** A started proxy: its container and the fork's `--add-host` pins (every live alias -> the proxy's IPv4). */
export interface PgWireProxySidecar {
  readonly containerName: string
  readonly proxyIp: string
  readonly addHosts: readonly string[]
}

/** Remove a proxy sidecar and drop it from the run record (a container the engine kept stays named; throws). */
export async function stopPgWireProxySidecar(
  supervisor: PgWireProxySupervisor,
  runId: string,
  containerName: string,
): Promise<void> {
  const removed = await supervisor.removeContainerOutcome(undefined, runId, containerName)
  if (removed === 'retained')
    throw new Error(`pg wire proxy: container ${containerName} was not removed`)
  forgetAttachForkArtifact(supervisor, runId, { kind: 'container', name: containerName })
}

function imageOf(image: PgWireProxyImage): string {
  switch (image.kind) {
    case 'lab_proxy_default':
      return LAB_PROXY_IMAGE_DEFAULT
    case 'override':
      return image.image
    default:
      return assertNever(image)
  }
}

/**
 * Start one fork's proxy in front of the live server: name it write-ahead, run it, wait for it to listen on the
 * server's port, and read its own IPv4 on the fork's network. Any failure reaps the container before rethrowing.
 */
export async function startPgWireProxySidecar(
  docker: DockerRunner,
  supervisor: PgWireProxySupervisor,
  input: {
    readonly runId: string
    readonly forkContainerName: string
    readonly networkName: string
    readonly endpoint: PgServerEndpoint
    readonly dbMap: ReadonlyMap<string, string>
    readonly proxyImage: PgWireProxyImage
    readonly signal: AbortSignal
  },
): Promise<PgWireProxySidecar> {
  const suffix = createHash('sha256')
    .update(`${input.runId}:${input.forkContainerName}:${input.endpoint.upstreamHost}`)
    .digest('hex')
    .slice(0, 12)
  const containerName = `kovo-lab-pgwire-${suffix}`
  const { endpoint } = input
  const args = buildPgWireProxyRunArgs({
    runId: input.runId,
    containerName,
    networkName: input.networkName,
    listenPort: endpoint.port,
    upstreamHost: endpoint.upstreamHost,
    upstreamPort: endpoint.port,
    dbMap: input.dbMap,
    proxyImage: imageOf(input.proxyImage),
    ownerLabels: supervisor.ownerExtraLabels(),
  })
  writeAheadAttachFork(supervisor, input.runId, { kind: 'container', name: containerName })
  try {
    await docker(args, input.signal, 'relay')
    await waitForContainerPort(docker, containerName, endpoint.port, {
      kind: null,
      signal: input.signal,
    })
    const raw = await docker(
      [
        'inspect',
        '--format',
        '[{{json .State.Running}},{{json .NetworkSettings.Networks}}]',
        containerName,
      ],
      input.signal,
    )
    const [running, networks] = JSON.parse(raw.trim()) as unknown[]
    if (running !== true)
      throw new Error(`pg wire proxy: container ${containerName} is not running`)
    const proxyIp = endpointOn(
      parseNetworkEndpoints(networks),
      input.networkName,
      containerName,
    ).ipv4
    if (endpoint.ipv4s.includes(proxyIp))
      throw new Error(`pg wire proxy: proxy IPv4 ${proxyIp} is a live server address`)
    return {
      containerName,
      proxyIp,
      addHosts: endpoint.aliases.map(alias => `${alias}:${proxyIp}`),
    }
  } catch (err) {
    try {
      await stopPgWireProxySidecar(supervisor, input.runId, containerName)
    } catch (reapErr) {
      throw new AggregateError(
        [err, reapErr],
        `pg wire proxy: start and reap of ${containerName} failed`,
      )
    }
    throw err
  }
}
