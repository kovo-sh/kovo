/**
 * Layer 6B `kovo-db-tap`: an unprivileged TCP tee between the lab's target containers and one network database
 * service, turning the client's wire frames into host-sealed {@link DbWireWitness} records with zero app
 * instrumentation and zero container capabilities.
 *
 * Wire path: target container -> `<db alias>:<port>` (the tap now answers the DB service's network aliases) -> the
 * trusted tee script (`LAB_DB_TAP_SCRIPT`) -> the DB container by its container name. Every accepted connection also
 * opens one AF_UNIX stream to the host socket in the run's proxy handshake dir and writes a 6-byte preamble (the
 * kernel-observed peer IPv4 + port, so the peer cannot forge it) followed by `[dir u8][len u32be][bytes]` frames for
 * each direction, and an explicit end frame on a clean close. The tee only moves bytes: decoding happens on the host
 * (host owns wire codecs), from binary framing alone (message tags, length prefixes, RESP / BSON grammar), never from
 * keyword lists or regexes.
 *
 * Fail closed on evidence, never on the app: a host stream that dies mid-frame, a decode error, or a TLS / compressed
 * upgrade becomes an explicit `stream_truncated` / `decode_failed` / `opaque` witness and the decoder stops for that
 * connection (later bytes would be misframed), while the tee keeps forwarding the app's traffic untapped.
 *
 * Hardening mirrors the lab proxy: non-root `uid:gid`, `--cap-drop ALL`, `no-new-privileges`, `--read-only`,
 * `--log-driver none` (role `relay`), zero published ports, the run's `--internal` bridge, lab + run + role labels
 * plus the supervisor's owner labels (reaped with the run).
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { chmodSync } from 'node:fs'
import type { Socket } from 'node:net'
import { join } from 'node:path'
import { sealLabSensorEvent } from '../../boundary/transport/canary-broker-egress-capture.ts'
import type { LabSensorWatchedSecretHit } from '../../boundary/transport/canary-broker-egress-capture.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import type { HostOrderStamp } from '../../core/ports/kernel-host-ports.ts'
import type { WorkerPortabilityPlan } from '../sandbox/container-runtime-profile.ts'
import { relayHostArgs } from '../sandbox/worker-backend-portability.ts'
import { listenDisposableStream } from '../disposable-handles.ts'
import type { TapDrain } from './lab-tap-statement-log.ts'
import { labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import type { LabDatabaseKind } from './lab-proxy-container-args.ts'
import { createLabNetworkPeerAttestor } from './lab-proxy-egress-sink.ts'
import type { LabNetworkPeerAttestation } from './lab-proxy-egress-sink.ts'
import { waitForContainerPort } from './lab-proxy-relay.ts'
import {
  LAB_LABELS,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { ByteQueue, createDbWireDecoder, scrubDbWireCredentials } from './lab-db-wire-codecs.ts'
import type { DbTapProtocol, DbWireEvent, DbWireSealedEvent } from './lab-db-wire-codecs.ts'
import type { DbWireObservation } from './lab-db-wire-ast.ts'
import { processHostOrderClock } from './physical-sensor-envelope.ts'

/** The wire protocol a lab database speaks; `null` for an in-app store with no network wire (SQLite). */
function tapProtocolOf(kind: LabDatabaseKind): DbTapProtocol | null {
  switch (kind) {
    case 'postgres':
      return 'postgres'
    case 'mysql':
    case 'mariadb':
      return 'mysql'
    case 'mongo':
      return 'mongo'
    case 'redis':
      return 'redis'
    case 'sqlite':
      return null
    default:
      return assertNever(kind)
  }
}

// ===========================================================================
// Host witness stream
// ===========================================================================

/** One host-sealed DB wire witness: its stamp on the ONE process host order clock, the attested peer, the event. */
export interface DbWireWitness extends HostOrderStamp {
  readonly runId: string
  readonly service: string
  readonly tapContainer: string
  /** Per-tap connection ordinal (every event of one client connection shares it). */
  readonly connSeq: number
  /** Kernel-observed peer IPv4 written by the tee (`0.0.0.0` when the tee saw no IPv4 peer). */
  readonly peerIp: string
  readonly peer: LabNetworkPeerAttestation
  /**
   * The decoded event, redacted of every live served canary value and watched run secret, with every Postgres `Bind`
   * value and Redis credential replaced by its length + host-keyed digest (host custody).
   */
  readonly event: DbWireSealedEvent
  /** Watched run secrets whose exact bytes occur in the event's decoded text (pre-redaction provenance tags). */
  readonly watchedSecrets: readonly LabSensorWatchedSecretHit[]
}

/** Per-process key of the witness digests: equal bound values compare equal in one host, never brute-forced offline. */
const TAP_DIGEST_KEY = randomBytes(32)
const tapDigest = (bytes: Buffer): string =>
  createHmac('sha256', TAP_DIGEST_KEY).update(bytes).digest('hex')

const TAP_PREAMBLE_BYTES = 6
const TAP_FRAME_HEADER_BYTES = 5
/** Frame direction codes written by `LAB_DB_TAP_SCRIPT`. */
const TAP_DIR_CLIENT = 0
const TAP_DIR_SERVER = 1
const TAP_DIR_END = 2

/**
 * Trusted tee script run by the tap container (argv only from the builder): listen on the DB port, dial the DB
 * container per connection, and mirror both directions as framed bytes onto a host AF_UNIX stream. Each chunk is
 * forwarded only once its frame was handed to the host stream (the write callback), so a statement sits on the host
 * socket before the DB can execute it: the host's drain fence ({@link LabDbTap.drained}) then sees every statement a
 * finished app response caused. The source pauses until its chunk is framed and forwarded; a dead host stream only
 * stops the mirroring (pending chunks forward at once). The host's `docker exec` readiness probe is a loopback peer
 * like any other: its witnesses carry a rejected attestation.
 */
export const LAB_DB_TAP_SCRIPT = [
  "const net=require('net')",
  'const [listenPort,upHost,upPort,sock]=process.argv.slice(1)',
  'net.createServer(client=>{',
  '  const upstream=net.connect(Number(upPort),upHost)',
  '  const tap=net.connect({path:sock})',
  '  let tapOk=true',
  "  const quad=String(client.remoteAddress||'').replace(/^::ffff:/,'').split('.').map(Number)",
  '  const pre=Buffer.alloc(6)',
  '  if(quad.length===4&&quad.every(n=>Number.isInteger(n)&&n>=0&&n<256))quad.forEach((n,i)=>pre[i]=n)',
  '  pre.writeUInt16BE(client.remotePort||0,4)',
  '  tap.write(pre)',
  '  const pending=new Set()',
  '  const dead=()=>{if(tapOk){tapOk=false;for(const go of [...pending])go()}}',
  "  tap.on('error',dead);tap.on('close',dead)",
  '  const frame=(dir,b,cb)=>{const h=Buffer.alloc(5);h[0]=dir;h.writeUInt32BE(b.length,1);tap.write(h);tap.write(b,cb)}',
  "  const tee=(src,dst,dir)=>src.on('data',b=>{src.pause();let sent=false",
  "    const go=()=>{if(sent)return;sent=true;pending.delete(go);if(dst.write(b))src.resume();else dst.once('drain',()=>src.resume())}",
  '    if(!tapOk)return go()',
  '    pending.add(go);frame(dir,b,go)})',
  `  tee(client,upstream,${TAP_DIR_CLIENT});tee(upstream,client,${TAP_DIR_SERVER})`,
  '  let clean=false,closed=0',
  '  const kill=()=>{client.destroy();upstream.destroy()}',
  "  client.on('end',()=>{clean=true;upstream.end()});upstream.on('end',()=>{clean=true;client.end()})",
  "  for(const s of [client,upstream]){s.on('error',()=>{clean=false;kill()});s.on('close',()=>{",
  `    if(++closed===2){if(tapOk&&clean)frame(${TAP_DIR_END},Buffer.alloc(0));tap.end()}})}`,
  "}).listen(Number(listenPort),'0.0.0.0')",
].join('\n')

interface DbTapHostInput {
  readonly runId: string
  readonly networkName: string
  readonly service: string
  readonly tapContainer: string
  readonly protocol: DbTapProtocol
  readonly socketPath: string
  readonly docker: DockerRunner
  readonly onWitness: (witness: DbWireWitness) => void
  readonly onObservation: (observation: DbWireObservation) => void
}

/** One tapped connection, in exactly one phase: events are sealed only while `reading`, where the peer is known. */
type TapConnection =
  /** Waiting for the preamble and the peer's attestation; `hostGone`: the host stream ended meanwhile. */
  | { readonly phase: 'identifying'; readonly hostGone: boolean }
  | { readonly phase: 'reading'; readonly peer: LabNetworkPeerAttestation; readonly peerIp: string }
  | { readonly phase: 'ended' }
type ReadingTap = Extract<TapConnection, { phase: 'reading' }>

/** Bind the host end of one tap: attest each connection's peer, demux its frames, seal every decoded event. */
/** The host end of one tap: its drain fence and its one teardown. */
interface DbTapHost {
  drained(signal: AbortSignal): Promise<TapDrain>
  close(): Promise<void>
}

async function startDbTapHost(input: DbTapHostInput): Promise<DbTapHost> {
  const scope = new RunScope()
  /** Connections holding bytes the host has not decoded yet (an unattested peer, a partial frame). */
  const busy = new Set<number>()
  /** Bumped on every host stream event: a fence turn that saw none read every byte already on the sockets. */
  let activity = 0
  const wakers = new Set<() => void>()
  const touch = (conn: number, holding: boolean): void => {
    activity += 1
    if (holding) busy.add(conn)
    else busy.delete(conn)
    for (const wake of [...wakers]) wake()
  }
  const attestor = createLabNetworkPeerAttestor(input.docker, {
    runId: input.runId,
    networks: { kind: 'fixed', networks: [input.networkName] },
  })
  scope.defer(() => attestor.clear())
  let connSeq = 0
  const handle = (socket: Socket): void => {
    const conn = (connSeq += 1)
    const decoder = createDbWireDecoder(input.protocol)
    const queue = new ByteQueue()
    let state: TapConnection = { phase: 'identifying', hostGone: false }
    const seal = ({ peer, peerIp }: ReadingTap, events: readonly DbWireEvent[]) => {
      for (const raw of events) {
        const { event, watchedSecrets } = sealLabSensorEvent(input.runId, raw)
        input.onWitness({
          runId: input.runId,
          service: input.service,
          tapContainer: input.tapContainer,
          ...processHostOrderClock().stamp(),
          connSeq: conn,
          peerIp,
          peer,
          // Watched-secret tags read the decoded bytes above; the persisted event never carries a credential.
          event: scrubDbWireCredentials(event, tapDigest),
          watchedSecrets,
        })
        const connectionId = `${input.tapContainer}#${conn}`
        input.onObservation({ event: raw, connectionId, peer })
      }
    }
    const drain = (reading: ReadingTap) => {
      while (state === reading && queue.length >= TAP_FRAME_HEADER_BYTES) {
        const head = queue.peek()
        const dir = head.readUInt8(0)
        const len = head.readUInt32BE(1)
        if (queue.length < TAP_FRAME_HEADER_BYTES + len) return
        const body = Buffer.from(
          queue.take(TAP_FRAME_HEADER_BYTES + len).subarray(TAP_FRAME_HEADER_BYTES),
        )
        if (dir === TAP_DIR_END) {
          state = { phase: 'ended' }
          seal(reading, decoder.end(true))
        } else if (dir === TAP_DIR_CLIENT || dir === TAP_DIR_SERVER) {
          seal(reading, decoder.push(dir === TAP_DIR_CLIENT ? 'client' : 'server', body))
        } else {
          state = { phase: 'ended' }
          seal(reading, [
            {
              protocol: input.protocol,
              kind: 'decode_failed',
              detail: `tap frame direction ${dir}`,
            },
          ])
          socket.destroy()
        }
      }
    }
    /** The host stream is over: what was read is final now, or as soon as the peer is known. */
    const hostGone = () => {
      switch (state.phase) {
        case 'identifying':
          state = { phase: 'identifying', hostGone: true }
          return
        case 'reading': {
          const reading = state
          state = { phase: 'ended' }
          return seal(reading, decoder.end(false))
        }
        case 'ended':
          return
        default:
          return assertNever(state)
      }
    }
    const settled = () =>
      touch(conn, state.phase !== 'ended' && !socket.destroyed && queue.length > 0)
    // A failed host stream lost whatever the tee had left to mirror: sealed as `stream_truncated`, never a silent stop.
    socket.on('error', () => {
      socket.destroy()
      hostGone()
      settled()
    })
    socket.on('close', settled)
    socket.on('data', (chunk: Buffer) => {
      queue.push(chunk)
      if (state.phase === 'reading') drain(state)
      if (state.phase !== 'identifying') return settled()
      touch(conn, true)
      if (queue.length < TAP_PREAMBLE_BYTES || socket.isPaused()) return
      const pre = queue.take(TAP_PREAMBLE_BYTES)
      const peerIp = `${pre[0]}.${pre[1]}.${pre[2]}.${pre[3]}`
      socket.pause()
      void attestor
        .attest(peerIp)
        .then(peer => {
          const over = state.phase === 'identifying' && state.hostGone
          const reading: ReadingTap = { phase: 'reading', peer, peerIp }
          state = reading
          drain(reading)
          if (over) hostGone()
          settled()
          socket.resume()
        })
        .catch((err: unknown) => {
          // `attest` answers every failure as `rejected`, so the witness sink itself threw: it takes no further seal.
          state = { phase: 'ended' }
          socket.destroy(err instanceof Error ? err : new Error(String(err)))
        })
    })
    socket.on('end', () => {
      hostGone()
      settled()
    })
  }
  await listenDisposableStream(scope, handle, { socketPath: input.socketPath })
  // The 0700 proxy handshake dir already confines the inode: 0666 lets the tap's foreign uid dial it.
  chmodSync(input.socketPath, 0o666)
  /**
   * Fence: a `setImmediate` turn polls every readable socket without blocking, so a turn with no stream event and no
   * busy connection decoded every frame the tee had handed the host before the call. A held connection (attestation
   * in flight, a partial frame) is waited on; an aborted wait reads `undrained`.
   */
  const drained = async (signal: AbortSignal): Promise<TapDrain> => {
    for (;;) {
      if (signal.aborted) return { kind: 'undrained', cause: 'db_tap_drain_aborted' }
      const seen = activity
      await new Promise<void>(resolve => setImmediate(resolve))
      if (activity !== seen) continue
      if (busy.size === 0) return { kind: 'drained' }
      await new Promise<void>(resolve => {
        const done = () => {
          wakers.delete(done)
          signal.removeEventListener('abort', done)
          resolve()
        }
        wakers.add(done)
        signal.addEventListener('abort', done, { once: true })
      })
    }
  }
  return { drained, close: () => scope.dispose() }
}

// ===========================================================================
// Sidecar launch
// ===========================================================================

/** In-container mount of the run's proxy handshake dir (where the host tap sockets live). */
const TAP_SENSOR_MOUNT = '/kovo-proxy'

/** Pure builder for the tap container argv (role `relay`). */
export function buildLabDbTapRunArgs(input: {
  containerName: string
  runId: string
  networkName: string
  aliases: readonly string[]
  sensorDir: string
  socketFile: string
  port: number
  upstreamContainer: string
  image: string
  user: string
  portability: WorkerPortabilityPlan
  ownerLabels: Readonly<Record<string, string>>
}): string[] {
  const user = assertValidNonRootNumericUser(input.user, 'kovo-db-tap user')
  if (!SAFE_SERVICE_NAME.test(input.upstreamContainer))
    throw new Error(`kovo-db-tap upstream "${input.upstreamContainer}" rejected.`)
  return [
    ...['run', '-d', '--pull=never', '--name', input.containerName, '--network', input.networkName],
    ...input.aliases.flatMap(alias => ['--network-alias', alias]),
    ...relayHostArgs(input.portability, {
      user,
      bind: `type=bind,source=${input.sensorDir},target=${TAP_SENSOR_MOUNT},readonly`,
      access: 'owner_only',
    }),
    ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', '--log-driver', 'none', '--tmpfs', '/tmp:rw,nosuid,nodev,size=16m'],
    ...['--memory', '128m', '--memory-swap', '128m', '--cpus', '0.5', '--pids-limit', '64'],
    ...['--label', `${LAB_LABELS.lab}=1`, '--label', `${LAB_LABELS.run}=${input.runId}`],
    ...['--label', `${LAB_LABELS.role}=db-tap`, ...labOwnerLabelArgs(input.ownerLabels)],
    ...['--', input.image, 'node', '-e', LAB_DB_TAP_SCRIPT],
    ...[String(input.port), input.upstreamContainer, String(input.port)],
    `${TAP_SENSOR_MOUNT}/${input.socketFile}`,
  ]
}

/** A started tap: its container (reaped with the run's labels), its drain fence, and the host stream's one teardown. */
export interface LabDbTap {
  readonly containerName: string
  /** Resolves once every frame the tee handed the host stream before the call is decoded (`TapDrainFence`). */
  drained(signal: AbortSignal): Promise<TapDrain>
  close(): Promise<void>
}

/** What a DB service launch hands the tap: `untapped` for stores with no network wire. */
export type LabDbTapPlan =
  | { readonly kind: 'tapped'; readonly protocol: DbTapProtocol }
  | {
      readonly kind: 'untapped'
      readonly reason:
        | 'primary_service'
        | 'not_a_database'
        | 'no_network_wire'
        | 'sensors_not_armed'
    }

/** Whether a launched service is tapped: every non-primary network database is; the primary app never is. */
export function planLabDbTap(input: {
  kind: LabDatabaseKind | null
  isPrimary: boolean
}): LabDbTapPlan {
  if (input.isPrimary) return { kind: 'untapped', reason: 'primary_service' }
  if (input.kind === null) return { kind: 'untapped', reason: 'not_a_database' }
  const protocol = tapProtocolOf(input.kind)
  return protocol === null
    ? { kind: 'untapped', reason: 'no_network_wire' }
    : { kind: 'tapped', protocol }
}

/**
 * Start the tap in front of one already-running DB container: bind the host stream, run the tee under the DB
 * service's network aliases, and wait until it listens. Every decoded event is reported through `emit` as a
 * `lab.db_tap.witness` run event and, unredacted and in host memory only, through `onObservation`. A failure closes the host stream before rethrowing (the caller reaps the container).
 */
export async function startLabDbTap(
  docker: DockerRunner,
  input: {
    readonly runId: string
    readonly networkName: string
    readonly service: string
    readonly aliases: readonly string[]
    readonly protocol: DbTapProtocol
    readonly port: number
    readonly upstreamContainer: string
    readonly sensorDir: string
    readonly image: string
    readonly user: string
    readonly portability: WorkerPortabilityPlan
    readonly ownerLabels: Readonly<Record<string, string>>
    readonly signal: AbortSignal | undefined
    readonly onContainerNamed: (containerName: string) => void
    readonly emit: (kind: string, message: string, detail: Record<string, unknown>) => void
    readonly onObservation: (observation: DbWireObservation) => void
  },
): Promise<LabDbTap> {
  const image = assertSafeLabImageReference(input.image, 'kovo-db-tap')
  const suffix = createHash('sha256')
    .update(`${input.runId}:${input.upstreamContainer}`)
    .digest('hex')
    .slice(0, 12)
  const containerName = `kovo-lab-dbtap-${suffix}`
  // As short as `proxy.sock`: the proxy handshake dir may sit under a long `TMPDIR` (`sun_path` is 108 bytes).
  const socketFile = `t${suffix.slice(0, 4)}.sock`
  const host = await startDbTapHost({
    runId: input.runId,
    networkName: input.networkName,
    service: input.service,
    tapContainer: containerName,
    protocol: input.protocol,
    socketPath: join(input.sensorDir, socketFile),
    docker,
    onWitness: witness =>
      input.emit('lab.db_tap.witness', `${input.protocol} wire event on ${input.service}`, {
        ...witness,
      }),
    onObservation: input.onObservation,
  })
  try {
    const args = buildLabDbTapRunArgs({ ...input, containerName, socketFile, image })
    input.onContainerNamed(containerName)
    await docker(args, input.signal, 'relay')
    await waitForContainerPort(docker, containerName, input.port, {
      kind: null,
      signal: input.signal,
    })
  } catch (err) {
    await host.close()
    throw err
  }
  input.emit('lab.db_tap.bound', `kovo-db-tap in front of ${input.service}`, {
    service: input.service,
    protocol: input.protocol,
    tapContainer: containerName,
    upstreamContainer: input.upstreamContainer,
  })
  return { containerName, drained: signal => host.drained(signal), close: () => host.close() }
}

function assertNever(value: never): never {
  throw new Error(`kovo-db-tap: unhandled ${JSON.stringify(value)}`)
}
