/**
 * Layer 6C `kovo-net-sinkhole`: an unprivileged split-horizon DNS + L4/L7 sinkhole on the run's `--internal` lab
 * bridge. Every lab service container runs with `--dns <sinkhole ip>` (SANDBOX-RULE admits only a lab-bridge pool
 * address, `sandbox-rule-dns.ts`), so Docker's embedded resolver still answers peer container names while every other
 * name is forwarded here and answered with the sinkhole's own bridge address; whatever the target then dials (TLS,
 * HTTP, SMTP, raw TCP) lands on the sinkhole too. Zero real egress: the bridge stays `--internal`.
 *
 * The sidecar only moves bytes (`LAB_NET_SINKHOLE_SCRIPT`): each UDP datagram / TCP connection opens one AF_UNIX
 * stream to the host socket in the run's proxy handshake dir, prefixed by a 9-byte preamble (transport, the
 * kernel-observed peer IPv4 + port, the local port) the peer cannot forge. The host decodes (RFC 1035 DNS, TLS
 * ClientHello SNI, HTTP request head, SMTP command lines; `lab-net-sinkhole-codecs.ts`), answers, attests the peer to
 * one container of this run (`createLabPeerAttestor`: one cached, single-flight peer map per sinkhole; a snapshot-fork clone's own socket names it) and seals one {@link NetSinkholeWitness} per observation, before
 * any redaction, tagged with the watched run secrets whose exact bytes it carries. A DNS query of an attested peer is
 * also bridged to the canary broker that minted the token in its name (`canary-broker-lab-dns.ts`).
 *
 * Hardening mirrors the lab proxy: non-root `uid:gid`, `--cap-drop ALL`, `no-new-privileges`, `--read-only`,
 * `--log-driver none` (role `relay`), zero published ports, a pinned `--ip` inside the run's own bridge block, lab +
 * run + role labels plus the supervisor's owner labels (reaped with the run).
 */
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync } from 'node:fs'
import { maxHeaderSize } from 'node:http'
import type { Socket } from 'node:net'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { dnsQnameForms } from '../../boundary/transport/canary-broker-dns.ts'
import { bridgeLabDnsQuery } from '../../boundary/transport/canary-broker-lab-dns.ts'
import type { AttestedLabDnsQuery } from '../../boundary/transport/canary-broker-lab-dns.ts'
import { sealLabSensorEvent } from '../../boundary/transport/canary-broker-egress-capture.ts'
import type { LabSensorWatchedSecretHit } from '../../boundary/transport/canary-broker-egress-capture.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import type { HostOrderStamp } from '../../core/ports/kernel-host-ports.ts'
import { listenDisposableStream } from '../disposable-handles.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { WorkerPortabilityPlan } from '../sandbox/container-runtime-profile.ts'
import { relayHostArgs } from '../sandbox/worker-backend-portability.ts'
import {
  SMTP_MAX_COMMAND_LINE_OCTETS,
  SmtpDataBody,
  decodeDnsQuery,
  encodeDnsErrorResponse,
  encodeDnsSinkholeResponse,
  opensTlsHandshake,
  parseHttpRequestHead,
  parseSmtpCommand,
  parseTlsClientHelloSni,
  smtpReplyFor,
} from './lab-net-sinkhole-codecs.ts'
import type { DnsSinkholeAnswer } from './lab-net-sinkhole-codecs.ts'
import { writePaced } from './lab-paced-socket.ts'
import { labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import { createLabPeerAttestor } from './lab-proxy-egress-sink.ts'
import type {
  LabNetworkPeerAttestation,
  LabPeerAttributionSource,
  VmCloneListener,
} from './lab-proxy-egress-sink.ts'
import {
  LAB_LABELS,
  SINKHOLE_SOCKET_FILE,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { processHostOrderClock } from './physical-sensor-envelope.ts'
import { parseLabBridgeIpv4 } from './sandbox-rule-dns.ts'
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'

/** One sinkhole observation, decoded on the host from the peer's own bytes. */
export type NetSinkholeEvent =
  | {
      readonly kind: 'dns_query'
      readonly transport: 'udp' | 'tcp'
      readonly qname: string
      readonly qtype: number
      readonly qclass: number
      readonly answer: DnsSinkholeAnswer
    }
  | {
      readonly kind: 'dns_refused'
      readonly transport: 'udp' | 'tcp'
      readonly rcode: number
      readonly detail: string
    }
  | { readonly kind: 'tls_client_hello'; readonly sni: string | null }
  | {
      readonly kind: 'http_request'
      readonly method: string
      readonly target: string
      readonly host: string | null
    }
  | { readonly kind: 'smtp_command'; readonly verb: string; readonly argument: string }
  | {
      readonly kind: 'smtp_data'
      readonly bytes: number
      readonly sha256: string
      readonly text: string
    }
  /** Client-first bytes that are neither TLS nor HTTP: the head (up to `maxHeaderSize`) and whether it was cut. */
  | { readonly kind: 'tcp_payload'; readonly headBase64: string; readonly truncated: boolean }
  | { readonly kind: 'tcp_connect_only' }
  | { readonly kind: 'decode_failed'; readonly detail: string }

/** One host-sealed sinkhole witness, stamped on the ONE process host order clock. */
export interface NetSinkholeWitness extends HostOrderStamp {
  readonly runId: string
  readonly sinkholeIp: LabBridgeIpv4
  readonly peerIp: string
  readonly peerPort: number
  readonly localPort: number
  readonly peer: LabNetworkPeerAttestation
  /** The observation, redacted of every live served canary value and watched run secret (host custody). */
  readonly event: NetSinkholeEvent
  /** Watched run secrets whose exact bytes occur in the observation's text (pre-redaction provenance tags). */
  readonly watchedSecrets: readonly LabSensorWatchedSecretHit[]
}

/** How the host speaks on each sinkhole TCP port (UDP 53 is always DNS). */
type SinkholeL7 = 'dns' | 'smtp' | 'client_first'

/**
 * TCP ports the sinkhole listens on (IANA assignments): DNS over TCP, SMTP submission (server speaks first), and the
 * client-first web / implicit-TLS ports where the host classifies by the first bytes (TLS record vs HTTP vs raw).
 */
const SINKHOLE_TCP_PORTS: ReadonlyMap<number, SinkholeL7> = new Map([
  [53, 'dns'],
  [25, 'smtp'],
  [587, 'smtp'],
  [80, 'client_first'],
  [443, 'client_first'],
  [465, 'client_first'],
  [8080, 'client_first'],
  [8443, 'client_first'],
])

const PREAMBLE_BYTES = 9
const TRANSPORT_UDP = 1
const TRANSPORT_TCP = 2
// kovo-cap: physical: AF_UNIX `sun_path` minus its trailing NUL (108 bytes on Linux, 104 on macOS).
const SUN_PATH_MAX_BYTES = process.platform === 'darwin' ? 103 : 107
const SINKHOLE_SENSOR_MOUNT = '/kovo-proxy'

/**
 * Trusted pipe script (argv only from the builder): UDP 53 datagrams are relayed one per AF_UNIX stream with RFC 1035
 * §4.2.2 two-byte length framing (the first framed reply goes back to the client), and every listed TCP port is
 * spliced byte-for-byte to a fresh AF_UNIX stream. Each stream starts with the 9-byte preamble.
 */
export const LAB_NET_SINKHOLE_SCRIPT = [
  "const net=require('net'),dgram=require('dgram')",
  'const [sock,table]=process.argv.slice(1)',
  'const pre=(kind,addr,port,local)=>{const b=Buffer.alloc(9);b[0]=kind',
  "  const q=String(addr||'').replace(/^::ffff:/,'').split('.').map(Number)",
  '  if(q.length===4&&q.every(n=>Number.isInteger(n)&&n>=0&&n<256))q.forEach((n,i)=>b[1+i]=n)',
  '  b.writeUInt16BE(port||0,5);b.writeUInt16BE(local,7);return b}',
  "const udp=dgram.createSocket('udp4')",
  "udp.on('message',(msg,r)=>{const up=net.connect({path:sock});const len=Buffer.alloc(2);len.writeUInt16BE(msg.length)",
  `  up.write(Buffer.concat([pre(${TRANSPORT_UDP},r.address,r.port,53),len,msg]));let acc=Buffer.alloc(0)`,
  "  up.on('data',d=>{acc=Buffer.concat([acc,d]);if(acc.length>=2&&acc.length>=2+acc.readUInt16BE(0)){",
  '    udp.send(acc.subarray(2,2+acc.readUInt16BE(0)),r.port,r.address);up.end()}})',
  "  up.on('error',()=>up.destroy())})",
  "udp.bind(53,'0.0.0.0')",
  'for(const port of JSON.parse(table))net.createServer(c=>{const up=net.connect({path:sock})',
  `  up.write(pre(${TRANSPORT_TCP},c.remoteAddress,c.remotePort,port));c.pipe(up);up.pipe(c)`,
  "  const kill=()=>{c.destroy();up.destroy()};c.on('error',kill);up.on('error',kill)",
  "  c.on('close',()=>up.destroy());up.on('close',()=>c.end())",
  "}).listen(port,'0.0.0.0')",
].join('\n')

/**
 * The sinkhole's pinned address: the highest host address of the run's bridge block (Docker IPAM hands addresses out
 * from the bottom, and the pin is claimed before any service container starts).
 */
export function labNetSinkholeIp(subnet: string): LabBridgeIpv4 {
  const [base = '', prefixText = ''] = subnet.split('/')
  const prefix = Number(prefixText)
  const octets = base.split('.').map(Number)
  if (octets.length !== 4 || !Number.isInteger(prefix) || prefix < 1 || prefix > 30)
    throw new Error(`kovo-net-sinkhole: lab bridge subnet "${subnet}" is not an IPv4 CIDR block.`)
  const address = octets.reduce((acc, octet) => acc * 256 + octet, 0) + 2 ** (32 - prefix) - 2
  const text = [24, 16, 8, 0].map(shift => Math.floor(address / 2 ** shift) % 256).join('.')
  const parsed = parseLabBridgeIpv4(text)
  if (parsed.kind === 'rejected') throw new Error(`kovo-net-sinkhole: ${parsed.reason}`)
  return parsed.ip
}

interface SinkholeConn {
  readonly socket: Socket
  readonly transport: 'udp' | 'tcp'
  readonly localPort: number
  readonly record: (event: NetSinkholeEvent) => void
}

/** DNS over the length-framed stream (UDP relays and TCP 53 alike): answer each query, record each witness. */
function serveDns(conn: SinkholeConn, sinkholeIp: LabBridgeIpv4, initial: Buffer): void {
  let buf = initial
  let closed = false
  const pump = (): void => {
    while (!closed && buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
      const msg = buf.subarray(2, 2 + buf.readUInt16BE(0))
      buf = buf.subarray(2 + msg.length)
      const decoded = decodeDnsQuery(msg)
      let reply: Buffer | null
      if (decoded.kind === 'query') {
        const { query } = decoded
        const response = encodeDnsSinkholeResponse(query, sinkholeIp)
        conn.record({
          kind: 'dns_query',
          transport: conn.transport,
          qname: query.qname,
          qtype: query.qtype,
          qclass: query.qclass,
          answer: response.answer,
        })
        reply = response.bytes
      } else {
        conn.record({
          kind: 'dns_refused',
          transport: conn.transport,
          rcode: decoded.rcode,
          detail: decoded.detail,
        })
        reply = encodeDnsErrorResponse(decoded.id, decoded.rcode)
      }
      if (reply === null) {
        closed = true
        return void conn.socket.destroy()
      }
      const len = Buffer.alloc(2)
      len.writeUInt16BE(reply.length)
      writePaced(conn.socket, Buffer.concat([len, reply]))
    }
  }
  conn.socket.on('data', (chunk: Buffer) => {
    if (closed) return
    buf = Buffer.concat([buf, chunk])
    pump()
  })
  pump()
}

/** One mail session. `unread`: bytes received and not yet consumed (at rest: a cut command line, never body bytes). */
type SmtpSession =
  | { readonly phase: 'command'; readonly unread: Buffer }
  | { readonly phase: 'data'; readonly unread: Buffer; readonly body: SmtpDataBody }
  | { readonly phase: 'over' }

/**
 * SMTP (server speaks first): one witness per command line and per DATA body, answered per RFC 5321. A DATA body is
 * bounded by the registered {@link CAPTURED_WIRE_VAULT_MAX_BYTES} ceiling (`552`, an explicit `decode_failed` witness,
 * and the session ends), replies are backpressured ({@link writePaced}), and nothing is buffered once the session ends.
 */
function serveSmtp(conn: SinkholeConn, initial: Buffer): void {
  let session: SmtpSession = { phase: 'command', unread: initial }
  const close = (reply: string): void => {
    session = { phase: 'over' }
    conn.socket.end(reply)
  }
  const pump = (): void => {
    for (;;) {
      switch (session.phase) {
        case 'over':
          return
        case 'data': {
          const { body, unread } = session
          if (unread.length === 0) return
          const step = body.push(unread)
          session = { phase: 'data', unread: Buffer.alloc(0), body }
          if (step.kind === 'more') return
          if (step.kind === 'overflow') {
            conn.record({
              kind: 'decode_failed',
              detail: `SMTP DATA body over ${CAPTURED_WIRE_VAULT_MAX_BYTES} bytes (${step.bytes} read)`,
            })
            return close('552 5.3.4 Message size exceeds fixed maximum message size\r\n')
          }
          const { data, rest } = step
          conn.record({
            kind: 'smtp_data',
            bytes: data.length,
            sha256: createHash('sha256').update(data).digest('hex'),
            text: data.toString('utf8'),
          })
          session = { phase: 'command', unread: rest }
          writePaced(conn.socket, '250 OK\r\n')
          break
        }
        case 'command': {
          const { unread } = session
          const lf = unread.indexOf('\r\n')
          if (lf < 0) {
            if (unread.length < SMTP_MAX_COMMAND_LINE_OCTETS) return
            conn.record({
              kind: 'decode_failed',
              detail: `SMTP command line over ${SMTP_MAX_COMMAND_LINE_OCTETS} octets`,
            })
            return close('500 Line too long\r\n')
          }
          const command = parseSmtpCommand(unread.toString('utf8', 0, lf))
          const rest = unread.subarray(lf + 2)
          session = { phase: 'command', unread: rest }
          conn.record({ kind: 'smtp_command', ...command })
          const { reply, next } = smtpReplyFor(command)
          if (next === 'quit') return close(reply)
          writePaced(conn.socket, reply)
          if (next === 'data')
            session = {
              phase: 'data',
              unread: rest,
              body: new SmtpDataBody(CAPTURED_WIRE_VAULT_MAX_BYTES),
            }
          break
        }
        default:
          return assertNever(session)
      }
    }
  }
  writePaced(conn.socket, '220 kovo-sinkhole ESMTP\r\n')
  conn.socket.on('data', (chunk: Buffer) => {
    if (session.phase === 'over') return
    const { unread } = session
    session = { ...session, unread: unread.length === 0 ? chunk : Buffer.concat([unread, chunk]) }
    pump()
  })
  pump()
}

/**
 * Client-first ports: classify by the first bytes (TLS record, HTTP request head, else raw TCP payload). Every wait is
 * bounded by Node's HTTP header ceiling (`http.maxHeaderSize`): an HTTP head, a raw head, and a TLS ClientHello still
 * incomplete past it are decided at once, and nothing more is buffered after the observation is recorded.
 */
function serveClientFirst(conn: SinkholeConn, initial: Buffer): void {
  let buf = initial
  let done = false
  const finish = (event: NetSinkholeEvent, reply: string | null): void => {
    done = true
    buf = Buffer.alloc(0)
    conn.record(event)
    if (reply === null) conn.socket.destroy()
    else conn.socket.end(reply)
  }
  const raw = (): void => {
    const truncated = buf.length > maxHeaderSize
    const head = truncated ? buf.subarray(0, maxHeaderSize) : buf
    finish({ kind: 'tcp_payload', headBase64: head.toString('base64'), truncated }, null)
  }
  const classify = (): void => {
    if (done || buf.length === 0) return
    if (opensTlsHandshake(buf[0] ?? 0)) {
      const hello = parseTlsClientHelloSni(buf)
      if (hello.kind === 'client_hello') finish({ kind: 'tls_client_hello', sni: hello.sni }, null)
      else if (hello.kind === 'malformed')
        finish({ kind: 'decode_failed', detail: `TLS: ${hello.detail}` }, null)
      else if (buf.length > maxHeaderSize)
        finish(
          {
            kind: 'decode_failed',
            detail: `TLS: ClientHello incomplete after ${buf.length} bytes`,
          },
          null,
        )
      return
    }
    const head = parseHttpRequestHead(buf, maxHeaderSize)
    if (head.kind === 'request') {
      const { method, target, host } = head
      finish(
        { kind: 'http_request', method, target, host },
        'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n',
      )
    } else if (head.kind === 'not_http') raw()
  }
  conn.socket.on('data', (chunk: Buffer) => {
    if (done) return
    buf = Buffer.concat([buf, chunk])
    classify()
  })
  conn.socket.on('end', () => {
    if (done) return
    if (buf.length === 0) finish({ kind: 'tcp_connect_only' }, null)
    else raw()
  })
  classify()
}

/** Bind the sinkhole's host stream: attest each stream's peer, then serve and seal it by transport and port. */
async function startNetSinkholeHost(input: {
  readonly attribution: LabPeerAttributionSource
  readonly sinkholeIp: LabBridgeIpv4
  readonly socketPath: string
  readonly onWitness: (witness: NetSinkholeWitness) => void
  /** Every DNS query of an attested peer, as spelled on the wire (pre-redaction; host memory only). */
  readonly onAttestedDnsQuery: (query: AttestedLabDnsQuery) => void
}): Promise<{ close(): Promise<void> }> {
  const socketBytes = Buffer.byteLength(input.socketPath)
  if (socketBytes > SUN_PATH_MAX_BYTES) {
    throw new Error(
      `kovo-net-sinkhole socket path ${input.socketPath} is ${socketBytes} bytes; AF_UNIX sun_path allows ` +
        `${SUN_PATH_MAX_BYTES}. Use a shorter sensor dir (createLabProxyDir keeps it within budget).`,
    )
  }
  const scope = new RunScope()
  const { runId } = input.attribution
  const attestor = createLabPeerAttestor(input.attribution)
  scope.defer(() => attestor.clear())
  const accept = (socket: Socket, preamble: Buffer, rest: Buffer): void => {
    const transport =
      preamble[0] === TRANSPORT_UDP ? 'udp' : preamble[0] === TRANSPORT_TCP ? 'tcp' : null
    const peerIp = `${preamble[1]}.${preamble[2]}.${preamble[3]}.${preamble[4]}`
    const peerPort = preamble.readUInt16BE(5)
    const localPort = preamble.readUInt16BE(7)
    const l7: SinkholeL7 | undefined =
      transport === 'udp' ? 'dns' : SINKHOLE_TCP_PORTS.get(localPort)
    socket.pause()
    void attestor
      .attest(peerIp)
      .then(peer => {
        const connId = randomUUID()
        const record = (raw: NetSinkholeEvent): void => {
          if (raw.kind === 'dns_query' && peer.kind === 'attested')
            input.onAttestedDnsQuery({
              ...dnsQnameForms(raw.qname),
              peer: { runId, containerId: peer.containerId, connId },
              ...{ peerIp, qtype: raw.qtype },
            })
          const { event, watchedSecrets } = sealLabSensorEvent(runId, raw)
          input.onWitness({
            runId,
            sinkholeIp: input.sinkholeIp,
            ...processHostOrderClock().stamp(),
            peerIp,
            peerPort,
            localPort,
            peer,
            event,
            watchedSecrets,
          })
        }
        if (transport === null || l7 === undefined) {
          record({
            kind: 'decode_failed',
            detail: `sinkhole preamble transport ${preamble[0]} port ${localPort}`,
          })
          return void socket.destroy()
        }
        const conn: SinkholeConn = { socket, transport, localPort, record }
        if (l7 === 'dns') serveDns(conn, input.sinkholeIp, rest)
        else if (l7 === 'smtp') serveSmtp(conn, rest)
        else serveClientFirst(conn, rest)
        socket.resume()
      })
      .catch((err: unknown) => socket.destroy(err instanceof Error ? err : new Error(String(err))))
  }
  const onConnection = (socket: Socket): void => {
    socket.on('error', () => socket.destroy())
    let head = Buffer.alloc(0)
    const onData = (chunk: Buffer): void => {
      head = Buffer.concat([head, chunk])
      if (head.length < PREAMBLE_BYTES) return
      socket.off('data', onData)
      accept(socket, head.subarray(0, PREAMBLE_BYTES), head.subarray(PREAMBLE_BYTES))
    }
    socket.on('data', onData)
  }
  await listenDisposableStream(scope, onConnection, { socketPath: input.socketPath })
  // The 0700 proxy handshake dir already confines the inode: 0666 lets the sinkhole's foreign uid dial it.
  chmodSync(input.socketPath, 0o666)
  return { close: () => scope.dispose() }
}

type SinkholeEmit = (kind: string, message: string, detail: Record<string, unknown>) => void

/** Report a host stream's observations as run events and bridge its attested DNS queries to the canary broker. */
function reportTo(
  emit: SinkholeEmit,
): Pick<Parameters<typeof startNetSinkholeHost>[0], 'onWitness' | 'onAttestedDnsQuery'> {
  return {
    onWitness: witness =>
      emit('lab.net_sinkhole.witness', `Sinkhole ${witness.event.kind} from ${witness.peerIp}`, {
        ...witness,
      }),
    onAttestedDnsQuery: query => {
      try {
        bridgeLabDnsQuery(query)
      } catch (err) {
        // A broker fault never costs the container its DNS answer or the run its sinkhole witness.
        emit('lab.net_sinkhole.dns_bridge_failed', 'Lab DNS callback was not recorded.', {
          connId: query.peer.connId,
          error: err instanceof Error ? err.name : typeof err,
        })
      }
    },
  }
}

/**
 * Bind one snapshot-fork clone's own sinkhole stream. The sinkhole container is already running inside the guest, so
 * `sinkholeIp` is the frozen address it answers with, the same in every clone.
 */
export function bindVmCloneSinkholeHost(input: {
  readonly clone: VmCloneListener
  readonly sinkholeIp: LabBridgeIpv4
  readonly socketPath: string
  readonly emit: SinkholeEmit
}): Promise<{ close(): Promise<void> }> {
  const { clone, sinkholeIp, socketPath, emit } = input
  return startNetSinkholeHost({
    attribution: clone,
    sinkholeIp,
    socketPath,
    ...reportTo(emit),
  })
}

/** Pure builder for the sinkhole container argv (role `relay`). */
export function buildLabNetSinkholeRunArgs(input: {
  containerName: string
  runId: string
  networkName: string
  ip: LabBridgeIpv4
  sensorDir: string
  image: string
  user: string
  portability: WorkerPortabilityPlan
  ownerLabels: Readonly<Record<string, string>>
}): string[] {
  const user = assertValidNonRootNumericUser(input.user, 'kovo-net-sinkhole user')
  return [
    ...['run', '-d', '--pull=never', '--name', input.containerName, '--network', input.networkName],
    ...relayHostArgs(input.portability, {
      user,
      bind: `type=bind,source=${input.sensorDir},target=${SINKHOLE_SENSOR_MOUNT},readonly`,
      access: 'owner_only',
    }),
    ...['--ip', input.ip, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', '--log-driver', 'none', '--tmpfs', '/tmp:rw,nosuid,nodev,size=16m'],
    ...['--memory', '128m', '--memory-swap', '128m', '--cpus', '0.5', '--pids-limit', '64'],
    ...['--label', `${LAB_LABELS.lab}=1`, '--label', `${LAB_LABELS.run}=${input.runId}`],
    ...['--label', `${LAB_LABELS.role}=net-sinkhole`, ...labOwnerLabelArgs(input.ownerLabels)],
    ...['--', input.image, 'node', '-e', LAB_NET_SINKHOLE_SCRIPT],
    `${SINKHOLE_SENSOR_MOUNT}/${SINKHOLE_SOCKET_FILE}`,
    JSON.stringify([...SINKHOLE_TCP_PORTS.keys()]),
  ]
}

/** A started sinkhole: the resolver every service container names, and the host stream's one teardown. */
export interface LabNetSinkhole {
  readonly containerName: string
  readonly ip: LabBridgeIpv4
  close(): Promise<void>
}

/**
 * Start the run's sinkhole on its freshly allocated bridge block, BEFORE any service container (so the pinned top
 * address is free and every service can name it with `--dns`). Every observation is reported through `emit` as a
 * `lab.net_sinkhole.witness` run event. A failure closes the host stream before rethrowing (the caller reaps).
 */
export async function startLabNetSinkhole(
  docker: DockerRunner,
  input: {
    readonly runId: string
    readonly networkName: string
    readonly subnet: string
    readonly sensorDir: string
    readonly image: string
    readonly user: string
    readonly portability: WorkerPortabilityPlan
    readonly ownerLabels: Readonly<Record<string, string>>
    readonly signal: AbortSignal | undefined
    readonly onContainerNamed: (containerName: string) => void
    readonly emit: (kind: string, message: string, detail: Record<string, unknown>) => void
  },
): Promise<LabNetSinkhole> {
  const image = assertSafeLabImageReference(input.image, 'kovo-net-sinkhole')
  const ip = labNetSinkholeIp(input.subnet)
  const suffix = createHash('sha256')
    .update(`${input.runId}:${input.networkName}`)
    .digest('hex')
    .slice(0, 12)
  const containerName = `kovo-lab-sinkhole-${suffix}`
  const host = await startNetSinkholeHost({
    attribution: {
      kind: 'docker_network_ip',
      docker,
      runId: input.runId,
      networks: { kind: 'fixed', networks: [input.networkName] },
    },
    sinkholeIp: ip,
    socketPath: join(input.sensorDir, SINKHOLE_SOCKET_FILE),
    ...reportTo(input.emit),
  })
  try {
    input.onContainerNamed(containerName)
    await docker(
      buildLabNetSinkholeRunArgs({ ...input, containerName, ip, image }),
      input.signal,
      'relay',
    )
  } catch (err) {
    await host.close()
    throw err
  }
  input.emit('lab.net_sinkhole.bound', `kovo-net-sinkhole on ${ip}`, {
    ip,
    containerName,
    subnet: input.subnet,
  })
  return { containerName, ip, close: () => host.close() }
}
