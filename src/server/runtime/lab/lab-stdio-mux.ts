/**
 * c58 M2 `LabStdioMuxBridge`: the host half of the lab stdio mux. One bridge owns one relay container's attach stdio
 * pair (container stdout -> `input`, container stdin -> `output`) and multiplexes every lab data-plane stream over it:
 * host-opened `OPEN_INGRESS` streams (loopback ingress to the live target), live `RETARGET`, `TCP_PROBE`, and
 * relay-opened `OPEN_EXT` (c57 external services) / `OPEN_EGRESS` (build-time public egress) streams.
 *
 * Authority stays on the host: the {@link RELAY_OPEN_ACL} table decides every relay-opened stream by bridge role, so
 * a runtime relay that sends `OPEN_EGRESS` (buggy or hostile) is refused here no matter what the relay does, and the
 * runtime role spec carries no egress proxy at all. Framing, credit windows and the whole-mux buffer come from the
 * shared engine in `lab-relay-script.ts` (the one codec both halves run), sized only by the registered
 * `LAB_STDIO_MUX_*` ceilings. Liveness intervals are caller-supplied; nothing here idles a stream out.
 *
 * Every refusal, violation, watchdog expiry and resync is published on the `lab.stdio_mux.event` diagnostics channel.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { duplexPair } from 'node:stream'
import type { Duplex } from 'node:stream'
import { fileURLToPath } from 'node:url'
import {
  LAB_STDIO_MUX_MAX_FRAME_BYTES,
  LAB_STDIO_MUX_TOTAL_BUFFER_BYTES,
  LAB_STDIO_MUX_WINDOW_BYTES,
} from '../../run-safety-budgets.ts'
import type { PublicEgressProxy } from '../sandbox/public-egress-proxy.ts'
import type { LabExtService, LabExtTransport } from './lab-ext-transport.ts'
import { SAFE_SERVICE_NAME } from './lab-proxy-spec.ts'
import {
  MUX_FRAME,
  MUX_HEADER_BYTES,
  MuxChannel,
  decodeHelloPayload,
  decodeJsonObject,
  encodeHelloPayload,
  encodeJsonPayload,
} from './lab-relay-script.ts'
import type {
  LabRelayConfig,
  LabRelayRole,
  MuxCeilings,
  MuxChannelIo,
  MuxFrame,
  MuxSessionStats,
  MuxViolation,
} from './lab-relay-script.ts'

/** The registered physical ceilings; the relay receives the same values on its argv. */
export const LAB_STDIO_MUX_CEILINGS: MuxCeilings = {
  maxFrameBytes: LAB_STDIO_MUX_MAX_FRAME_BYTES,
  windowBytes: LAB_STDIO_MUX_WINDOW_BYTES,
  totalBufferBytes: LAB_STDIO_MUX_TOTAL_BUFFER_BYTES,
}
/** Host path of the relay script the lab mounts read-only into the relay container. */
export const LAB_RELAY_SCRIPT_HOST_PATH = fileURLToPath(
  new URL('./lab-relay-script.ts', import.meta.url),
)

/** Relay container command: `node <script> <LabRelayConfig JSON>`, ceilings always the registered budgets. */
export function labRelayCommand(
  containerScriptPath: string,
  relay: Omit<LabRelayConfig, 'ceilings'>,
): string[] {
  const config: LabRelayConfig = { ...relay, ceilings: LAB_STDIO_MUX_CEILINGS }
  return ['node', containerScriptPath, JSON.stringify(config)]
}

type RelayOpenKind = 'OPEN_INGRESS' | 'OPEN_EXT' | 'OPEN_EGRESS'
type HostRequestKind = 'OPEN_INGRESS' | 'RETARGET' | 'TCP_PROBE'
/** Host-side ACL for streams the RELAY opens: the only gate, independent of relay behaviour. */
const RELAY_OPEN_ACL = {
  runtime: { OPEN_INGRESS: false, OPEN_EXT: true, OPEN_EGRESS: false },
  build: { OPEN_INGRESS: false, OPEN_EXT: false, OPEN_EGRESS: true },
} as const satisfies Record<LabRelayRole, Record<RelayOpenKind, boolean>>
/** Host-side ACL for requests the HOST sends: a build relay never fronts ingress. */
const HOST_REQUEST_ACL = {
  runtime: { OPEN_INGRESS: true, RETARGET: true, TCP_PROBE: true },
  build: { OPEN_INGRESS: false, RETARGET: false, TCP_PROBE: false },
} as const satisfies Record<LabRelayRole, Record<HostRequestKind, boolean>>
const RELAY_OPEN_KINDS: ReadonlyMap<number, RelayOpenKind> = new Map([
  [MUX_FRAME.OPEN_INGRESS, 'OPEN_INGRESS'],
  [MUX_FRAME.OPEN_EXT, 'OPEN_EXT'],
  [MUX_FRAME.OPEN_EGRESS, 'OPEN_EGRESS'],
])
const LAB_EXT_SERVICES = { oidc: true, smtp: true, http: true } as const satisfies Record<
  LabExtService,
  true
>
function asLabExtService(name: string): LabExtService | null {
  return Object.hasOwn(LAB_EXT_SERVICES, name) ? (name as LabExtService) : null
}
/**
 * In-process duplex pair whose user side is destroyed when the mux side closes before the user ended its writes (a
 * stream reset); a plain `duplexPair()` would only end the user's readable and leave writes going nowhere.
 */
function muxDuplexPair(): [user: Duplex, mux: Duplex] {
  const [user, mux] = duplexPair()
  mux.once('close', () => {
    if (!user.writableEnded) user.destroy()
  })
  return [user, mux]
}
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/

/** Role spec: only a build bridge holds an egress proxy, so runtime egress is structurally unreachable. */
export type LabStdioMuxRoleSpec =
  | { readonly role: 'runtime' }
  | { readonly role: 'build'; readonly egress: Pick<PublicEgressProxy, 'acceptStream'> }
export interface LabStdioMuxBridgeOptions {
  /** Single-attacher lock key: at most one live attachment per relay container per process. */
  readonly containerName: string
  readonly spec: LabStdioMuxRoleSpec
  readonly liveness: { readonly heartbeatIntervalMs: number; readonly deadAfterMs: number }
}
export type LabStdioMuxError =
  | { readonly kind: 'attacher_busy'; readonly containerName: string }
  | { readonly kind: 'role_mismatch'; readonly expected: LabRelayRole; readonly actual: string }
  | { readonly kind: 'not_ready'; readonly state: LabStdioMuxState }
  | { readonly kind: 'acl_denied'; readonly role: LabRelayRole; readonly request: HostRequestKind }
  | { readonly kind: 'invalid_target'; readonly host: string; readonly port: number }
  | { readonly kind: 'relay_refused'; readonly code: string }
  | { readonly kind: 'aborted' }
export type LabStdioMuxState = 'detached' | 'handshaking' | 'ready' | 'closed'
export type LabStdioMuxAttachResult =
  | { readonly ok: true; readonly epoch: number }
  | { readonly ok: false; readonly error: LabStdioMuxError }
export type LabStdioMuxStreamResult =
  | { readonly ok: true; readonly stream: Duplex }
  | { readonly ok: false; readonly error: LabStdioMuxError }
export type LabStdioMuxRetargetResult =
  | { readonly ok: true; readonly host: string; readonly port: number }
  | { readonly ok: false; readonly error: LabStdioMuxError }
export type LabStdioMuxProbeResult =
  | { readonly ok: true; readonly reachable: true }
  | { readonly ok: true; readonly reachable: false; readonly code: string }
  | { readonly ok: false; readonly error: LabStdioMuxError }
export interface LabStdioMuxStats extends MuxSessionStats {
  readonly state: LabStdioMuxState
  readonly epoch: number
  readonly aclDenied: number
  readonly staleAcks: number
  readonly decoderDiscardedBytes: number
}
export type LabStdioMuxEvent =
  | { kind: 'acl_denied'; containerName: string; role: LabRelayRole; open: RelayOpenKind }
  | { kind: 'frame_violation'; containerName: string; violation: MuxViolation | { reason: string } }
  | { kind: 'relay_unresponsive'; containerName: string; epoch: number; deadAfterMs: number }
  | { kind: 'resync'; containerName: string; epoch: number; cause: string }
  | { kind: 'ready'; containerName: string; epoch: number }
  | { kind: 'detached'; containerName: string; cause: string }
  | { kind: 'retarget_replay_failed'; containerName: string; error: LabStdioMuxError }
  | { kind: 'ext_open_threw'; containerName: string; service: LabExtService; message: string }
const muxEvents = channel('lab.stdio_mux.event')
/** Relay containers with a live attachment in this process (single-attacher lock; released on detach/close). */
const attachedContainers = new Set<string>()

type ReplyBody = Record<string, unknown> | null
type Pending = (body: ReplyBody) => void
type Handshake = {
  nonce: string
  epoch: number
  settle: ((result: LabStdioMuxAttachResult) => void) | null
}

export class LabStdioMuxBridge {
  readonly #options: LabStdioMuxBridgeOptions
  readonly #pending = new Map<number, Pending>()
  #channel: MuxChannel | null = null
  #state: LabStdioMuxState = 'detached'
  #handshake: Handshake | null = null
  #epoch = 0
  #nextRequestId = 2
  #target: { host: string; port: number } | null = null
  #extHost: LabExtTransport | null = null
  #aclDenied = 0
  #staleAcks = 0

  constructor(options: LabStdioMuxBridgeOptions) {
    this.#options = options
  }

  get state(): LabStdioMuxState {
    return this.#state
  }

  stats(): LabStdioMuxStats {
    const channelStats = this.#channel?.session.stats()
    return {
      streams: channelStats?.streams ?? 0,
      inboundBufferedBytes: channelStats?.inboundBufferedBytes ?? 0,
      peakInboundBufferedBytes: channelStats?.peakInboundBufferedBytes ?? 0,
      outboundQueuedBytes: channelStats?.outboundQueuedBytes ?? 0,
      lateFrames: channelStats?.lateFrames ?? 0,
      creditViolations: channelStats?.creditViolations ?? 0,
      state: this.#state,
      epoch: this.#epoch,
      aclDenied: this.#aclDenied,
      staleAcks: this.#staleAcks,
      decoderDiscardedBytes: this.#channel?.decoderDiscardedBytes ?? 0,
    }
  }

  /** Take the single-attacher lock and handshake a fresh epoch over `io`; resolves on the matching `HELLO_ACK`. */
  attach(io: MuxChannelIo, signal: AbortSignal): Promise<LabStdioMuxAttachResult> {
    const { containerName } = this.#options
    if (this.#state === 'closed')
      return Promise.resolve(this.#fail({ kind: 'not_ready', state: 'closed' }))
    if (this.#channel || attachedContainers.has(containerName)) {
      return Promise.resolve(this.#fail({ kind: 'attacher_busy', containerName }))
    }
    if (signal.aborted) return Promise.resolve(this.#fail({ kind: 'aborted' }))
    attachedContainers.add(containerName)
    const channel = new MuxChannel(io, 'host', LAB_STDIO_MUX_CEILINGS, {
      control: frame => this.#onControl(frame),
      violation: violation => this.#resync('framing_violation', violation),
      dead: () => this.#onDead(),
      closed: cause => this.detach(cause),
    })
    this.#channel = channel
    channel.startLiveness(
      this.#options.liveness.heartbeatIntervalMs,
      this.#options.liveness.deadAfterMs,
    )
    return new Promise(resolve => {
      const onAbort = (): void => {
        this.#settleHandshake(this.#fail({ kind: 'aborted' }))
        this.detach('attach_aborted')
      }
      signal.addEventListener('abort', onAbort, { once: true })
      this.#sendHello((result: LabStdioMuxAttachResult) => {
        signal.removeEventListener('abort', onAbort)
        resolve(result)
      })
    })
  }

  /** Release the attachment: reset every stream, fail pending requests, free the single-attacher lock. */
  detach(cause: string): void {
    const channel = this.#channel
    if (!channel) return
    this.#channel = null
    channel.dispose(`detached:${cause}`)
    this.#failPending()
    this.#settleHandshake(this.#fail({ kind: 'not_ready', state: 'detached' }))
    attachedContainers.delete(this.#options.containerName)
    if (this.#state !== 'closed') this.#state = 'detached'
    muxEvents.publish({ kind: 'detached', containerName: this.#options.containerName, cause })
  }

  /** Live c57 ext-host binding for relay-opened `OPEN_EXT` streams (replaceable at any time). */
  attachExtHost(transport: LabExtTransport): void {
    this.#extHost = transport
  }

  /** One `OPEN_INGRESS` stream to the current target, handed back as an in-process duplex. */
  async openIngress(): Promise<LabStdioMuxStreamResult> {
    const [local, remote] = muxDuplexPair()
    const opened = await this.routeIngress(remote)
    if (!opened.ok) local.destroy()
    return opened.ok ? { ok: true, stream: local } : opened
  }

  /** Atomic relay retarget: every `OPEN_INGRESS` sent after this call dials the new target; replayed on resync. */
  async retarget(host: string, port: number): Promise<LabStdioMuxRetargetResult> {
    const denied = this.#requestDenied('RETARGET')
    if (denied) return denied
    if (
      !(SAFE_SERVICE_NAME.test(host) || IPV4.test(host)) ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65_535
    ) {
      return this.#fail({ kind: 'invalid_target', host, port })
    }
    this.#target = { host, port }
    const reply = await this.#request(MUX_FRAME.RETARGET, { host, port })
    if (!reply.ok) return reply
    return reply.body.ok === true ? { ok: true, host, port } : this.#refused(reply.body)
  }

  async tcpProbe(host: string, port: number, timeoutMs: number): Promise<LabStdioMuxProbeResult> {
    const denied = this.#requestDenied('TCP_PROBE')
    if (denied) return denied
    const reply = await this.#request(MUX_FRAME.TCP_PROBE, { host, port, timeoutMs })
    if (!reply.ok) return reply
    const { body } = reply
    if (body.ok !== true) return this.#refused(body)
    if (body.reachable === true) return { ok: true, reachable: true }
    return {
      ok: true,
      reachable: false,
      code: typeof body.code === 'string' ? body.code : 'unreachable',
    }
  }

  close(): Promise<void> {
    this.detach('bridge_closed')
    this.#state = 'closed'
    return Promise.resolve()
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close()
  }

  #fail(error: LabStdioMuxError): { ok: false; error: LabStdioMuxError } {
    return { ok: false, error }
  }

  #refused(body: Record<string, unknown>): { ok: false; error: LabStdioMuxError } {
    return this.#fail({
      kind: 'relay_refused',
      code: typeof body.code === 'string' ? body.code : 'malformed_reply',
    })
  }

  #requestDenied(request: HostRequestKind): { ok: false; error: LabStdioMuxError } | null {
    const { role } = this.#options.spec
    if (!HOST_REQUEST_ACL[role][request]) return this.#fail({ kind: 'acl_denied', role, request })
    return this.#state === 'ready' ? null : this.#fail({ kind: 'not_ready', state: this.#state })
  }

  /**
   * Route an accepted ingress connection (the lab's 127.0.0.1 forwarder socket) over one `OPEN_INGRESS` stream; the
   * mux owns `socket` from here and destroys it on refusal or reset.
   */
  async routeIngress(
    socket: Duplex,
  ): Promise<{ ok: true } | { ok: false; error: LabStdioMuxError }> {
    const denied = this.#requestDenied('OPEN_INGRESS')
    const channel = this.#channel
    if (denied || !channel) {
      socket.destroy()
      return denied ?? this.#fail({ kind: 'not_ready', state: this.#state })
    }
    const outcome = await channel.session.open(MUX_FRAME.OPEN_INGRESS, Buffer.alloc(0), socket)
    return outcome.ok ? { ok: true } : this.#fail({ kind: 'relay_refused', code: outcome.code })
  }

  async #request(
    type: typeof MUX_FRAME.RETARGET | typeof MUX_FRAME.TCP_PROBE,
    body: Record<string, unknown>,
  ): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false; error: LabStdioMuxError }> {
    const channel = this.#channel
    if (!channel) return this.#fail({ kind: 'not_ready', state: this.#state })
    const id = this.#nextRequestId
    this.#nextRequestId += 2
    const reply = await new Promise<ReplyBody>(resolve => {
      this.#pending.set(id, resolve)
      channel.session.send(type, id, encodeJsonPayload(body))
    })
    if (reply === null) return this.#fail({ kind: 'not_ready', state: this.#state })
    return { ok: true, body: reply }
  }

  #failPending(): void {
    for (const settle of this.#pending.values()) settle(null)
    this.#pending.clear()
  }

  #settleHandshake(result: LabStdioMuxAttachResult): void {
    const settle = this.#handshake?.settle
    if (this.#handshake) this.#handshake.settle = null
    settle?.(result)
  }

  /**
   * New epoch: reset streams, fail pending requests, then write a zero preamble one maximal frame long (so a relay
   * decoder stranded mid-frame completes it and falls into sync-scan) followed by `HELLO{nonce, epoch}`.
   */
  #sendHello(settle: Handshake['settle']): void {
    const channel = this.#channel
    if (!channel) return
    this.#epoch += 1
    this.#state = 'handshaking'
    const nonce = randomBytes(16).toString('hex')
    this.#handshake = { nonce, epoch: this.#epoch, settle }
    channel.session.resetAll('epoch_reset')
    this.#failPending()
    channel.resync()
    const { heartbeatIntervalMs, deadAfterMs } = this.#options.liveness
    const hello = {
      nonce,
      epoch: this.#epoch,
      role: this.#options.spec.role,
      heartbeatIntervalMs,
      deadAfterMs,
    }
    channel.session.sendRaw(Buffer.alloc(MUX_HEADER_BYTES + LAB_STDIO_MUX_MAX_FRAME_BYTES))
    channel.session.send(MUX_FRAME.HELLO, 0, encodeHelloPayload(hello))
  }

  #resync(cause: string, violation: MuxViolation | null): void {
    const { containerName } = this.#options
    if (violation) muxEvents.publish({ kind: 'frame_violation', containerName, violation })
    this.#sendHello(this.#handshake?.settle ?? null)
    muxEvents.publish({ kind: 'resync', containerName, epoch: this.#epoch, cause })
  }

  #onDead(): void {
    const { containerName, liveness } = this.#options
    muxEvents.publish({
      kind: 'relay_unresponsive',
      containerName,
      epoch: this.#epoch,
      deadAfterMs: liveness.deadAfterMs,
    })
    this.#resync('relay_unresponsive', null)
  }

  #onControl(frame: MuxFrame): void {
    if (frame.type === MUX_FRAME.HELLO_ACK) return this.#onHelloAck(frame)
    if (this.#state !== 'ready') return
    const open = RELAY_OPEN_KINDS.get(frame.type)
    if (open) return this.#onRelayOpen(frame, open)
    if (frame.type === MUX_FRAME.REPLY) {
      const settle = this.#pending.get(frame.id)
      this.#pending.delete(frame.id)
      return settle?.(decodeJsonObject(frame.payload) ?? { ok: false, code: 'malformed_reply' })
    }
    const violation = { reason: `host_only_frame:${frame.type}` }
    muxEvents.publish({
      kind: 'frame_violation',
      containerName: this.#options.containerName,
      violation,
    })
  }

  #onHelloAck(frame: MuxFrame): void {
    const body = decodeHelloPayload(frame.payload)
    const handshake = this.#handshake
    if (
      !handshake ||
      body?.nonce !== handshake.nonce ||
      body.epoch !== handshake.epoch ||
      this.#state === 'ready'
    ) {
      this.#staleAcks += 1
      return
    }
    const expected = this.#options.spec.role
    if (body.role !== expected) {
      this.#settleHandshake(
        this.#fail({ kind: 'role_mismatch', expected, actual: String(body.role) }),
      )
      return this.detach('role_mismatch')
    }
    this.#state = 'ready'
    muxEvents.publish({
      kind: 'ready',
      containerName: this.#options.containerName,
      epoch: handshake.epoch,
    })
    this.#settleHandshake({ ok: true, epoch: handshake.epoch })
    const target = this.#target
    if (target && HOST_REQUEST_ACL[expected].RETARGET) void this.#replayTarget(target)
  }

  async #replayTarget(target: { host: string; port: number }): Promise<void> {
    const replay = await this.retarget(target.host, target.port)
    if (!replay.ok && replay.error.kind !== 'not_ready') {
      muxEvents.publish({
        kind: 'retarget_replay_failed',
        containerName: this.#options.containerName,
        error: replay.error,
      })
    }
  }

  #onRelayOpen(frame: MuxFrame, open: RelayOpenKind): void {
    const session = this.#channel?.session
    if (!session) return
    let cancelled = false
    if (!session.admitPeerOpen(frame.id, () => (cancelled = true))) {
      return this.#resync('stream_id_violation', null)
    }
    const { spec, containerName } = this.#options
    if (!RELAY_OPEN_ACL[spec.role][open]) {
      this.#aclDenied += 1
      muxEvents.publish({ kind: 'acl_denied', containerName, role: spec.role, open })
      return session.refuse(frame.id, 'acl_denied')
    }
    if (open === 'OPEN_EGRESS' && spec.role === 'build') {
      const [proxySide, muxSide] = muxDuplexPair()
      spec.egress.acceptStream(proxySide)
      if (!session.accept(frame.id, muxSide)) proxySide.destroy()
      return
    }
    const service = open === 'OPEN_EXT' ? asLabExtService(frame.payload.toString('utf8')) : null
    const extHost = this.#extHost
    if (!service) return session.refuse(frame.id, 'unknown_service')
    if (!extHost) return session.refuse(frame.id, 'ext_host_unattached')
    void extHost.openExtStream(service).then(
      opened => {
        if (!opened.ok) return session.refuse(frame.id, `ext_${opened.error.kind}`)
        if (cancelled || !session.accept(frame.id, opened.stream)) opened.stream.destroy()
      },
      (err: unknown) => {
        session.refuse(frame.id, 'ext_open_threw')
        const message = err instanceof Error ? err.message : String(err)
        muxEvents.publish({ kind: 'ext_open_threw', containerName, service, message })
      },
    )
  }
}
