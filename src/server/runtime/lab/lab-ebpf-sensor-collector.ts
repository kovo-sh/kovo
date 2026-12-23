/**
 * Host-side client of the read-only `kovo-sensor-bpf` daemon (`ops/kovo-sensor-bpf/`): turns its kernel-observed
 * exec / open / connect frames for ONE lab's target containers into digest-only records in the lab's shared
 * {@link LabPhysicalSensorJournal}, so they order on the same strictly monotonic `hostOrder` as SMTP and webhook
 * deliveries. Target containers keep `--cap-drop=ALL` / `no-new-privileges`; only the host daemon holds
 * `CAP_BPF` + `CAP_PERFMON`.
 *
 * Wire (JSON lines over the daemon's AF_UNIX socket): the collector writes one `subscribe` frame naming the target
 * cgroup-v2 ids; the daemon acks with the exact id set, then streams `execve` / `openat` / `connect4` / `lost` frames.
 * Paths and argv travel base64 (raw bytes, never decoded as text).
 *
 * What becomes a record (existing host-observer variants; `peer` is always `host_observer`):
 * - `execve` whose filename or argv carries a journal-watched secret (any result: a `-ENOENT` exec of a nonexistent
 *   canary binary is the witness) -> `host_exec_observer`, `canaryDigest` = the one watched digest in the filename
 *   (`null` when it names none or several: a unique canary match, read by the kernel's `blind_exec` exec channel).
 * - successful `openat` whose path carries a watched secret -> `vfs_access` (`write` for `O_WRONLY` / `O_RDWR`, else `open_read`)
 *   with `path` = `sha256:<hex>` of the canonical path bytes (the raw path never enters the journal).
 * - `connect4` to the link-local metadata address -> `net_sinkhole`.
 *
 * Fail closed: a frame from a cgroup outside the acked set is dropped (counted). A `lost` frame, an unparseable
 * frame, a frame over the operator capture budget, a truncated frame with no watched match, or the stream ending
 * under the run records a journal sensor gap, which makes the shared envelope `truncated` (never `silent`).
 */
import { createHash } from 'node:crypto'
import { connect, type Socket } from 'node:net'
import { z } from 'zod'
import { resolveLabContainerCgroup, type LabCgroupV2Id } from './lab-cgroup-resolver.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type {
  LabPhysicalSensorJournal,
  LabPhysicalSensorKind,
  LabSensorPeer,
} from './physical-sensor-envelope.ts'

/** The `kovo-sensor-bpf.service` socket (`RuntimeDirectory=kovo-sensor-bpf`). */
export const KOVO_SENSOR_BPF_SOCKET_PATH = '/run/kovo-sensor-bpf/sensor.sock'

/** Link-local cloud instance-metadata address: the only `connect4` destination recorded. */
const METADATA_IPV4 = '169.254.169.254'
const O_ACCMODE = 0o3
const O_WRONLY = 0o1
const O_RDWR = 0o2
const HOST_OBSERVER: LabSensorPeer = { kind: 'host_observer' }
/** The kinds this collector feeds: a lost frame may have been any of them, and never another sensor's record. */
const EBPF_KINDS: readonly LabPhysicalSensorKind[] = [
  'host_exec_observer',
  'vfs_access',
  'net_sinkhole',
]

export type LabEbpfUnavailableReason = 'bpf_daemon_absent' | 'non_linux' | 'cgroup_unmapped'

export interface LabEbpfCollectorTelemetry {
  recorded: number
  foreignCgroupDropped: number
  unwatchedDropped: number
  failedOpenDropped: number
  nonMetadataDropped: number
  malformedFrames: number
  /** Observations lost before the journal (each also recorded as a journal sensor gap). */
  gapObservations: number
}

/** What a lab's eBPF sensor is doing; `detached` = no attach was ever asked for. */
export type LabEbpfSensorStatus =
  | { readonly kind: 'detached' }
  | {
      readonly kind: 'unavailable'
      readonly reason: LabEbpfUnavailableReason
      readonly detail: string
    }
  | {
      readonly kind: 'streaming' | 'closed'
      readonly cgroupIds: readonly LabCgroupV2Id[]
      readonly telemetry: LabEbpfCollectorTelemetry
    }
  | {
      readonly kind: 'disconnected'
      readonly cgroupIds: readonly LabCgroupV2Id[]
      readonly telemetry: LabEbpfCollectorTelemetry
      readonly detail: string
    }

/** Which containers to watch, how to reach the daemon, and the bounds of the attach. */
export interface LabEbpfSensorTarget {
  readonly containers: readonly string[]
  readonly docker: DockerRunner
  readonly socketPath: string
  /** Operator capture budget: one daemon frame larger than this can never be journaled and fails closed. */
  readonly frameBudgetBytes: number
  readonly signal: AbortSignal
}

export type LabEbpfAttachment =
  | { readonly kind: 'attached'; readonly collector: LabEbpfSensorCollector }
  | Extract<LabEbpfSensorStatus, { kind: 'unavailable' }>

const isCanonicalU64 = (raw: string): boolean => {
  if (raw.length === 0 || raw.length > 20 || (raw.length > 1 && raw.startsWith('0'))) return false
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i)
    if (code < 48 || code > 57) return false
  }
  return BigInt(raw) <= 0xffff_ffff_ffff_ffffn
}
const cgroupIdSchema = z
  .string()
  .refine(isCanonicalU64, 'cgroup id must be a canonical decimal u64')
const v = z.literal(1)
const frameSchema = z.discriminatedUnion('type', [
  z.strictObject({ v, type: z.literal('subscribed'), cgroupIds: z.array(cgroupIdSchema) }),
  z.strictObject({
    v,
    type: z.literal('execve'),
    cgroupId: cgroupIdSchema,
    filename: z.base64(),
    argv: z.array(z.base64()),
    ret: z.number().int(),
    truncated: z.boolean(),
  }),
  z.strictObject({
    v,
    type: z.literal('openat'),
    cgroupId: cgroupIdSchema,
    path: z.base64(),
    flags: z.number().int().nonnegative(),
    ret: z.number().int(),
    truncated: z.boolean(),
  }),
  z.strictObject({
    v,
    type: z.literal('connect4'),
    cgroupId: cgroupIdSchema,
    proto: z.enum(['tcp', 'udp']),
    daddr: z.ipv4(),
    dport: z.number().int().min(0).max(65_535),
  }),
  z.strictObject({ v, type: z.literal('lost'), count: z.number().int().positive() }),
])
type Frame = z.infer<typeof frameSchema>
type EventFrame = Exclude<Frame, { type: 'subscribed' }>

const errText = (err: unknown): string => {
  const code = (err as NodeJS.ErrnoException | null)?.code
  const message = err instanceof Error ? err.message : String(err)
  return code === undefined ? message : `${code}: ${message}`
}

/** One live subscription to the daemon for one lab's target cgroups. */
export class LabEbpfSensorCollector {
  readonly #journal: LabPhysicalSensorJournal
  readonly #socket: Socket
  readonly #cgroupIds: readonly LabCgroupV2Id[]
  readonly #watchedCgroups: ReadonlySet<string>
  readonly #frameBudgetBytes: number
  readonly #telemetry: LabEbpfCollectorTelemetry = {
    recorded: 0,
    foreignCgroupDropped: 0,
    unwatchedDropped: 0,
    failedOpenDropped: 0,
    nonMetadataDropped: 0,
    malformedFrames: 0,
    gapObservations: 0,
  }
  #state: { kind: 'streaming' } | { kind: 'closed' } | { kind: 'disconnected'; detail: string } = {
    kind: 'streaming',
  }
  #pending: Buffer = Buffer.alloc(0)
  readonly #closed: Promise<void>

  private constructor(
    journal: LabPhysicalSensorJournal,
    socket: Socket,
    cgroupIds: readonly LabCgroupV2Id[],
    frameBudgetBytes: number,
    initial: Buffer,
  ) {
    this.#journal = journal
    this.#socket = socket
    this.#cgroupIds = cgroupIds
    this.#watchedCgroups = new Set(cgroupIds)
    this.#frameBudgetBytes = frameBudgetBytes
    this.#closed = new Promise(resolve => socket.once('close', () => resolve()))
    socket.on('data', (chunk: Buffer) => this.#feed(chunk))
    socket.on('error', err => this.#disconnect(errText(err)))
    socket.on('end', () => this.#disconnect('daemon ended the sensor stream'))
    socket.on('close', () => this.#disconnect('sensor stream closed'))
    this.#feed(initial)
    socket.resume()
  }

  /**
   * Subscribe to the daemon for `cgroupIds` and wait for its exact ack. A missing socket (or a daemon that closes
   * before acking) is `bpf_daemon_absent`; an ack naming any other cgroup set is a protocol fault and throws.
   */
  static async subscribe(
    journal: LabPhysicalSensorJournal,
    target: Pick<LabEbpfSensorTarget, 'socketPath' | 'frameBudgetBytes' | 'signal'>,
    cgroupIds: readonly LabCgroupV2Id[],
  ): Promise<LabEbpfAttachment> {
    const absent = (detail: string): LabEbpfAttachment => ({
      kind: 'unavailable',
      reason: 'bpf_daemon_absent',
      detail,
    })
    const want = [...new Set(cgroupIds)].sort()
    const acked = await new Promise<
      { kind: 'acked'; socket: Socket; rest: Buffer } | { kind: 'absent'; detail: string }
    >((resolve, reject) => {
      const socket = connect({ path: target.socketPath })
      let buffered = Buffer.alloc(0)
      const settle = (
        outcome:
          | { kind: 'acked'; socket: Socket; rest: Buffer }
          | { kind: 'absent'; detail: string },
      ): void => {
        socket.pause()
        socket.removeAllListeners()
        target.signal.removeEventListener('abort', onAbort)
        if (outcome.kind === 'absent') socket.destroy()
        resolve(outcome)
      }
      const fail = (err: Error): void => {
        socket.removeAllListeners()
        target.signal.removeEventListener('abort', onAbort)
        socket.destroy()
        reject(err)
      }
      const onAbort = (): void =>
        fail(new Error(`kovo-sensor-bpf subscribe aborted: ${String(target.signal.reason)}`))
      if (target.signal.aborted) return onAbort()
      target.signal.addEventListener('abort', onAbort, { once: true })
      socket.on('error', err => settle({ kind: 'absent', detail: errText(err) }))
      socket.on('close', () => settle({ kind: 'absent', detail: 'daemon closed before acking' }))
      socket.on('connect', () => {
        socket.write(`${JSON.stringify({ v: 1, op: 'subscribe', cgroupIds: want })}\n`)
      })
      socket.on('data', (chunk: Buffer) => {
        buffered = Buffer.concat([buffered, chunk])
        const nl = buffered.indexOf(0x0a)
        if (nl < 0) {
          if (buffered.length > target.frameBudgetBytes)
            fail(new Error('kovo-sensor-bpf: subscribe ack exceeds the capture budget'))
          return
        }
        const parsed = frameSchema.safeParse(
          ((): unknown => {
            try {
              return JSON.parse(buffered.subarray(0, nl).toString('utf8')) as unknown
            } catch {
              return null
            }
          })(),
        )
        const got =
          parsed.success && parsed.data.type === 'subscribed'
            ? [...parsed.data.cgroupIds].sort()
            : null
        if (got === null || got.length !== want.length || got.some((id, i) => id !== want[i]))
          return fail(
            new Error('kovo-sensor-bpf: the subscribe ack does not name the requested cgroup set'),
          )
        settle({ kind: 'acked', socket, rest: buffered.subarray(nl + 1) })
      })
    })
    if (acked.kind === 'absent') return absent(acked.detail)
    const collector = new LabEbpfSensorCollector(
      journal,
      acked.socket,
      want as LabCgroupV2Id[],
      target.frameBudgetBytes,
      acked.rest,
    )
    return { kind: 'attached', collector }
  }

  status(): LabEbpfSensorStatus {
    const telemetry = { ...this.#telemetry }
    const cgroupIds = this.#cgroupIds
    switch (this.#state.kind) {
      case 'streaming':
      case 'closed':
        return { kind: this.#state.kind, cgroupIds, telemetry }
      case 'disconnected':
        return { kind: 'disconnected', cgroupIds, telemetry, detail: this.#state.detail }
      default:
        return this.#state satisfies never
    }
  }

  /** Ends the subscription; frames already received are journaled, nothing later is. */
  async close(): Promise<void> {
    if (this.#state.kind === 'streaming') this.#state = { kind: 'closed' }
    this.#socket.destroy()
    await this.#closed
  }

  #gap(lost: number): void {
    this.#telemetry.gapObservations += lost
    this.#journal.recordSensorGap(lost, EBPF_KINDS)
  }

  #disconnect(detail: string): void {
    if (this.#state.kind !== 'streaming') return
    this.#state = { kind: 'disconnected', detail }
    this.#gap(1)
    this.#socket.destroy()
  }

  #feed(chunk: Buffer): void {
    if (this.#state.kind !== 'streaming') return
    this.#pending = this.#pending.length === 0 ? chunk : Buffer.concat([this.#pending, chunk])
    for (let nl = this.#pending.indexOf(0x0a); nl >= 0; nl = this.#pending.indexOf(0x0a)) {
      const line = this.#pending.subarray(0, nl)
      this.#pending = this.#pending.subarray(nl + 1)
      if (line.length > this.#frameBudgetBytes) this.#malformed()
      else this.#frame(line)
      if (this.#state.kind !== 'streaming') return
    }
    if (this.#pending.length > this.#frameBudgetBytes)
      this.#disconnect(`a daemon frame exceeds the ${this.#frameBudgetBytes}-byte capture budget`)
  }

  #malformed(): void {
    this.#telemetry.malformedFrames += 1
    this.#gap(1)
  }

  #frame(line: Buffer): void {
    let raw: unknown
    try {
      raw = JSON.parse(line.toString('utf8')) as unknown
    } catch {
      return this.#malformed()
    }
    const parsed = frameSchema.safeParse(raw)
    if (!parsed.success || parsed.data.type === 'subscribed') return this.#malformed()
    const frame: EventFrame = parsed.data
    if (frame.type === 'lost') return this.#gap(frame.count)
    if (!this.#watchedCgroups.has(frame.cgroupId)) {
      this.#telemetry.foreignCgroupDropped += 1
      return
    }
    switch (frame.type) {
      case 'execve':
        return this.#execve(frame)
      case 'openat':
        return this.#openat(frame)
      case 'connect4':
        return this.#connect4(frame)
      default:
        return frame satisfies never
    }
  }

  /** No watched match: a truncated frame may have cut the secret, so it is a gap, never a clean drop. */
  #unwatched(truncated: boolean): void {
    if (truncated) this.#gap(1)
    else this.#telemetry.unwatchedDropped += 1
  }

  #appended(record: unknown): void {
    if (record !== null) this.#telemetry.recorded += 1
  }

  #execve(frame: Extract<EventFrame, { type: 'execve' }>): void {
    const filename = Buffer.from(frame.filename, 'base64')
    const parts = [
      filename,
      ...frame.argv.flatMap(arg => [Buffer.of(0), Buffer.from(arg, 'base64')]),
    ]
    const bytes = Buffer.concat(parts)
    if (this.#journal.watchedSecretDigestsIn(bytes).length === 0)
      return this.#unwatched(frame.truncated)
    // Unique canary match: the filename names exactly one watched secret, else no canary (the kernel's
    // `host_exec_observer` channel credits only `canaryDigest`, never the argv-wide digests).
    const inFilename = this.#journal.watchedSecretDigestsIn(filename)
    const canaryDigest = inFilename.length === 1 ? inFilename[0]! : null
    this.#appended(
      this.#journal.record(
        {
          kind: 'host_exec_observer',
          peer: HOST_OBSERVER,
          pathConfinement: 'not_path_hook',
          canaryDigest,
        },
        { kind: 'bytes', bytes },
      ),
    )
  }

  #openat(frame: Extract<EventFrame, { type: 'openat' }>): void {
    if (frame.ret < 0) {
      this.#telemetry.failedOpenDropped += 1
      return
    }
    const path = Buffer.from(frame.path, 'base64')
    if (this.#journal.watchedSecretDigestsIn(path).length === 0)
      return this.#unwatched(frame.truncated)
    const digestPath = `sha256:${createHash('sha256').update(path).digest('hex')}`
    const mode = frame.flags & O_ACCMODE
    const access = mode === O_WRONLY || mode === O_RDWR ? 'write' : 'open_read'
    this.#appended(
      this.#journal.record(
        {
          kind: 'vfs_access',
          peer: HOST_OBSERVER,
          entry: { kind: access, path: digestPath, witness: 'fs_event' },
        },
        { kind: 'bytes', bytes: path },
      ),
    )
  }

  #connect4(frame: Extract<EventFrame, { type: 'connect4' }>): void {
    if (frame.daddr !== METADATA_IPV4) {
      this.#telemetry.nonMetadataDropped += 1
      return
    }
    this.#appended(
      this.#journal.record(
        {
          kind: 'net_sinkhole',
          peer: HOST_OBSERVER,
          transport: frame.proto,
          dstHost: frame.daddr,
          dstPort: frame.dport,
        },
        { kind: 'absent' },
      ),
    )
  }
}

/**
 * Resolve every target container's cgroup-v2 id and subscribe the lab's journal to the daemon. Any container that
 * cannot be mapped makes the whole sensor `cgroup_unmapped` (a partial watch would make absence a lie).
 */
export async function attachLabEbpfSensors(
  journal: LabPhysicalSensorJournal,
  target: LabEbpfSensorTarget,
): Promise<LabEbpfAttachment> {
  if (process.platform !== 'linux')
    return {
      kind: 'unavailable',
      reason: 'non_linux',
      detail: `host platform is ${process.platform}`,
    }
  if (target.containers.length === 0)
    return {
      kind: 'unavailable',
      reason: 'cgroup_unmapped',
      detail: 'no target containers to watch',
    }
  const cgroupIds: LabCgroupV2Id[] = []
  for (const container of target.containers) {
    const resolved = await resolveLabContainerCgroup(target.docker, container, target.signal)
    if (resolved.kind === 'unmapped')
      return {
        kind: 'unavailable',
        reason: resolved.reason === 'non_linux' ? 'non_linux' : 'cgroup_unmapped',
        detail: `${container}: ${resolved.reason}: ${resolved.detail}`,
      }
    cgroupIds.push(resolved.cgroupId)
  }
  return LabEbpfSensorCollector.subscribe(journal, target, cgroupIds)
}
