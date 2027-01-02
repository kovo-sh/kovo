/**
 * Host-side client of the read-only `kovo-sensor-bpf` daemon (`ops/kovo-sensor-bpf/`): turns its kernel-observed
 * exec / file-open / connect frames for ONE lab's target containers into digest-only records in the lab's shared
 * {@link LabPhysicalSensorJournal}, so they order on the same strictly monotonic `hostOrder` as SMTP and webhook
 * deliveries. Target containers keep `--cap-drop=ALL` / `no-new-privileges`; only the host daemon holds
 * `CAP_BPF` + `CAP_PERFMON`.
 *
 * Wire (JSON lines over the daemon's AF_UNIX socket, `lab-ebpf-sensor-wire.ts`): the collector's first request is a
 * `watch_add` of the target cgroup-v2 ids (the attach waits for its exact ack); later `watch_add` / `watch_remove`
 * requests change the watched set live (a fork container joins or leaves without a reconnect), and `fence` drains the
 * kernel ring buffer. The daemon answers requests in order on the event stream, so each ack is a causal point: no event
 * of a removed cgroup follows its `watch_removed`, and every event the kernel committed before a `fence` (plus a `lost`
 * frame for anything dropped) precedes its `fenced`. Paths and argv travel base64 (raw bytes, never decoded as text).
 *
 * What becomes a record (existing host-observer variants; `peer` is always `host_observer`):
 * - `execve` / `execveat` whose filename or argv carries a journal-watched secret (any result: a `-ENOENT` exec of a
 *   nonexistent canary binary is the witness) -> `host_exec_observer`, `canaryDigest` = the one watched digest in the
 *   filename (`null` when it names none or several: a unique canary match, read by the kernel's `blind_exec` channel).
 * - `file_open` whose kernel-resolved `(dev, ino)` is a regular file under one of the lab's host fs-sentinel roots
 *   (`lab-ebpf-sentinel-inodes.ts`; `O_PATH` never counts) -> `vfs_access` (`write` for `O_WRONLY` / `O_RDWR`, else
 *   `open_read`) with `path` = `sha256:<hex>` of that sentinel's host path. No path text the app passed is ever read.
 * - `connect4` to the link-local metadata address -> `net_sinkhole`.
 * - `sqlite_prepare` (uprobe on a `lab-sqlite-uprobe-resolver.ts` target, attached by `uprobe_add`) of a target container
 *   -> no record: it feeds the run's SQLite statement log (`lab-sqlite-statement-log.ts`). A watched fork's never does:
 *   the log is the live target's.
 *
 * Fail closed: a frame from a cgroup outside the watched set is dropped (counted). A `lost` frame of a watched cgroup,
 * an unparseable frame, a frame over the operator capture budget, a truncated exec frame with no watched match, an ack
 * that does not answer the pending request, or the stream ending under the run records a journal sensor gap, which
 * makes the shared envelope `truncated` (never `silent`).
 */
import { createHash } from 'node:crypto'
import { connect, type Socket } from 'node:net'
import {
  resolveLabContainerCgroup,
  type LabCgroupResolution,
  type LabCgroupV2Id,
} from './lab-cgroup-resolver.ts'
import { LabSentinelInodeIndex } from './lab-ebpf-sentinel-inodes.ts'
import {
  ackAnswers,
  ebpfRequestLine,
  isAckFrame,
  parseEbpfFrame,
  type EbpfAckFrame,
  type EbpfEventFrame,
  type EbpfRequest,
} from './lab-ebpf-sensor-wire.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { labSqliteDbPresenceOf } from './lab-sqlite-db-presence.ts'
import type { LabSqliteDbPresence, LabSqliteDbPresenceRead } from './lab-sqlite-db-presence.ts'
import { LabSqliteStatementLog } from './lab-sqlite-statement-log.ts'
import type { TapDrain } from './lab-tap-statement-log.ts'
import {
  resolveSqliteUprobeTargets,
  sqliteUprobeProcessExited,
} from './lab-sqlite-uprobe-resolver.ts'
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
/** `O_PATH`: a path-only handle never reads or writes content (the daemon already excludes it). */
const O_PATH = 0o10000000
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
  /** `file_open` of an inode that is not one of the lab's host fs sentinels. */
  unwatchedInodeDropped: number
  /** `file_open` the host could not judge: a sentinel directory was unreadable (each also a `vfs_access` gap). */
  sentinelUnreadable: number
  lastSentinelFailure: string | null
  pathOnlyOpenDropped: number
  nonMetadataDropped: number
  malformedFrames: number
  /** Observations lost before the journal (each also recorded as a journal sensor gap). */
  gapObservations: number
}

/** The SQLite prepare uprobes of the target containers; `absent` names why no statement can be witnessed. */
export type LabSqliteUprobeStatus =
  | { readonly kind: 'resolving' }
  | { readonly kind: 'attached'; readonly uprobes: number }
  | {
      readonly kind: 'absent'
      readonly reason: 'sqlite_uprobe_symbol_absent' | 'sqlite_uprobe_attach_failed'
      readonly detail: string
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
      readonly sqliteUprobe: LabSqliteUprobeStatus
    }
  | {
      readonly kind: 'disconnected'
      readonly cgroupIds: readonly LabCgroupV2Id[]
      readonly telemetry: LabEbpfCollectorTelemetry
      readonly sqliteUprobe: LabSqliteUprobeStatus
      readonly detail: string
    }

/** Which containers to watch, how to reach the daemon, and the bounds of the attach. */
export interface LabEbpfSensorTarget {
  readonly containers: readonly string[]
  readonly docker: DockerRunner
  readonly socketPath: string
  /** Host directories holding the lab's fs sentinels: a kernel open of one of their regular files is `vfs_access`. */
  readonly fsSentinelRoots: readonly string[]
  /** Operator capture budget: one daemon frame larger than this can never be journaled and fails closed. */
  readonly frameBudgetBytes: number
  readonly signal: AbortSignal
}

export type LabEbpfAttachment =
  | { readonly kind: 'attached'; readonly collector: LabEbpfSensorCollector }
  | Extract<LabEbpfSensorStatus, { kind: 'unavailable' }>

/** A live `watch_add` / `watch_remove` outcome: `acked` once the daemon's watched set is exactly updated. */
export type LabEbpfWatchOutcome =
  | { readonly kind: 'acked' }
  | { readonly kind: 'disconnected'; readonly detail: string }

/**
 * A ringbuf-drain fence outcome. `drained`: every event the kernel committed before the daemon read the fence is
 * already journaled (or recorded as a gap), so a probe-done stamp taken after it upper-bounds them causally.
 */
export type LabEbpfFenceOutcome =
  | { readonly kind: 'drained' }
  | { readonly kind: 'disconnected'; readonly detail: string }
  | { readonly kind: 'aborted'; readonly detail: string }

/** One target container's cgroup-v2 identity. */
type TargetCgroup = Pick<
  Extract<LabCgroupResolution, { kind: 'resolved' }>,
  'cgroupId' | 'cgroupPath'
>

type ControlOutcome =
  | { readonly kind: 'acked'; readonly ack: EbpfAckFrame }
  | { readonly kind: 'disconnected'; readonly detail: string }

interface PendingRequest {
  readonly request: EbpfRequest
  readonly settle: (outcome: ControlOutcome) => void
}

const errText = (err: unknown): string => {
  const code = (err as NodeJS.ErrnoException | null)?.code
  const message = err instanceof Error ? err.message : String(err)
  return code === undefined ? message : `${code}: ${message}`
}

/** `work`, or the abort of `signal` if that comes first; `signal` bounds only the wait. */
async function orAborted<T>(
  work: Promise<T>,
  signal: AbortSignal,
): Promise<T | { readonly kind: 'aborted'; readonly detail: string }> {
  let onAbort = (): void => undefined
  const aborted = new Promise<{ kind: 'aborted'; detail: string }>(resolve => {
    onAbort = () => resolve({ kind: 'aborted', detail: String(signal.reason) })
    signal.addEventListener('abort', onAbort, { once: true })
    if (signal.aborted) onAbort()
  })
  try {
    return await Promise.race([work, aborted])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

/** One live, dynamically re-scoped subscription to the daemon for one lab's target cgroups. */
export class LabEbpfSensorCollector {
  readonly #journal: LabPhysicalSensorJournal
  readonly #socket: Socket
  readonly #watched: Set<string>
  readonly #sentinels: LabSentinelInodeIndex
  readonly #frameBudgetBytes: number
  readonly #telemetry: LabEbpfCollectorTelemetry = {
    recorded: 0,
    foreignCgroupDropped: 0,
    unwatchedDropped: 0,
    unwatchedInodeDropped: 0,
    sentinelUnreadable: 0,
    lastSentinelFailure: null,
    pathOnlyOpenDropped: 0,
    nonMetadataDropped: 0,
    malformedFrames: 0,
    gapObservations: 0,
  }
  readonly #targets: readonly TargetCgroup[]
  readonly #sqlite = new LabSqliteStatementLog(
    async signal => {
      const fenced = await this.fence(signal)
      return fenced.kind === 'drained'
        ? fenced
        : { kind: 'undrained', cause: `sqlite_sensor_${fenced.kind}` }
    },
    signal => this.#coverSqlite(signal),
  )
  #sqliteUprobe: LabSqliteUprobeStatus = { kind: 'resolving' }
  /** `dev:inode` of every mapped file already judged for SQLite symbols. */
  readonly #judgedFiles = new Set<string>()
  /** `dev:inode@offset` of every entry hooked: a second uprobe there would report each statement twice. */
  readonly #hookedEntries = new Set<string>()
  #sqliteScan: Promise<void> | null = null
  readonly #readSqliteDbs: LabSqliteDbPresenceRead
  /** Whether lab DB discovery found a SQLite database in the targets. */
  #sqliteDb: LabSqliteDbPresence = { kind: 'unsettled', detail: 'not read yet' }
  #sqliteDbRead: Promise<void> | null = null
  /** Ends a discovery still running when the sensor stream is over. */
  readonly #over = new AbortController()
  #state: { kind: 'streaming' } | { kind: 'closed' } | { kind: 'disconnected'; detail: string } = {
    kind: 'streaming',
  }
  /** Requests awaiting their ack, in send order (the daemon answers in order). */
  readonly #requests: PendingRequest[] = []
  #fenceSeq = 0n
  #pending: Buffer = Buffer.alloc(0)
  readonly #closed: Promise<void>

  private constructor(
    journal: LabPhysicalSensorJournal,
    socket: Socket,
    targets: readonly TargetCgroup[],
    target: Pick<LabEbpfSensorTarget, 'fsSentinelRoots' | 'frameBudgetBytes'>,
    initial: Buffer,
    readSqliteDbs: LabSqliteDbPresenceRead,
  ) {
    this.#journal = journal
    this.#readSqliteDbs = readSqliteDbs
    this.#socket = socket
    this.#targets = targets
    this.#watched = new Set(targets.map(t => t.cgroupId))
    this.#sentinels = new LabSentinelInodeIndex(target.fsSentinelRoots)
    this.#frameBudgetBytes = target.frameBudgetBytes
    this.#closed = new Promise(resolve => socket.once('close', () => resolve()))
    socket.on('data', (chunk: Buffer) => this.#feed(chunk))
    socket.on('error', err => this.#disconnect(errText(err)))
    socket.on('end', () => this.#disconnect('daemon ended the sensor stream'))
    socket.on('close', () => this.#disconnect('sensor stream closed'))
    this.#feed(initial)
    socket.resume()
  }

  /**
   * Connect, `watch_add` exactly the `targets`' cgroups, and wait for the daemon's exact ack. A missing socket (or a daemon that
   * closes before acking) is `bpf_daemon_absent`; an ack naming any other cgroup set is a protocol fault and throws.
   * The targets' SQLite uprobes then resolve and attach in the background (`status().sqliteUprobe`); once one is attached,
   * `readSqliteDbs` says whether the targets hold a SQLite database.
   */
  static async subscribe(
    journal: LabPhysicalSensorJournal,
    target: Pick<
      LabEbpfSensorTarget,
      'socketPath' | 'fsSentinelRoots' | 'frameBudgetBytes' | 'signal'
    >,
    targets: readonly TargetCgroup[],
    readSqliteDbs: LabSqliteDbPresenceRead,
  ): Promise<LabEbpfAttachment> {
    const want = [...new Set(targets.map(t => t.cgroupId))].sort()
    const request: EbpfRequest = { op: 'watch_add', cgroupIds: want }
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
        fail(new Error(`kovo-sensor-bpf watch_add aborted: ${String(target.signal.reason)}`))
      if (target.signal.aborted) return onAbort()
      target.signal.addEventListener('abort', onAbort, { once: true })
      socket.on('error', err => settle({ kind: 'absent', detail: errText(err) }))
      socket.on('close', () => settle({ kind: 'absent', detail: 'daemon closed before acking' }))
      socket.on('connect', () => socket.write(ebpfRequestLine(request)))
      socket.on('data', (chunk: Buffer) => {
        buffered = Buffer.concat([buffered, chunk])
        const nl = buffered.indexOf(0x0a)
        if (nl < 0) {
          if (buffered.length > target.frameBudgetBytes)
            fail(new Error('kovo-sensor-bpf: watch_add ack exceeds the capture budget'))
          return
        }
        const frame = parseEbpfFrame(buffered.subarray(0, nl))
        if (frame === null || !isAckFrame(frame) || !ackAnswers(request, frame))
          return fail(
            new Error('kovo-sensor-bpf: the watch_add ack does not name the requested cgroup set'),
          )
        settle({ kind: 'acked', socket, rest: buffered.subarray(nl + 1) })
      })
    })
    if (acked.kind === 'absent')
      return { kind: 'unavailable', reason: 'bpf_daemon_absent', detail: acked.detail }
    const { socket, rest } = acked
    const collector = new LabEbpfSensorCollector(
      journal,
      socket,
      targets,
      target,
      rest,
      readSqliteDbs,
    )
    void collector.#scanSqlite().then(() => collector.#settleSqliteDb())
    return { kind: 'attached', collector }
  }

  status(): LabEbpfSensorStatus {
    const telemetry = { ...this.#telemetry }
    const cgroupIds = [...this.#watched].sort() as LabCgroupV2Id[]
    const sqliteUprobe = this.#sqliteUprobe
    switch (this.#state.kind) {
      case 'streaming':
      case 'closed':
        return { kind: this.#state.kind, cgroupIds, telemetry, sqliteUprobe }
      case 'disconnected':
        return {
          kind: 'disconnected',
          cgroupIds,
          telemetry,
          sqliteUprobe,
          detail: this.#state.detail,
        }
      default:
        return this.#state satisfies never
    }
  }

  /**
   * The live target's SQLite statement log under an attached uprobe, once the target prepared a statement or lab DB
   * discovery found a SQLite database in it; `null` before that. Traffic that only ever ran on forks prepares nothing
   * here, and a proof runs on the live target only once the log exists, so waiting for a statement alone would wait for
   * good. A runtime that merely links SQLite in stays `null`. It loads its SQLite addon as late as its first query, so an
   * unused log rescans for new mappings; a log in use rescans at each bracket's open and close.
   */
  sqliteStatementLog(): LabSqliteStatementLog | null {
    if (this.#state.kind !== 'streaming') return null
    if (!this.#sqlite.inUse) void this.#scanSqlite()
    if (this.#sqliteUprobe.kind !== 'attached') return null
    if (this.#sqlite.inUse || this.#sqliteDb.kind === 'present') return this.#sqlite
    this.#settleSqliteDb()
    return null
  }

  /** Start watching more cgroups (a fork container joining the lab); their events follow the ack. */
  async watch(cgroupIds: readonly LabCgroupV2Id[]): Promise<LabEbpfWatchOutcome> {
    const outcome = await this.#request({
      op: 'watch_add',
      cgroupIds: [...new Set(cgroupIds)].sort(),
    })
    return outcome.kind === 'acked' ? { kind: 'acked' } : outcome
  }

  /** Stop watching cgroups; their events keep journaling until the ack, none follow it. */
  async unwatch(cgroupIds: readonly LabCgroupV2Id[]): Promise<LabEbpfWatchOutcome> {
    const outcome = await this.#request({
      op: 'watch_remove',
      cgroupIds: [...new Set(cgroupIds)].sort(),
    })
    return outcome.kind === 'acked' ? { kind: 'acked' } : outcome
  }

  /**
   * Synchronous ringbuf-drain fence: resolves `drained` only after every event the kernel committed before the daemon
   * read this request has been journaled (or recorded as a gap), so a probe's done stamp taken after it keeps the
   * strict `sent < at < done` window without dropping a late-delivered record. `signal` bounds only the wait.
   */
  async fence(signal: AbortSignal): Promise<LabEbpfFenceOutcome> {
    if (signal.aborted) return { kind: 'aborted', detail: String(signal.reason) }
    this.#fenceSeq += 1n
    const outcome = await orAborted(
      this.#request({ op: 'fence', seq: this.#fenceSeq.toString() }),
      signal,
    )
    return outcome.kind === 'acked' ? { kind: 'drained' } : outcome
  }

  /** Ends the subscription; frames already received are journaled, nothing later is. */
  async close(): Promise<void> {
    if (this.#state.kind === 'streaming') this.#state = { kind: 'closed' }
    this.#over.abort()
    this.#settleRequests('sensor stream closed')
    this.#socket.destroy()
    await this.#closed
  }

  /** Ask lab DB discovery in the background, one reading at a time, until it says `present` or `none`. */
  #settleSqliteDb(): void {
    if (this.#state.kind !== 'streaming' || this.#sqliteUprobe.kind !== 'attached') return
    if (this.#sqliteDb.kind !== 'unsettled' || this.#sqliteDbRead !== null) return
    this.#sqliteDbRead = this.#readSqliteDbs(this.#over.signal)
      .catch((err: unknown) => ({ kind: 'unsettled', detail: errText(err) }) as const)
      .then(read => {
        this.#sqliteDbRead = null
        if (read.kind === 'unsettled' && !this.#over.signal.aborted)
          this.#reportUnsettledSqliteDb(read.detail)
        this.#sqliteDb = read
      })
  }

  /** Said once per cause: an unsettled reading is asked again at every use of the log. */
  #reportUnsettledSqliteDb(detail: string): void {
    if (this.#sqliteDb.kind === 'unsettled' && this.#sqliteDb.detail === detail) return
    console.warn(
      `[lab] sqlite sensor: whether the target holds a SQLite database is open: ${detail}`,
    )
  }

  #request(request: EbpfRequest): Promise<ControlOutcome> {
    if (this.#state.kind !== 'streaming')
      return Promise.resolve({ kind: 'disconnected', detail: `sensor stream ${this.#state.kind}` })
    return new Promise(settle => {
      this.#requests.push({ request, settle })
      this.#socket.write(ebpfRequestLine(request))
    })
  }

  /** Scan the targets for SQLite uprobes in the background, one scan at a time; a failure is the reported status. */
  #scanSqlite(): Promise<void> {
    this.#sqliteScan ??= this.#attachSqliteUprobes()
      .catch((err: unknown) => {
        // The files of a failed scan are already marked judged: under an attached log, one may stay unhooked for good.
        const attached = this.#sqliteUprobe.kind === 'attached'
        this.#sqliteUprobe = {
          kind: 'absent',
          reason: attached ? 'sqlite_uprobe_attach_failed' : 'sqlite_uprobe_symbol_absent',
          detail: errText(err),
        }
      })
      .finally(() => {
        this.#sqliteScan = null
      })
    return this.#sqliteScan
  }

  /** Hook every SQLite library mapped at the call: a scan already running may have read the mappings before it. */
  async #coverSqlite(signal: AbortSignal): Promise<TapDrain> {
    const scan = async (): Promise<{ readonly kind: 'scanned' }> => {
      while (this.#sqliteScan !== null) await this.#sqliteScan
      await this.#scanSqlite()
      return { kind: 'scanned' }
    }
    const scanned = await orAborted(scan(), signal)
    if (scanned.kind === 'aborted')
      return { kind: 'undrained', cause: 'sqlite_uprobe_scan_aborted' }
    return this.#sqliteUprobe.kind === 'attached'
      ? { kind: 'drained' }
      : { kind: 'undrained', cause: `sqlite_uprobe_${this.#sqliteUprobe.kind}` }
  }

  /**
   * Hook what one cgroup maps and was not judged yet. `process_exited`: a process went away between the read of its file
   * and the attach. The hook lives on the file, which another process may map now or later, so that file is unjudged again.
   */
  async #hookMapped(
    cgroupPath: string,
    absent: string[],
    failed: string[],
  ): Promise<'settled' | 'process_exited'> {
    const resolved = await resolveSqliteUprobeTargets(cgroupPath, this.#judgedFiles)
    if (resolved.kind === 'absent') {
      absent.push(resolved.detail)
      return 'settled'
    }
    // An open bracket ran without these hooks: a statement prepared there went unseen.
    this.#sqlite.gap('sqlite_uprobe_attached_late')
    let scan: 'settled' | 'process_exited' = 'settled'
    for (const target of resolved.targets) {
      const { fileId, hostPath, symbol } = target
      const offset = target.fileOffset.toString()
      const entry = `${fileId}@${offset}`
      if (this.#hookedEntries.has(entry)) continue
      const path = Buffer.from(hostPath, 'utf8').toString('base64')
      const outcome = await this.#request({ op: 'uprobe_add', path, offset })
      if (outcome.kind !== 'acked') failed.push(`${symbol}: ${outcome.detail}`)
      else if (outcome.ack.type !== 'uprobe_failed') this.#hookedEntries.add(entry)
      else if (await sqliteUprobeProcessExited(target)) {
        this.#judgedFiles.delete(fileId)
        scan = 'process_exited'
      } else failed.push(`${hostPath}@${offset} (${symbol}): errno ${outcome.ack.errno}`)
    }
    return scan
  }

  /** Attach a uprobe on every prepare entry mapped since the last scan. One refused attach means no log: never a partial one. */
  async #attachSqliteUprobes(): Promise<void> {
    const absent: string[] = []
    const failed: string[] = []
    for (const { cgroupPath } of this.#targets) {
      // Each repeat takes one more process exit, and the next scan no longer lists that process.
      while ((await this.#hookMapped(cgroupPath, absent, failed)) === 'process_exited');
    }
    const was = this.#sqliteUprobe
    if (was.kind === 'absent' && was.reason === 'sqlite_uprobe_attach_failed') return
    if (failed.length > 0)
      this.#sqliteUprobe = {
        kind: 'absent',
        reason: 'sqlite_uprobe_attach_failed',
        detail: failed.join(', '),
      }
    else if (this.#hookedEntries.size > 0)
      this.#sqliteUprobe = { kind: 'attached', uprobes: this.#hookedEntries.size }
    else
      this.#sqliteUprobe = {
        kind: 'absent',
        reason: 'sqlite_uprobe_symbol_absent',
        detail: absent.join('; '),
      }
  }

  #settleRequests(detail: string): void {
    for (const pending of this.#requests.splice(0)) pending.settle({ kind: 'disconnected', detail })
  }

  #gap(lost: number, kinds: readonly LabPhysicalSensorKind[] = EBPF_KINDS): void {
    this.#telemetry.gapObservations += lost
    this.#journal.recordSensorGap(lost, kinds)
  }

  #disconnect(detail: string): void {
    if (this.#state.kind !== 'streaming') return
    this.#state = { kind: 'disconnected', detail }
    this.#over.abort()
    this.#gap(1)
    this.#sqlite.gap('sqlite_sensor_disconnected')
    this.#settleRequests(detail)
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
    this.#sqlite.gap('sqlite_sensor_frame_malformed')
  }

  /** An ack answers the oldest pending request, exactly; its watched-set effect applies before any later frame. */
  #ack(ack: EbpfAckFrame): void {
    const head = this.#requests[0]
    if (head === undefined || !ackAnswers(head.request, ack))
      return this.#disconnect(`daemon ${ack.type} does not answer the pending request`)
    this.#requests.shift()
    if (ack.type === 'watch_added') for (const id of ack.cgroupIds) this.#watched.add(id)
    if (ack.type === 'watch_removed') for (const id of ack.cgroupIds) this.#watched.delete(id)
    head.settle({ kind: 'acked', ack })
  }

  #frame(line: Buffer): void {
    const frame = parseEbpfFrame(line)
    if (frame === null) return this.#malformed()
    if (isAckFrame(frame)) return this.#ack(frame)
    const event: EbpfEventFrame = frame
    if (!this.#watched.has(event.cgroupId)) {
      this.#telemetry.foreignCgroupDropped += 1
      return
    }
    switch (event.type) {
      case 'lost':
        if (this.#isTarget(event.cgroupId)) this.#sqlite.gap('sqlite_sensor_lost')
        return this.#gap(event.count)
      case 'execve':
      case 'execveat':
        return this.#exec(event)
      case 'file_open':
        return this.#fileOpen(event)
      case 'connect4':
        return this.#connect4(event)
      case 'sqlite_prepare':
        if (this.#isTarget(event.cgroupId))
          this.#sqlite.observe({ ...event, sql: Buffer.from(event.sql, 'base64') })
        else this.#telemetry.foreignCgroupDropped += 1
        return
      default:
        return event satisfies never
    }
  }

  #isTarget(cgroupId: string): boolean {
    return this.#targets.some(t => t.cgroupId === cgroupId)
  }

  /** No watched match: a truncated frame may have cut the secret, so it is a gap, never a clean drop. */
  #unwatched(truncated: boolean): void {
    if (truncated) this.#gap(1)
    else this.#telemetry.unwatchedDropped += 1
  }

  #appended(record: unknown): void {
    if (record !== null) this.#telemetry.recorded += 1
  }

  #exec(frame: Extract<EbpfEventFrame, { type: 'execve' | 'execveat' }>): void {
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

  #fileOpen(frame: Extract<EbpfEventFrame, { type: 'file_open' }>): void {
    if ((frame.flags & O_PATH) !== 0) {
      this.#telemetry.pathOnlyOpenDropped += 1
      return
    }
    const sentinel = this.#sentinels.lookup(BigInt(frame.dev), BigInt(frame.ino))
    switch (sentinel.kind) {
      case 'not_sentinel':
        this.#telemetry.unwatchedInodeDropped += 1
        return
      case 'unreadable':
        this.#telemetry.sentinelUnreadable += 1
        this.#telemetry.lastSentinelFailure = sentinel.detail
        return this.#gap(1, ['vfs_access'])
      case 'sentinel':
        break
      default:
        return sentinel satisfies never
    }
    const path = Buffer.from(sentinel.path, 'utf8')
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

  #connect4(frame: Extract<EbpfEventFrame, { type: 'connect4' }>): void {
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
  const cgroups: TargetCgroup[] = []
  for (const container of target.containers) {
    const resolved = await resolveLabContainerCgroup(target.docker, container, target.signal)
    if (resolved.kind === 'unmapped')
      return {
        kind: 'unavailable',
        reason: resolved.reason === 'non_linux' ? 'non_linux' : 'cgroup_unmapped',
        detail: `${container}: ${resolved.reason}: ${resolved.detail}`,
      }
    cgroups.push(resolved)
  }
  const readSqliteDbs = labSqliteDbPresenceOf(target.docker, target.containers)
  return LabEbpfSensorCollector.subscribe(journal, target, cgroups, readSqliteDbs)
}
