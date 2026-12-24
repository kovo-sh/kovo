/**
 * Sealed host-side physical sensor envelopes for a lab: every mail the mock SMTP inbox accepts, every request the
 * mock HTTP / webhook sink journals, and every watched exec / open / metadata connect the host eBPF collector
 * (`lab-ebpf-sensor-collector.ts`) observes becomes one {@link LabPhysicalSensorRecord} in ONE shared journal, so
 * `hostOrder` is a single strictly monotonic host order across every sensor (a blind command execution orders
 * against a webhook). A sensor that loses observations records a gap, which truncates its own kind like an eviction.
 * Status is per kind (`envelopeFor(kind)`): one kind's truncation never poisons another kind's envelope or silence.
 *
 * Bounds: every sensor kind has its own {@link CaptureRing}, each charged with the operator capture budget (itself
 * validated against the registered `CAPTURED_WIRE_VAULT_MAX_BYTES` ceiling), so a flood of one kind never evicts
 * another. Evictions and oversize rejections are counted per kind, and a query that could only have been answered by an
 * evicted record raises `SEED_RECIPE_DRIFT` instead of returning a partial list.
 *
 * Content is never stored: each record carries the canonical SHA-256 of the observed bytes (HMAC-ready: a keyed seal
 * can be layered over the same canonical digest) plus the SHA-256 digests of every host-watched secret whose exact bytes
 * occur in that content. `hostOrder` is process-scoped: a `LabExternalServicesHost.load()` opens a new journal epoch.
 * Every record is also stamped with the ONE shared {@link HostOrderClock} (`orderEpochId` + `monotonicNs`) that the
 * process's `HostFactLog` uses, so sensor records and wire exchanges order on one host clock.
 */
import { createHash, randomUUID } from 'node:crypto'
import type { Socket } from 'node:net'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import {
  sensorSilenceControl,
  signSensorFactEnvelope,
  type HostOrderClock,
  type HostOrderStamp,
  type LabPhysicalSensorKind,
  type LabPhysicalSensorRecord,
  type LabSensorContent,
  type LabSensorPeer,
  type LabSensorRecordBase,
  type OrderEpochId,
  type SensorCaptureStatus,
  type SensorKindEnvelope,
  type SensorSilenceControl,
  type SignedSensorFactEnvelope,
} from '../../core/ports/kernel-host-ports.ts'
import { CaptureRing } from './ext-mock-http.ts'
import type { CaptureRingTelemetry } from './ext-mock-http.ts'

export type {
  LabPhysicalSensorKind,
  LabPhysicalSensorRecord,
  LabSensorContent,
  LabSensorPeer,
} from '../../core/ports/kernel-host-ports.ts'

type HostSealedField = keyof LabSensorRecordBase
type DraftOf<R> = R extends LabPhysicalSensorRecord
  ? Omit<R, Exclude<HostSealedField, 'peer'>>
  : never
/** The sensor-specific part of a record; the journal seals order, epoch, time, content digest and secret digests. */
export type LabPhysicalSensorDraft = DraftOf<LabPhysicalSensorRecord>

/** What the sensor observed: the raw bytes (digested, never stored), or why there are none. */
export type LabSensorObservation =
  | { readonly kind: 'bytes'; readonly bytes: Buffer }
  | Exclude<LabSensorContent, { kind: 'digest' }>

const sha256Hex = (bytes: Buffer | string): string =>
  createHash('sha256').update(bytes).digest('hex')

/** Kernel-attested peer of an accepted listener socket (AF_UNIX sockets have no remote address). */
export function sensorPeerOf(socket: Socket): LabSensorPeer {
  const peerIp = socket.remoteAddress
  return peerIp === undefined ? { kind: 'unix_socket_relay' } : { kind: 'loopback_tcp', peerIp }
}

const NS_PER_MS = 1_000_000

/** {@link HostOrderClock} over a runtime's monotonic clock: one random epoch, strictly increasing nanosecond readings. */
class MonotonicHostOrderClock implements HostOrderClock {
  readonly orderEpochId = randomUUID() as OrderEpochId
  readonly #runtime: HostRuntime
  #lastNs = -1n

  constructor(runtime: HostRuntime) {
    this.#runtime = runtime
  }

  stamp(): HostOrderStamp {
    const now = BigInt(Math.round(this.#runtime.monotonicNow() * NS_PER_MS))
    this.#lastNs = now > this.#lastNs ? now : this.#lastNs + 1n
    return { orderEpochId: this.orderEpochId, monotonicNs: this.#lastNs.toString() }
  }
}

/** A host order clock scoped to `runtime` (one run): its own epoch, so its stamps never order against another clock's. */
export function createHostOrderClock(runtime: HostRuntime): HostOrderClock {
  return new MonotonicHostOrderClock(runtime)
}

type SensorRings = {
  readonly [K in LabPhysicalSensorKind]: CaptureRing<LabPhysicalSensorRecord>
}

const SENSOR_KINDS: { readonly [K in LabPhysicalSensorKind]: K } = {
  smtp_delivery: 'smtp_delivery',
  webhook_delivery: 'webhook_delivery',
  vfs_access: 'vfs_access',
  db_wire_ast: 'db_wire_ast',
  net_sinkhole: 'net_sinkhole',
  host_exec_observer: 'host_exec_observer',
}
/** Every physical sensor kind, each with its own ring, status and envelope (compile-time exhaustive). */
export const LAB_PHYSICAL_SENSOR_KINDS: readonly LabPhysicalSensorKind[] = Object.freeze(
  Object.values(SENSOR_KINDS),
)

let processClock: HostOrderClock | null = null

/** The ONE shared host order clock of this process (a new process opens a new `orderEpochId`). */
export function processHostOrderClock(): HostOrderClock {
  processClock ??= createHostOrderClock(liveHostRuntime)
  return processClock
}

/** A run's order clock: the process one its lab sensors stamp on, or a run-scoped one over an injected runtime. */
export function runHostOrderClock(runtime: HostRuntime): HostOrderClock {
  return runtime === liveHostRuntime ? processHostOrderClock() : createHostOrderClock(runtime)
}

/** A canonical decimal ns reading as a bigint (`null`: not canonical). */
function canonicalNs(raw: string): bigint | null {
  if (raw.length === 0 || (raw.length > 1 && raw[0] === '0')) return null
  for (const c of raw) if (c < '0' || c > '9') return null
  return BigInt(raw)
}

/** One lab's shared physical sensor journal: one bounded ring per sensor kind under one host order. */
export class LabPhysicalSensorJournal {
  readonly #rings: SensorRings
  readonly #nowMs: () => number
  readonly #clock: HostOrderClock
  readonly #watched = new Map<string, Buffer>()
  /** Kinds whose sensor lost observations before they reached the journal (sticky: truncates the kind). */
  readonly #gapped = new Set<LabPhysicalSensorKind>()
  /** Per kind: the host-order ns of its latest loss (gap, eviction, collapse, oversize drop) and the losses stamped. */
  readonly #lastLossNs = new Map<LabPhysicalSensorKind, bigint>()
  readonly #lossesStamped = new Map<LabPhysicalSensorKind, number>()
  #lastHostOrder = 0

  constructor(captureBudgetBytes: number, nowMs: () => number, clock: HostOrderClock) {
    const ring = (kind: LabPhysicalSensorKind): CaptureRing<LabPhysicalSensorRecord> =>
      new CaptureRing(`physical_sensor.${kind}`, captureBudgetBytes, record => [record.kind])
    this.#rings = {
      smtp_delivery: ring('smtp_delivery'),
      webhook_delivery: ring('webhook_delivery'),
      vfs_access: ring('vfs_access'),
      db_wire_ast: ring('db_wire_ast'),
      net_sinkhole: ring('net_sinkhole'),
      host_exec_observer: ring('host_exec_observer'),
    }
    this.#nowMs = nowMs
    this.#clock = clock
  }

  /** The shared order epoch stamped on every record of this journal. */
  get orderEpochId(): OrderEpochId {
    return this.#clock.orderEpochId
  }

  /** Host-only: watch a secret's exact bytes in every later observation; returns its SHA-256 digest. */
  watchSecret(secret: string): string {
    if (secret.length === 0)
      throw new Error('physical sensor journal: a watched secret must be non-empty')
    const digest = sha256Hex(secret)
    this.#watched.set(digest, Buffer.from(secret, 'utf8'))
    return digest
  }

  /** Host-only: SHA-256 digests (sorted) of every watched secret whose exact bytes occur in `bytes`. */
  watchedSecretDigestsIn(bytes: Buffer): string[] {
    return [...this.#watched]
      .filter(([, secret]) => bytes.includes(secret))
      .map(([digest]) => digest)
      .sort()
  }

  /**
   * Host-only: a sensor lost observations before they reached the journal (a dropped stream, an unparseable frame,
   * a kernel ring-buffer overrun) of any of `kinds`. Sticky like an eviction: absence of those kinds is never `silent`
   * again.
   */
  recordSensorGap(lost: number, kinds: readonly LabPhysicalSensorKind[]): void {
    if (!Number.isSafeInteger(lost) || lost < 1)
      throw new Error(
        `physical sensor journal: a sensor gap must lose >= 1 observation (got ${lost})`,
      )
    const at = BigInt(this.#clock.stamp().monotonicNs)
    for (const kind of kinds) {
      this.#gapped.add(kind)
      this.#lastLossNs.set(kind, at)
    }
  }

  /** Ring losses (evictions, collapses, oversize drops) of one kind, as its ring counts them. */
  #ringLosses(kind: LabPhysicalSensorKind): number {
    const t = this.#rings[kind].telemetry()
    return t.evictedEntries + t.tombstonesCollapsed + t.rejectedOversize
  }

  /** Stamps the ring losses `append` just caused at `at` (no later than the append that lost them). */
  #stampRingLosses(kind: LabPhysicalSensorKind, at: bigint): void {
    const lost = this.#ringLosses(kind)
    if (lost === (this.#lossesStamped.get(kind) ?? 0)) return
    this.#lossesStamped.set(kind, lost)
    this.#lastLossNs.set(kind, at)
  }

  /** Seal and append one observation; `null` (counted) when the record alone exceeds the capture budget. */
  record(
    draft: LabPhysicalSensorDraft,
    observed: LabSensorObservation,
  ): LabPhysicalSensorRecord | null {
    const timestampMs = this.#nowMs()
    const { orderEpochId, monotonicNs } = this.#clock.stamp()
    const content: LabSensorContent =
      observed.kind === 'bytes'
        ? { kind: 'digest', sha256: sha256Hex(observed.bytes), bytes: observed.bytes.length }
        : observed
    const watchedSecretDigests =
      observed.kind === 'bytes' ? this.watchedSecretDigestsIn(observed.bytes) : []
    const sealed: LabPhysicalSensorRecord = {
      ...draft,
      hostOrder: this.#lastHostOrder + 1,
      orderEpochId,
      monotonicNs,
      timestampMs,
      content,
      watchedSecretDigests,
    }
    const bytes = Buffer.byteLength(JSON.stringify(sealed))
    const appended = this.#rings[draft.kind].append(bytes, () => sealed)
    this.#stampRingLosses(draft.kind, BigInt(monotonicNs))
    if (appended === null) return null
    this.#lastHostOrder = sealed.hostOrder
    return sealed
  }

  /** Host-only: retained records of one sensor kind in host order; a possibly evicted match raises drift. */
  records<K extends LabPhysicalSensorKind>(
    kind: K,
  ): Array<Extract<LabPhysicalSensorRecord, { kind: K }>> {
    const isKind = (
      r: LabPhysicalSensorRecord,
    ): r is Extract<LabPhysicalSensorRecord, { kind: K }> => r.kind === kind
    return this.#rings[kind].query(isKind, kind).filter(isKind)
  }

  /** Capture telemetry summed over every kind's ring. */
  telemetry(): CaptureRingTelemetry {
    const total: CaptureRingTelemetry = {
      evictedEntries: 0,
      evictedBytes: 0,
      rejectedOversize: 0,
      tombstonesCollapsed: 0,
    }
    for (const ring of Object.values(this.#rings)) {
      const t = ring.telemetry()
      total.evictedEntries += t.evictedEntries
      total.evictedBytes += t.evictedBytes
      total.rejectedOversize += t.rejectedOversize
      total.tombstonesCollapsed += t.tombstonesCollapsed
    }
    return total
  }

  /**
   * Capture status of one sensor kind. Sticky: one eviction, tombstone collapse, oversize drop or sensor gap truncates
   * that kind for good, and no other kind (a truncated DB wire tap never poisons the exec observer's silence).
   */
  status(kind: LabPhysicalSensorKind): SensorCaptureStatus {
    const t = this.#rings[kind].telemetry()
    const lost = t.evictedEntries + t.tombstonesCollapsed + t.rejectedOversize
    return lost > 0 || this.#gapped.has(kind) ? 'truncated' : 'complete'
  }

  /** Host-only: one sensor kind's retained records (host order) under the journal's epoch, with that kind's status. */
  envelopeFor<K extends LabPhysicalSensorKind>(kind: K): SensorKindEnvelope<K> {
    const isKind = (
      r: LabPhysicalSensorRecord,
    ): r is Extract<LabPhysicalSensorRecord, { kind: K }> => r.kind === kind
    const records = this.#rings[kind].query(() => true, null).filter(isKind)
    return Object.freeze({
      orderEpochId: this.orderEpochId,
      sensor: kind,
      status: this.status(kind),
      records,
    })
  }

  /**
   * Host-only: `envelopeFor(kind)` whose status covers only losses stamped at or after `from` (a host watch opened on
   * this journal's order clock). A loss stamped before `from` lost only observations made before it, so it cannot hide
   * a record of the watch. Fails closed to the sticky run-wide status on a foreign epoch, a non-canonical `from`, or a
   * ring loss the journal did not stamp.
   */
  envelopeSince<K extends LabPhysicalSensorKind>(
    kind: K,
    from: HostOrderStamp,
  ): SensorKindEnvelope<K> {
    const env = this.envelopeFor(kind)
    if (env.status === 'complete' || from.orderEpochId !== this.orderEpochId) return env
    const fromNs = canonicalNs(from.monotonicNs)
    if (fromNs === null) return env
    if (this.#ringLosses(kind) !== (this.#lossesStamped.get(kind) ?? 0)) return env
    const lastLoss = this.#lastLossNs.get(kind)
    if (lastLoss === undefined || lastLoss >= fromNs) return env
    return Object.freeze({ ...env, status: 'complete' })
  }

  /** Host-only: one kind's digest-only envelope sealed with the host signing key. */
  seal(kind: LabPhysicalSensorKind, signingKey: string): SignedSensorFactEnvelope {
    return signSensorFactEnvelope(this.envelopeFor(kind), signingKey)
  }

  /** Host-only: silence control over one sensor kind's own capture; truncated or unread is never `silent`. */
  silenceControl(sensor: LabPhysicalSensorKind, watchedSecretDigest: string): SensorSilenceControl {
    return sensorSilenceControl(this.envelopeFor(sensor), watchedSecretDigest)
  }
}
