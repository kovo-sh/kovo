/**
 * Sealed host-side physical sensor envelopes for a lab: every mail the mock SMTP inbox accepts, every request the
 * mock HTTP / webhook sink journals, and every watched exec / open / metadata connect the host eBPF collector
 * (`lab-ebpf-sensor-collector.ts`) observes becomes one {@link LabPhysicalSensorRecord} in ONE shared journal, so
 * `hostOrder` is a single strictly monotonic host order across every sensor (a blind command execution orders
 * against a webhook). A sensor that loses observations records a gap, which truncates the envelope like an eviction.
 *
 * Bounds: the journal is a {@link CaptureRing} charged with the operator capture budget (itself validated against the
 * registered `CAPTURED_WIRE_VAULT_MAX_BYTES` ceiling); evictions and oversize rejections are counted, and a query that
 * could only have been answered by an evicted record raises `SEED_RECIPE_DRIFT` instead of returning a partial list.
 *
 * Content is never stored: each record carries the canonical SHA-256 of the observed bytes (HMAC-ready: a keyed seal
 * can be layered over the same canonical digest) plus the SHA-256 digests of every host-watched secret whose exact bytes
 * occur in that content. `hostOrder` is process-scoped: a `LabExternalServicesHost.load()` opens a new journal epoch.
 * Every record is also stamped with the ONE shared {@link HostOrderClock} (`orderEpochId` + `monotonicNs`) that the
 * process's `HostFactLog` uses, so sensor records and wire exchanges order on one host clock.
 */
import { createHash, randomUUID } from 'node:crypto'
import type { Socket } from 'node:net'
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
  type SensorFactEnvelope,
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

/** Live {@link HostOrderClock}: one random epoch, strictly increasing `process.hrtime.bigint()` readings. */
class MonotonicHostOrderClock implements HostOrderClock {
  readonly orderEpochId = randomUUID() as OrderEpochId
  #lastNs = -1n

  stamp(): HostOrderStamp {
    const now = process.hrtime.bigint()
    this.#lastNs = now > this.#lastNs ? now : this.#lastNs + 1n
    return { orderEpochId: this.orderEpochId, monotonicNs: this.#lastNs.toString() }
  }
}

let processClock: HostOrderClock | null = null

/** The ONE shared host order clock of this process (a new process opens a new `orderEpochId`). */
export function processHostOrderClock(): HostOrderClock {
  processClock ??= new MonotonicHostOrderClock()
  return processClock
}

/** One lab's shared, bounded physical sensor journal. */
export class LabPhysicalSensorJournal {
  readonly #ring: CaptureRing<LabPhysicalSensorRecord>
  readonly #nowMs: () => number
  readonly #clock: HostOrderClock
  readonly #watched = new Map<string, Buffer>()
  /** Observations a sensor reported as lost before they reached the journal (sticky: truncates the envelope). */
  #sensorGaps = 0

  constructor(captureBudgetBytes: number, nowMs: () => number, clock: HostOrderClock) {
    this.#ring = new CaptureRing('physical_sensor', captureBudgetBytes, record => [record.kind])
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
   * a kernel ring-buffer overrun). Sticky like an eviction: absence over this journal is never `silent` again.
   */
  recordSensorGap(lost: number): void {
    if (!Number.isSafeInteger(lost) || lost < 1)
      throw new Error(
        `physical sensor journal: a sensor gap must lose >= 1 observation (got ${lost})`,
      )
    this.#sensorGaps += lost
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
    const seal = (hostOrder: number): LabPhysicalSensorRecord => ({
      ...draft,
      hostOrder,
      orderEpochId,
      monotonicNs,
      timestampMs,
      content,
      watchedSecretDigests,
    })
    const bytes = Buffer.byteLength(JSON.stringify(seal(this.#ring.peekNextSeq())))
    const seq = this.#ring.append(bytes, seal)
    return seq === null ? null : this.#ring.get(seq)
  }

  /** Host-only: retained records of one sensor kind in host order; a possibly evicted match raises drift. */
  records<K extends LabPhysicalSensorKind>(
    kind: K,
  ): Array<Extract<LabPhysicalSensorRecord, { kind: K }>> {
    const isKind = (
      r: LabPhysicalSensorRecord,
    ): r is Extract<LabPhysicalSensorRecord, { kind: K }> => r.kind === kind
    return this.#ring.query(isKind, kind).filter(isKind)
  }

  telemetry(): CaptureRingTelemetry {
    return this.#ring.telemetry()
  }

  /** Sticky: telemetry only grows, so one eviction, tombstone collapse, oversize drop or sensor gap truncates for good. */
  status(): SensorCaptureStatus {
    const t = this.#ring.telemetry()
    return t.evictedEntries + t.tombstonesCollapsed + t.rejectedOversize + this.#sensorGaps > 0
      ? 'truncated'
      : 'complete'
  }

  /** Host-only: every retained record (host order) under the journal's epoch and sticky capture status. */
  envelope(): SensorFactEnvelope {
    const records = this.#ring.query(() => true, null)
    return Object.freeze({ orderEpochId: this.orderEpochId, status: this.status(), records })
  }

  /** Host-only: the digest-only envelope sealed with the host signing key. */
  seal(signingKey: string): SignedSensorFactEnvelope {
    return signSensorFactEnvelope(this.envelope(), signingKey)
  }

  /** Host-only: silence control for one sensor kind; truncated or unread captures are never `silent`. */
  silenceControl(sensor: LabPhysicalSensorKind, watchedSecretDigest: string): SensorSilenceControl {
    return sensorSilenceControl(this.envelope(), sensor, watchedSecretDigest)
  }
}
