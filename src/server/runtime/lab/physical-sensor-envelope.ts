/**
 * Sealed host-side physical sensor envelopes for a lab: every VFS access the unprivileged inotify watcher observes on the
 * dual-slot FS sentinels, every mail the mock SMTP inbox accepts, and every request the mock HTTP / webhook sink
 * journals becomes one {@link LabPhysicalSensorRecord} in ONE shared journal, so `hostOrder` is a single strictly
 * monotonic host order across all three sensors (a blind email / webhook readback can be ordered against a VFS read).
 *
 * Bounds: the journal is a {@link CaptureRing} charged with the operator capture budget (itself validated against the
 * registered `CAPTURED_WIRE_VAULT_MAX_BYTES` ceiling); evictions and oversize rejections are counted, and a query that
 * could only have been answered by an evicted record raises `SEED_RECIPE_DRIFT` instead of returning a partial list.
 *
 * Content is never stored: each record carries the canonical SHA-256 of the observed bytes (HMAC-ready: a keyed seal
 * can be layered over the same canonical digest) plus the SHA-256 digests of every host-watched secret whose exact bytes
 * occur in that content. `hostOrder` is process-scoped: a `LabExternalServicesHost.load()` opens a new journal epoch.
 */
import { createHash } from 'node:crypto'
import type { Socket } from 'node:net'
import { CaptureRing } from './ext-mock-http.ts'
import type { CaptureRingTelemetry } from './ext-mock-http.ts'
import type { LabFsSentinelDualSlot } from './fs-sentinel-snapshot.ts'

/** Inotify-observed VFS operation on a dual-slot sentinel entry. */
export type VfsSensorOp = 'open_read' | 'create' | 'modify' | 'unlink' | 'rename'

/** Who delivered the observation, as the host kernel attests it (never a target-supplied claim). */
export type LabSensorPeer =
  /** A `127.0.0.1` listener: the accepted socket's remote address. */
  | { readonly kind: 'loopback_tcp'; readonly peerIp: string }
  /** A relayed AF_UNIX listener: the kernel attests no peer address. */
  | { readonly kind: 'unix_socket_relay' }
  /** A write through the bind-mounted host sentinel dir. */
  | { readonly kind: 'bind_mount'; readonly hostDir: string }

/** Canonical content of one observation (digest only; the bytes never enter the journal). */
export type LabSensorContent =
  | { readonly kind: 'digest'; readonly sha256: string; readonly bytes: number }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unread'; readonly reason: 'oversized' | 'non_regular' | 'read_failed' }

interface SensorRecordBase {
  /** Strictly monotonic across every sensor sharing the journal. */
  readonly hostOrder: number
  readonly timestampMs: number
  readonly peer: LabSensorPeer
  readonly content: LabSensorContent
  /** SHA-256 of every watched secret whose exact bytes occur in the observed content (sorted, unique). */
  readonly watchedSecretDigests: readonly string[]
}

export type LabPhysicalSensorRecord =
  | (SensorRecordBase & {
      readonly kind: 'vfs_access'
      readonly op: VfsSensorOp
      readonly slot: LabFsSentinelDualSlot
      /** Entry name relative to the slot (the slot name itself for file slots). */
      readonly entry: string
    })
  | (SensorRecordBase & {
      readonly kind: 'smtp_delivery'
      readonly mailSeq: number
      readonly mailFrom: string
      readonly rcptTo: readonly string[]
    })
  | (SensorRecordBase & {
      readonly kind: 'webhook_delivery'
      readonly exchangeSeq: number
      readonly method: string
      readonly path: string
    })

export type LabPhysicalSensorKind = LabPhysicalSensorRecord['kind']

type HostSealedField = keyof SensorRecordBase
type DraftOf<R> = R extends LabPhysicalSensorRecord
  ? Omit<R, Exclude<HostSealedField, 'peer'>>
  : never
/** The sensor-specific part of a record; the journal seals order, time, content digest and secret digests. */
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

/** One lab's shared, bounded physical sensor journal. */
export class LabPhysicalSensorJournal {
  readonly #ring: CaptureRing<LabPhysicalSensorRecord>
  readonly #nowMs: () => number
  readonly #watched = new Map<string, Buffer>()

  constructor(captureBudgetBytes: number, nowMs: () => number) {
    this.#ring = new CaptureRing('physical_sensor', captureBudgetBytes, record => [record.kind])
    this.#nowMs = nowMs
  }

  /** The operator capture budget; also the per-observation content read bound for file sensors. */
  get captureBudgetBytes(): number {
    return this.#ring.budgetBytes
  }

  /** Host-only: watch a secret's exact bytes in every later observation; returns its SHA-256 digest. */
  watchSecret(secret: string): string {
    if (secret.length === 0)
      throw new Error('physical sensor journal: a watched secret must be non-empty')
    const digest = sha256Hex(secret)
    this.#watched.set(digest, Buffer.from(secret, 'utf8'))
    return digest
  }

  /** Seal and append one observation; `null` (counted) when the record alone exceeds the capture budget. */
  record(
    draft: LabPhysicalSensorDraft,
    observed: LabSensorObservation,
  ): LabPhysicalSensorRecord | null {
    const timestampMs = this.#nowMs()
    const content: LabSensorContent =
      observed.kind === 'bytes'
        ? { kind: 'digest', sha256: sha256Hex(observed.bytes), bytes: observed.bytes.length }
        : observed
    const watchedSecretDigests =
      observed.kind === 'bytes'
        ? [...this.#watched]
            .filter(([, secret]) => observed.bytes.includes(secret))
            .map(([digest]) => digest)
            .sort()
        : []
    const seal = (hostOrder: number): LabPhysicalSensorRecord => ({
      ...draft,
      hostOrder,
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
}
