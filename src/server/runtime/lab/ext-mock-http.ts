/**
 * c57 M2 host-side external-party services: bounded capture ring + HTTP / webhook capture sink.
 *
 * Every byte a lab target sends to an external-party mock is untrusted. Captures land in a FIFO {@link CaptureRing}
 * whose retained bytes (plus its eviction tombstones) never exceed the operator capture budget, itself clamped to the
 * registered `CAPTURED_WIRE_VAULT_MAX_BYTES` physical ceiling. Evictions are counted (never silent), and a host query
 * that could only have been satisfied by an evicted capture raises the typed {@link SeedRecipeDriftError} instead of
 * returning an empty result.
 *
 * The sink is a pure request -> reply handler: `lab-external-host.ts` owns the listeners. Its journal queries are host
 * in-process only and have no HTTP route.
 */
import { z } from 'zod'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { LabPhysicalSensorJournal, LabSensorPeer } from './physical-sensor-envelope.ts'

/** One request a lab target sent to an external-party listener (body already bounded by the listener). */
export interface ExtHttpRequest {
  method: string
  /** Request target exactly as received (`pathname` + `search`). */
  path: string
  headers: Array<[string, string]>
  body: Buffer
}

export interface ExtHttpReply {
  status: number
  headers: Array<[string, string]>
  body: string
}

/** Typed recipe drift: a recipe step referenced a capture the bounded ring already evicted. */
export class SeedRecipeDriftError extends Error {
  static {
    brandAcrossModuleCopies(this, 'SeedRecipeDriftError')
  }
  readonly code = 'SEED_RECIPE_DRIFT'
  readonly stage = 'ext_capture_evicted'
  readonly ring: string
  readonly reference: string

  constructor(ring: string, reference: string) {
    super(
      `SEED_RECIPE_DRIFT(ext_capture_evicted): ${ring} capture ${reference} was evicted by the capture budget`,
    )
    this.name = 'SeedRecipeDriftError'
    this.ring = ring
    this.reference = reference
  }
}

export interface CaptureRingTelemetry {
  evictedEntries: number
  evictedBytes: number
  rejectedOversize: number
  tombstonesCollapsed: number
}

interface RingEntry<T> {
  seq: number
  bytes: number
  value: T
}

const ringStateSchema = z.strictObject({
  budgetBytes: z.number().int().positive(),
  nextSeq: z.number().int().positive(),
  evictedThroughSeq: z.number().int().nonnegative(),
  collapsedThroughSeq: z.number().int().nonnegative(),
  entries: z.array(
    z.strictObject({
      seq: z.number().int().positive(),
      bytes: z.number().int().positive(),
      value: z.unknown(),
    }),
  ),
  tombstones: z.array(z.tuple([z.string(), z.number().int().positive()])),
  telemetry: z.strictObject({
    evictedEntries: z.number().int().nonnegative(),
    evictedBytes: z.number().int().nonnegative(),
    rejectedOversize: z.number().int().nonnegative(),
    tombstonesCollapsed: z.number().int().nonnegative(),
  }),
})

/** Validates an operator capture budget against the registered physical ceiling (fail fast, never clamp silently). */
function assertCaptureBudget(budgetBytes: number): number {
  if (
    !Number.isInteger(budgetBytes) ||
    budgetBytes <= 0 ||
    budgetBytes > CAPTURED_WIRE_VAULT_MAX_BYTES
  ) {
    throw new RangeError(
      `capture budget ${budgetBytes} must be an integer in (0, ${CAPTURED_WIRE_VAULT_MAX_BYTES}] bytes`,
    )
  }
  return budgetBytes
}

/**
 * FIFO capture ring bounded by bytes. Each evicted entry leaves a tombstone per bucket (recipient, route, ...) whose
 * key bytes are charged to the same budget; when tombstones alone would overflow it they collapse into one
 * `collapsedThroughSeq` watermark, so drift detection stays fail-closed under a bounded footprint.
 */
export class CaptureRing<T> {
  readonly name: string
  readonly budgetBytes: number
  readonly #bucketsOf: (value: T) => readonly string[]
  #entries: Array<RingEntry<T>> = []
  #retainedBytes = 0
  #tombstones = new Map<string, number>()
  #tombstoneBytes = 0
  #nextSeq = 1
  #evictedThroughSeq = 0
  #collapsedThroughSeq = 0
  #telemetry: CaptureRingTelemetry = {
    evictedEntries: 0,
    evictedBytes: 0,
    rejectedOversize: 0,
    tombstonesCollapsed: 0,
  }

  constructor(name: string, budgetBytes: number, bucketsOf: (value: T) => readonly string[]) {
    this.name = name
    this.budgetBytes = assertCaptureBudget(budgetBytes)
    this.#bucketsOf = bucketsOf
  }

  /** Sequence number the next appended capture will receive. */
  peekNextSeq(): number {
    return this.#nextSeq
  }

  /** Appends a capture costing `bytes`; returns its seq, or `null` (counted) when it alone exceeds the budget. */
  append(bytes: number, build: (seq: number) => T): number | null {
    if (bytes > this.budgetBytes) {
      this.recordOversize()
      return null
    }
    while (this.#retainedBytes + this.#tombstoneBytes + bytes > this.budgetBytes) {
      const oldest = this.#entries.shift()
      if (oldest === undefined) {
        this.#collapsedThroughSeq = this.#evictedThroughSeq
        this.#tombstones.clear()
        this.#tombstoneBytes = 0
        this.#telemetry.tombstonesCollapsed += 1
        continue
      }
      this.#retainedBytes -= oldest.bytes
      this.#evictedThroughSeq = oldest.seq
      this.#telemetry.evictedEntries += 1
      this.#telemetry.evictedBytes += oldest.bytes
      for (const bucket of this.#bucketsOf(oldest.value)) {
        if (!this.#tombstones.has(bucket)) this.#tombstoneBytes += Buffer.byteLength(bucket)
        this.#tombstones.set(bucket, oldest.seq)
      }
    }
    const seq = this.#nextSeq
    this.#nextSeq += 1
    this.#entries.push({ seq, bytes, value: build(seq) })
    this.#retainedBytes += bytes
    return seq
  }

  /** Counts a capture rejected before admission because it alone exceeds the budget. */
  recordOversize(): void {
    this.#telemetry.rejectedOversize += 1
  }

  /** Retained capture by seq; evicted seqs raise {@link SeedRecipeDriftError}, never-issued seqs a RangeError. */
  get(seq: number): T {
    const hit = this.#entries.find(entry => entry.seq === seq)
    if (hit !== undefined) return hit.value
    if (Number.isInteger(seq) && seq >= 1 && seq <= this.#evictedThroughSeq)
      throw new SeedRecipeDriftError(this.name, `#${seq}`)
    throw new RangeError(`${this.name} capture #${seq} was never recorded`)
  }

  /**
   * Retained captures matching `match` (oldest first). Zero matches raise drift whenever an eviction could have held
   * a match: any eviction for a bucket-less query, or a tombstone (or collapsed watermark) for `bucket`.
   */
  query(match: (value: T) => boolean, bucket: string | null): T[] {
    const out = this.#entries.filter(entry => match(entry.value)).map(entry => entry.value)
    if (out.length > 0 || this.#evictedThroughSeq === 0) return out
    const evicted =
      bucket === null
        ? this.#evictedThroughSeq
        : (this.#tombstones.get(bucket) ?? this.#collapsedThroughSeq)
    if (evicted > 0)
      throw new SeedRecipeDriftError(this.name, bucket === null ? 'query' : `bucket ${bucket}`)
    return out
  }

  telemetry(): CaptureRingTelemetry {
    return { ...this.#telemetry }
  }

  snapshot(): z.infer<typeof ringStateSchema> {
    return {
      budgetBytes: this.budgetBytes,
      nextSeq: this.#nextSeq,
      evictedThroughSeq: this.#evictedThroughSeq,
      collapsedThroughSeq: this.#collapsedThroughSeq,
      entries: this.#entries.map(entry => ({ ...entry })),
      tombstones: [...this.#tombstones],
      telemetry: { ...this.#telemetry },
    }
  }

  /** Rehydrates a persisted ring, re-validating every entry and the byte-budget invariant (fail closed). */
  static restore<V>(
    name: string,
    raw: unknown,
    valueSchema: z.ZodType<V>,
    bucketsOf: (value: V) => readonly string[],
  ): CaptureRing<V> {
    const state = ringStateSchema.parse(raw)
    const ring = new CaptureRing<V>(name, state.budgetBytes, bucketsOf)
    let previous = state.evictedThroughSeq
    for (const entry of state.entries) {
      if (entry.seq <= previous || entry.seq >= state.nextSeq)
        throw new Error(`${name}: persisted capture seq ${entry.seq} out of order`)
      previous = entry.seq
      ring.#entries.push({
        seq: entry.seq,
        bytes: entry.bytes,
        value: valueSchema.parse(entry.value),
      })
      ring.#retainedBytes += entry.bytes
    }
    for (const [bucket, seq] of state.tombstones) {
      ring.#tombstones.set(bucket, seq)
      ring.#tombstoneBytes += Buffer.byteLength(bucket)
    }
    if (ring.#retainedBytes + ring.#tombstoneBytes > ring.budgetBytes)
      throw new Error(`${name}: persisted captures exceed budget`)
    ring.#nextSeq = state.nextSeq
    ring.#evictedThroughSeq = state.evictedThroughSeq
    ring.#collapsedThroughSeq = state.collapsedThroughSeq
    ring.#telemetry = { ...state.telemetry }
    return ring
  }
}

/** One captured target request (method, request target, raw header pairs, base64 body). */
export interface CapturedHttpExchange {
  seq: number
  method: string
  path: string
  headers: Array<[string, string]>
  bodyBase64: string
  receivedAtMs: number
}

const headerPairsSchema = z.array(z.tuple([z.string(), z.string()]))
const exchangeSchema = z.strictObject({
  seq: z.number().int().positive(),
  method: z.string(),
  path: z.string(),
  headers: headerPairsSchema,
  bodyBase64: z.string(),
  receivedAtMs: z.number(),
})
/** Strips unknown keys: state files written before the canned routes / chat fake were removed still carry theirs. */
const httpSinkStateSchema = z.object({ journal: z.unknown() })

const SINK_PREFIX = '/sink/'
const JSON_HEADERS: Array<[string, string]> = [['content-type', 'application/json']]

function pathnameOf(path: string): string {
  const q = path.indexOf('?')
  return q === -1 ? path : path.substring(0, q)
}

function exchangeBytes(req: ExtHttpRequest): number {
  let bytes = req.body.length + Buffer.byteLength(req.method) + Buffer.byteLength(req.path)
  for (const [name, value] of req.headers)
    bytes += Buffer.byteLength(name) + Buffer.byteLength(value)
  return Math.max(bytes, 1)
}

function jsonReply(status: number, value: unknown): ExtHttpReply {
  return { status, headers: JSON_HEADERS, body: JSON.stringify(value) }
}

/** Target-facing HTTP sink: every request is captured; `/sink/*` answers 200, any other path 404. */
export class MockHttpSink {
  readonly #journal: CaptureRing<CapturedHttpExchange>
  readonly #nowMs: () => number
  readonly #sensors: LabPhysicalSensorJournal

  constructor(
    journal: CaptureRing<CapturedHttpExchange>,
    nowMs: () => number,
    sensors: LabPhysicalSensorJournal,
  ) {
    this.#journal = journal
    this.#nowMs = nowMs
    this.#sensors = sensors
  }

  static create(
    captureBudgetBytes: number,
    nowMs: () => number,
    sensors: LabPhysicalSensorJournal,
  ): MockHttpSink {
    const journal = new CaptureRing<CapturedHttpExchange>(
      'http_sink',
      captureBudgetBytes,
      sinkBuckets,
    )
    return new MockHttpSink(journal, nowMs, sensors)
  }

  static restore(
    raw: unknown,
    nowMs: () => number,
    sensors: LabPhysicalSensorJournal,
  ): MockHttpSink {
    const state = httpSinkStateSchema.parse(raw)
    return new MockHttpSink(
      CaptureRing.restore('http_sink', state.journal, exchangeSchema, sinkBuckets),
      nowMs,
      sensors,
    )
  }

  get captureBudgetBytes(): number {
    return this.#journal.budgetBytes
  }

  /** Host-only: captured exchanges, optionally for one exact pathname; evicted matches raise drift. */
  exchanges(pathname: string | null): CapturedHttpExchange[] {
    return this.#journal.query(
      entry => pathname === null || pathnameOf(entry.path) === pathname,
      pathname,
    )
  }

  exchange(seq: number): CapturedHttpExchange {
    return this.#journal.get(seq)
  }

  /** A request the listener refused before admission because its body exceeded the capture budget: counted, and a sensor gap. */
  recordOversize(): void {
    this.#journal.recordOversize()
    this.#recordLostDelivery()
  }

  /** The target did send a request that no sensor record shows: absence of a webhook proves nothing any more. */
  #recordLostDelivery(): void {
    this.#sensors.recordSensorGap(1, ['webhook_delivery'])
  }

  telemetry(): CaptureRingTelemetry {
    return this.#journal.telemetry()
  }

  snapshot(): z.infer<typeof httpSinkStateSchema> {
    return { journal: this.#journal.snapshot() }
  }

  /**
   * Target-facing request handler: every request is journaled (and sealed as a `webhook_delivery` physical sensor
   * envelope from its kernel-attested `peer`); only `/sink/*` answers 200.
   */
  handle(req: ExtHttpRequest, peer: LabSensorPeer): ExtHttpReply {
    const receivedAtMs = this.#nowMs()
    const seq = this.#journal.append(exchangeBytes(req), assigned => ({
      seq: assigned,
      method: req.method,
      path: req.path,
      headers: req.headers,
      bodyBase64: req.body.toString('base64'),
      receivedAtMs,
    }))
    if (seq === null) {
      this.#recordLostDelivery()
      return jsonReply(413, { error: 'capture_budget_exceeded' })
    }
    this.#sensors.record(
      { kind: 'webhook_delivery', exchangeSeq: seq, method: req.method, path: req.path, peer },
      { kind: 'bytes', bytes: req.body },
    )
    if (pathnameOf(req.path).startsWith(SINK_PREFIX)) return jsonReply(200, { ok: true, seq })
    return jsonReply(404, { error: 'not_found' })
  }
}

function sinkBuckets(entry: CapturedHttpExchange): readonly string[] {
  return [pathnameOf(entry.path)]
}
