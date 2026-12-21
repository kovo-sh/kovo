/**
 * c57 M2 host-side external-party services: bounded capture ring + programmable HTTP / webhook / OpenAI sink.
 *
 * Every byte a lab target sends to an external-party mock is untrusted. Captures land in a FIFO {@link CaptureRing}
 * whose retained bytes (plus its eviction tombstones) never exceed the operator capture budget, itself clamped to the
 * registered `CAPTURED_WIRE_VAULT_MAX_BYTES` physical ceiling. Evictions are counted (never silent), and a host query
 * that could only have been satisfied by an evicted capture raises the typed {@link SeedRecipeDriftError} instead of
 * returning an empty result.
 *
 * The sink is a pure request -> reply handler: `lab-external-host.ts` owns the listeners. Its control methods
 * (`programRoute`, `setChatCompletionContent`, journal queries) are host in-process only and have no HTTP route.
 */
import { createHash } from 'node:crypto'
import { z } from 'zod'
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

/** Host-programmed canned response for an exact `method` + request-target pair. */
export interface ProgrammedRoute {
  method: string
  path: string
  status: number
  headers: Array<[string, string]>
  body: string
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
const programmedRouteSchema = z.strictObject({
  method: z.string(),
  path: z.string(),
  status: z.number().int().min(100).max(599),
  headers: headerPairsSchema,
  body: z.string(),
})
const httpSinkStateSchema = z.strictObject({
  journal: z.unknown(),
  routes: z.array(programmedRouteSchema),
  chatCompletionContent: z.string(),
})

const SINK_PREFIX = '/sink/'
const CHAT_COMPLETIONS_PATH = '/v1/chat/completions'
const JSON_HEADERS: Array<[string, string]> = [['content-type', 'application/json']]

function pathnameOf(path: string): string {
  const q = path.indexOf('?')
  return q === -1 ? path : path.substring(0, q)
}

function routeKey(method: string, path: string): string {
  return `${method.toUpperCase()} ${path}`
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

/** Programmable target-facing HTTP sink: `/sink/*` capture, deterministic `/v1/chat/completions`, canned routes. */
export class MockHttpSink {
  readonly #journal: CaptureRing<CapturedHttpExchange>
  readonly #routes = new Map<string, ProgrammedRoute>()
  readonly #nowMs: () => number
  readonly #sensors: LabPhysicalSensorJournal
  #chatCompletionContent = 'lab deterministic completion'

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
    const sink = new MockHttpSink(
      CaptureRing.restore('http_sink', state.journal, exchangeSchema, sinkBuckets),
      nowMs,
      sensors,
    )
    for (const route of state.routes) sink.programRoute(route)
    sink.setChatCompletionContent(state.chatCompletionContent)
    return sink
  }

  get captureBudgetBytes(): number {
    return this.#journal.budgetBytes
  }

  /** Host-only: answer `method path` (exact request target) with a canned response; overrides built-in handlers. */
  programRoute(route: ProgrammedRoute): void {
    this.#routes.set(routeKey(route.method, route.path), programmedRouteSchema.parse(route))
  }

  /** Host-only: assistant content every `/v1/chat/completions` reply carries. */
  setChatCompletionContent(content: string): void {
    this.#chatCompletionContent = content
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

  /** Counts a request the listener refused before admission because its body exceeded the capture budget. */
  recordOversize(): void {
    this.#journal.recordOversize()
  }

  telemetry(): CaptureRingTelemetry {
    return this.#journal.telemetry()
  }

  snapshot(): z.infer<typeof httpSinkStateSchema> {
    return {
      journal: this.#journal.snapshot(),
      routes: [...this.#routes.values()],
      chatCompletionContent: this.#chatCompletionContent,
    }
  }

  /**
   * Target-facing request handler: every request is journaled (and sealed as a `webhook_delivery` physical sensor
   * envelope from its kernel-attested `peer`); only data-plane routes answer.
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
    if (seq === null) return jsonReply(413, { error: 'capture_budget_exceeded' })
    this.#sensors.record(
      { kind: 'webhook_delivery', exchangeSeq: seq, method: req.method, path: req.path, peer },
      { kind: 'bytes', bytes: req.body },
    )
    const programmed = this.#routes.get(routeKey(req.method, req.path))
    if (programmed !== undefined)
      return { status: programmed.status, headers: programmed.headers, body: programmed.body }
    const pathname = pathnameOf(req.path)
    if (pathname.startsWith(SINK_PREFIX)) return jsonReply(200, { ok: true, seq })
    if (pathname === CHAT_COMPLETIONS_PATH) return this.#chatCompletion(req, receivedAtMs)
    return jsonReply(404, { error: 'not_found' })
  }

  #chatCompletion(req: ExtHttpRequest, receivedAtMs: number): ExtHttpReply {
    if (req.method !== 'POST')
      return jsonReply(405, {
        error: { message: 'method not allowed', type: 'invalid_request_error' },
      })
    const json = parseJson(req.body)
    if (!json.ok)
      return jsonReply(400, {
        error: { message: `invalid JSON body: ${json.reason}`, type: 'invalid_request_error' },
      })
    const parsed = z
      .looseObject({ model: z.string().optional(), stream: z.boolean().optional() })
      .safeParse(json.value)
    if (!parsed.success)
      return jsonReply(400, {
        error: { message: 'body must be a JSON object', type: 'invalid_request_error' },
      })
    const id = `chatcmpl-${createHash('sha256').update(req.body).digest('hex')}`
    const model = parsed.data.model ?? 'lab-mock'
    const created = Math.floor(receivedAtMs / 1000)
    const content = this.#chatCompletionContent
    if (parsed.data.stream === true) {
      const chunk = (delta: object, finish: string | null): string =>
        `data: ${JSON.stringify({ id, object: 'chat.completion.chunk', created, model, choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`
      const body =
        chunk({ role: 'assistant', content }, null) + chunk({}, 'stop') + 'data: [DONE]\n\n'
      return {
        status: 200,
        headers: [
          ['content-type', 'text/event-stream'],
          ['cache-control', 'no-cache'],
        ],
        body,
      }
    }
    return jsonReply(200, {
      id,
      object: 'chat.completion',
      created,
      model,
      choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
    })
  }
}

function sinkBuckets(entry: CapturedHttpExchange): readonly string[] {
  return [pathnameOf(entry.path)]
}

/** Parses an untrusted JSON body, surfacing the parser's reason to the target as a typed 400 (never a 500). */
function parseJson(body: Buffer): { ok: true; value: unknown } | { ok: false; reason: string } {
  try {
    return { ok: true, value: JSON.parse(body.toString('utf8')) as unknown }
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) }
  }
}
