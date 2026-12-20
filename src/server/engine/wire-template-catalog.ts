/**
 * V10-P1 / C24 W0-A WireTemplateCatalog — the thin Plane-2 projection of the run's Plane-1 `CapturedWireVault`.
 *
 * Every capture lands losslessly in the catalog's vault first (`catalog.vault`); the catalog then projects the frame
 * into a secret-scrubbed, prompt-safe `WireExemplar`: the Plane-1 protocol transport (decoded by the Operation IR),
 * operation key, response status, and non-secret entity IDs extracted from JSON or `text/x-component` Flight responses.
 * Request headers and bodies stay in the vault (never projected; host-side replay reads the frame by `captureId`).
 *
 * Strict privacy invariant: NEVER stores raw cookies, Authorization headers, API keys, CSRF token values, or secrets
 * (`redact` / `redactSignedUrlQueryParams`).
 */
import type { CapturedWireFrame, CapturedWireTransport } from '../core/ports/run-graph.ts'
import {
  boundaryError,
  defaultRuntimeEnv,
  err,
  flatMapResult,
  isErr,
  mapResult,
  ok,
  RunScope,
  tryResult,
  tryResultAsync,
  unwrapOr,
  type KovoBoundaryError,
  type Result,
  type RuntimeEnv,
} from '../core/fx/index.ts'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { redact, redactSignedUrlQueryParams, type NamedSecret } from '../redact.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import { WireCatalogCapacity, type WireCatalogStats } from './wire-catalog-capacity.ts'
import {
  CapturedWireVault,
  decodeWireResponsePayload,
  templateKeyOf,
} from './captured-wire-vault.ts'
import { extractDeepEntityIds, type DeepExtractedEntityId } from './persona-object-ledger.ts'

export interface WireExemplar {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly pathTemplate: string
  /** Plane-1 protocol transport (`CapturedWireFrame.transport`, decoded by the Operation IR). */
  readonly transport: CapturedWireTransport
  /** True when the captured request carried a non-empty body (the body itself stays in the Plane-1 vault). */
  readonly hasRequestBody: boolean
  readonly responseStatus: number
  readonly extractedEntityIds: readonly DeepExtractedEntityId[]
  readonly personaLabel: string
  /** Canonical protocol `OperationKey` (`POST /graphql#gql:mutation:createInvoice`): the multiplexed-endpoint identity. */
  readonly operationKey?: string
  /** Plane-1 `CapturedWireVault` frame this exemplar projects (host-side replay lookup). */
  readonly captureId?: string
  readonly hostExchangeId?: string
}

export interface WireExemplarCaptureInput {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseStatus: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly personaLabel?: string
  readonly hostExchangeId?: string
  readonly secrets?: readonly NamedSecret[]
}

/**
 * Keep-score weights for eviction (each above the max `exemplarRichness`, 56): covering a route no other exemplar
 * covers dominates, then a distinct auth context (persona) on that route, then a distinct status class.
 */
const DISTINCT_ROUTE_WEIGHT = 400
const DISTINCT_AUTH_WEIGHT = 200
const DISTINCT_STATUS_WEIGHT = 100
const MAX_PARSE_BYTES = 64 * 1024
/** Concrete path + query ceiling (matches the Plane-1 vault): long cursors / filters survive replay. */
const MAX_PATH_BYTES = 8 * 1024
function sanitizePath(
  rawPath: string,
  secrets: readonly NamedSecret[],
): { path: string; pathTemplate: string } {
  const normalized = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  const redacted = redact(redactSignedUrlQueryParams(normalized), secrets)
  const pathname = redacted.split('?')[0]?.split('#')[0] || '/'
  return {
    path: redacted.length <= MAX_PATH_BYTES ? redacted : redacted.slice(0, MAX_PATH_BYTES),
    pathTemplate: normalizeRouteTemplate(pathname),
  }
}

function jsonEnvelope(raw: string): Result<string, KovoBoundaryError> {
  const trimmed = raw.trim()
  return trimmed && (trimmed[0] === '{' || trimmed[0] === '[')
    ? ok(trimmed)
    : err(boundaryError('invalid_envelope', 'body is not a JSON object or array'))
}

/** Result-typed JSON capture parse. The parser error is deliberately not retained (it can echo body bytes). */
function parseWireJson(raw: string): Result<unknown, KovoBoundaryError> {
  return flatMapResult(jsonEnvelope(raw), trimmed =>
    tryResult(
      (): unknown => JSON.parse(trimmed.slice(0, MAX_PARSE_BYTES)),
      () => boundaryError('invalid_envelope', 'malformed JSON body'),
    ),
  )
}

/** Result-typed response decode: JSON, or Next.js Flight when the frame was served as `text/x-component`. */
function decodeExemplarResponse(frame: CapturedWireFrame): Result<unknown, KovoBoundaryError> {
  if (!frame.rawResponseBody) return err(boundaryError('invalid_envelope', 'empty response body'))
  if (frame.responseMediaType !== 'text/x-component') return parseWireJson(frame.rawResponseBody)
  const flight = decodeWireResponsePayload(
    frame.rawResponseBody,
    frame.responseHeaders,
    frame.origin,
  )
  return flight === undefined
    ? err(boundaryError('invalid_envelope', 'undecodable Flight body'))
    : ok(flight)
}

/**
 * Plane-2 projection of a Plane-1 frame: heuristic-redacted path, IR transport, operation key, and entity IDs
 * from the JSON or Next.js Flight (`text/x-component`) response.
 */
export function projectWireExemplar(
  frame: CapturedWireFrame,
  secrets: readonly NamedSecret[] = [],
): WireExemplar {
  const { path, pathTemplate } = sanitizePath(frame.pathAndQuery, secrets)
  const extractedEntityIds = unwrapOr(
    mapResult(decodeExemplarResponse(frame), payload =>
      extractDeepEntityIds(payload, { path: pathTemplate, secrets }),
    ),
    [],
  )
  return {
    origin: frame.origin,
    method: frame.method,
    path,
    pathTemplate,
    transport: frame.transport,
    hasRequestBody: Boolean(frame.rawRequestBody?.trim()),
    responseStatus: frame.status,
    extractedEntityIds,
    personaLabel: frame.persona,
    operationKey: frame.operationKey,
    captureId: frame.captureId,
    ...(frame.hostExchangeId ? { hostExchangeId: frame.hostExchangeId } : {}),
  }
}

/** Protocol richness of an exemplar, read off its Operation IR `transport` (never a private header heuristic). */
function exemplarRichness(ex: WireExemplar): number {
  let score = 0
  if (ex.responseStatus >= 200 && ex.responseStatus < 300) score += 20
  if (ex.transport === 'next-action') score += 15
  if (ex.transport === 'trpc' || ex.transport === 'graphql') score += 12
  if (ex.hasRequestBody || ex.transport === 'graphql') score += 6
  if (isCrudMutationMethod(ex.method)) score += 5
  score += Math.min(10, ex.extractedEntityIds.length * 2)
  return score
}

const routeIdentity = (ex: WireExemplar): string => `${ex.origin}|${ex.method}|${ex.pathTemplate}`
const authIdentity = (ex: WireExemplar): string =>
  `${routeIdentity(ex)}|${ex.personaLabel.toLowerCase()}`
const statusIdentity = (ex: WireExemplar): string =>
  `${routeIdentity(ex)}|${Math.floor(ex.responseStatus / 100)}`

function bump(counts: Map<string, number>, key: string, by: number): void {
  counts.set(key, (counts.get(key) ?? 0) + by)
}

/**
 * Keep-score of `ex` given identity counts over the catalog (`ex` included when stored): richness plus a bonus for
 * each identity (route, route+auth, route+status class) that only `ex` covers.
 */
function keepScore(
  ex: WireExemplar,
  counts: ReadonlyMap<string, number>,
  selfCounted: boolean,
): number {
  const solo = (key: string): boolean => (counts.get(key) ?? 0) <= (selfCounted ? 1 : 0)
  return (
    exemplarRichness(ex) +
    (solo(routeIdentity(ex)) ? DISTINCT_ROUTE_WEIGHT : 0) +
    (solo(authIdentity(ex)) ? DISTINCT_AUTH_WEIGHT : 0) +
    (solo(statusIdentity(ex)) ? DISTINCT_STATUS_WEIGHT : 0)
  )
}

export class WireTemplateCatalog {
  /** Single-source-of-truth view: indexes Plane-1 `captureId`s in `this.vault` (zero duplicate wire storage). */
  private readonly projectedIds = new Map<string, string>()
  private readonly projectionCache = new WeakMap<CapturedWireFrame, WireExemplar>()
  /** Workload-scaled exemplar ceiling + eviction / rejection accounting (`WIRE_CATALOG_EXEMPLAR_BUDGET`). */
  private readonly capacity: WireCatalogCapacity
  private readonly listeners = new Set<(exemplar: WireExemplar) => void>()
  private readonly runtime: RuntimeEnv
  private readonly scope = new RunScope()
  private disposedSnapshot: readonly WireExemplar[] | null = null
  private pendingSecrets: readonly NamedSecret[] = []
  private lastIndexedResult: WireExemplar | null = null
  private lastRecordedAt: number | null = null
  /** The run's Plane-1 lossless store; every capture lands here and is projected on read. */
  readonly vault: CapturedWireVault

  constructor(
    opts: {
      readonly maxExemplars?: number
      readonly runtime?: RuntimeEnv
      readonly vault?: CapturedWireVault
    } = {},
  ) {
    this.capacity = new WireCatalogCapacity(opts.maxExemplars)
    this.runtime = opts.runtime ?? defaultRuntimeEnv()
    this.vault = opts.vault ?? new CapturedWireVault({ runtime: this.runtime })
    for (const frame of this.vault.listReplayable()) this.indexFrame(frame, [])
    const unsubscribeVault = this.vault.onRecord(frame => {
      this.lastIndexedResult = this.indexFrame(frame, this.pendingSecrets)
    })
    // Run teardown freezes the redacted Plane-2 view before wiping Plane-1 frames so no raw bodies outlive the run.
    this.scope.defer(() => {
      this.disposedSnapshot = this.liveExemplars()
      unsubscribeVault()
      this.projectedIds.clear()
      this.listeners.clear()
      this.capacity.clear()
      this.vault.dispose()
    })
  }

  private project(frame: CapturedWireFrame, secrets: readonly NamedSecret[] = []): WireExemplar {
    const cached = secrets.length === 0 ? this.projectionCache.get(frame) : undefined
    if (cached) return cached
    const ex = projectWireExemplar(frame, secrets)
    this.projectionCache.set(frame, ex)
    return ex
  }

  private liveExemplars(): WireExemplar[] {
    if (this.disposedSnapshot) return [...this.disposedSnapshot]
    const out: WireExemplar[] = []
    for (const [key, captureId] of this.projectedIds) {
      const frame = this.vault.getById(captureId)
      if (!frame) {
        this.projectedIds.delete(key)
        continue
      }
      out.push(this.project(frame))
    }
    return out
  }

  private indexFrame(
    frame: CapturedWireFrame,
    secrets: readonly NamedSecret[],
  ): WireExemplar | null {
    const exemplar = this.project(frame, secrets)
    const key = templateKeyOf(frame)
    const prevId = this.projectedIds.get(key)
    const prevFrame = prevId ? this.vault.getById(prevId) : undefined
    if (prevFrame) {
      const prev = this.project(prevFrame)
      if (exemplarRichness(exemplar) > exemplarRichness(prev)) {
        this.projectedIds.set(key, frame.captureId)
        this.lastRecordedAt = this.runtime.now()
        for (const fn of this.listeners) fn(exemplar)
        return exemplar
      }
      return prev
    }
    this.capacity.observe(frame.origin, frame.operationKey)
    if (this.projectedIds.size >= this.capacity.maxExemplars && !this.makeRoomFor(exemplar))
      return null
    this.projectedIds.set(key, frame.captureId)
    this.lastRecordedAt = this.runtime.now()
    for (const fn of this.listeners) fn(exemplar)
    return exemplar
  }

  get size(): number {
    return this.liveExemplars().length
  }

  /** Structured capacity telemetry (size, ceiling, observed ops, evictions, rejections). */
  stats(): WireCatalogStats {
    return this.capacity.stats(this.size)
  }

  /** Fires once, on the first eviction or rejection (at once when already truncated), with its `stats()`. */
  onTruncated(listener: (stats: WireCatalogStats) => void): void {
    if (!this.scope.disposed) this.capacity.onTruncated(listener)
  }

  /**
   * Richness-based eviction on the Plane-2 view: displace the indexed captureId with the lowest keep-score
   * (oldest on ties) when the newcomer scores strictly higher; otherwise refuse the newcomer.
   */
  private makeRoomFor(candidate: WireExemplar): boolean {
    const entries: Array<readonly [string, WireExemplar]> = []
    const counts = new Map<string, number>()
    for (const [key, captureId] of this.projectedIds) {
      const frame = this.vault.getById(captureId)
      if (!frame) {
        this.projectedIds.delete(key)
        continue
      }
      const ex = this.project(frame)
      entries.push([key, ex])
      bump(counts, routeIdentity(ex), 1)
      bump(counts, authIdentity(ex), 1)
      bump(counts, statusIdentity(ex), 1)
    }
    if (entries.length < this.capacity.maxExemplars) return true
    let victimKey: string | undefined
    let victimScore = Number.POSITIVE_INFINITY
    for (const [key, ex] of entries) {
      const score = keepScore(ex, counts, true)
      if (score < victimScore) {
        victimScore = score
        victimKey = key
      }
    }
    if (victimKey === undefined || keepScore(candidate, counts, false) <= victimScore) {
      this.capacity.note('rejected', () => this.size)
      return false
    }
    this.projectedIds.delete(victimKey)
    this.capacity.note('evicted', () => this.size)
    return true
  }

  /** Clock time (from the injected `RuntimeEnv`) of the last stored or upgraded exemplar. */
  get lastRecordedAtMs(): number | null {
    return this.lastRecordedAt
  }

  /** True once the catalog was disposed; captured exemplars stay readable but recording stops. */
  get disposed(): boolean {
    return this.scope.disposed
  }

  /** Idempotent run teardown: clears listeners and refuses further captures (fail-closed). */
  dispose(): Promise<void> {
    return this.scope.dispose()
  }

  onRecord(listener: (exemplar: WireExemplar) => void): () => void {
    if (this.scope.disposed) return () => {}
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  /** Delegates capture directly to the Plane-1 `CapturedWireVault`; the Plane-2 view updates via subscription. */
  record(input: WireExemplarCaptureInput): WireExemplar | null {
    if (this.scope.disposed) return null
    this.pendingSecrets = input.secrets ?? []
    this.lastIndexedResult = null
    try {
      const frame = this.vault.record(input)
      return frame ? this.lastIndexedResult : null
    } finally {
      this.pendingSecrets = []
      this.lastIndexedResult = null
    }
  }

  list(
    filter: {
      readonly origin?: string
      readonly method?: string
      readonly personaLabel?: string
      readonly limit?: number
    } = {},
  ): WireExemplar[] {
    const o = filter.origin?.trim().toLowerCase()
    const m = filter.method?.trim().toUpperCase()
    const p = filter.personaLabel?.trim().toLowerCase()
    const out: WireExemplar[] = []
    for (const ex of this.liveExemplars()) {
      if (o && ex.origin !== o) continue
      if (m && ex.method !== m) continue
      if (p && ex.personaLabel.toLowerCase() !== p) continue
      out.push(ex)
    }
    return filter.limit !== undefined && filter.limit > 0 ? out.slice(0, filter.limit) : out
  }

  /** Return top working wire exemplars ranked by protocol richness + 2xx success for prompt views. */
  topTemplates(limit = 10, allowedOrigins?: readonly string[]): WireExemplar[] {
    const allow =
      allowedOrigins && allowedOrigins.length > 0
        ? new Set(allowedOrigins.map(o => o.trim().toLowerCase()))
        : null
    const candidates = this.liveExemplars().filter(ex => !allow || allow.has(ex.origin))
    candidates.sort(
      (a, b) =>
        exemplarRichness(b) - exemplarRichness(a) ||
        a.origin.localeCompare(b.origin) ||
        a.pathTemplate.localeCompare(b.pathTemplate),
    )
    return candidates.slice(0, Math.max(1, limit))
  }

  snapshot(): WireExemplar[] {
    return this.liveExemplars().map(ex => ({
      ...ex,
      extractedEntityIds: ex.extractedEntityIds.map(id => ({ ...id })),
    }))
  }
}

/** Run-scoped catalog registry so browser discovery feeds the live run's catalog without extra coordinator coupling. */
const runWireCatalogs = new Map<string, WireTemplateCatalog>()

function releaseRunWireCatalog(runId: string): void {
  const catalog = runWireCatalogs.get(runId)
  runWireCatalogs.delete(runId)
  if (!catalog) return
  void tryResultAsync(
    () => catalog.dispose(),
    cause => boundaryError('internal_error', 'wire catalog disposal failed', { cause }),
  ).then(result => {
    if (isErr(result))
      console.warn(`[v9-wire-template-catalog] run ${runId}: ${result.error.message}`)
  })
}

registerRunDisposer('v9-wire-template-catalog', releaseRunWireCatalog)

export function registerRunWireCatalog(runId: string, catalog: WireTemplateCatalog): void {
  const key = runId.trim()
  if (key) runWireCatalogs.set(key, catalog)
}

export function getRunWireCatalog(
  runId: string | null | undefined,
): WireTemplateCatalog | undefined {
  const key = runId?.trim()
  return key ? runWireCatalogs.get(key) : undefined
}

export function unregisterRunWireCatalog(runId: string | null | undefined): void {
  const key = runId?.trim()
  if (key) releaseRunWireCatalog(key)
}
