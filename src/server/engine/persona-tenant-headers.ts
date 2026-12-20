/**
 * C24 Pass 1: Persona tenant-context header tracking + Next.js Flight / CapturedWireFrame wire-body decoding
 * (extracted from `persona-object-ledger.ts` to keep every engine module concise and single-purpose).
 *
 * Strict privacy invariant: never stores credentials, tokens, cookies, API keys, or secrets.
 */
import {
  isNonCredentialShapingHeader,
  isPrincipalCredentialHeader,
  isRedactionCandidateHeader,
  NON_CREDENTIAL_SHAPING_HEADERS,
} from '../core/http/credential-headers.ts'
import { HOP_BY_HOP_HEADERS } from '../core/http/hop-by-hop.ts'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import { isRealTenant } from '../core/auth/unauthenticated-persona.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { decodePathSegment } from '../resource-harvest.ts'

export type TenantHeaderSource = 'observed_header' | 'wire_exemplar'

export interface ObservedTenantHeader {
  readonly headerName: string
  readonly value: string
  readonly personaId: string
  readonly tenant: string
  readonly source: TenantHeaderSource
}

export interface TenantHeaderTrackerConfig {
  /** Per persona: distinct tenant-context header names, and distinct values per header name. */
  readonly maxPerPersona: number
  readonly isSecretKey: (rawKey: string) => boolean
  readonly isSafeEntityId: (
    raw: unknown,
    keyed: boolean,
    secrets?: readonly NamedSecret[],
  ) => string | null
  readonly resolveIdentity: (persona: string) => { readonly tenant: string; readonly role: string }
}

/**
 * Residual Heuristic (Debt): flag / scope literals a single tenant can send that are not selectors. "No tenant"
 * sentinels ride the shared host table (`isRealTenant`); values shared across tenants are excluded structurally by
 * `PersonaTenantHeaderTracker`. Retire once a single-tenant observation can be bound to a tenant without vocabulary.
 */
const RESIDUAL_NON_SELECTOR_VALUE_RE = /^(?:true|false|default|all)$/i
const TENANT_HEADER_SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const TENANT_HEADER_SOURCE_RANK: Readonly<Record<TenantHeaderSource, number>> = {
  observed_header: 0,
  wire_exemplar: 1,
}
const MAX_FRAME_PARSE_BYTES = 64 * 1024

/**
 * Validate that a tenant-context header value is a safe, non-secret identifier: the canonical redactor (`redact`) is the
 * ONE secret-value detector (JWTs, provider keys, run secrets); `Bearer` / `Basic` schemes carry whitespace.
 */
export function isSafeTenantHeaderValue(
  raw: unknown,
  isSafeEntityId: (
    value: unknown,
    keyed: boolean,
    secrets?: readonly NamedSecret[],
  ) => string | null,
  secrets: readonly NamedSecret[] = [],
): string | null {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 && raw <= 9_007_199_254_740_991
      ? String(raw)
      : null
  }
  if (typeof raw !== 'string') return null
  const val = raw.trim()
  if (!val || val.length > 128 || /[\s/?#=;:\r\n\0]/.test(val)) return null
  if (
    val.startsWith('cap:') ||
    val.toLowerCase().includes('[redacted') ||
    redact(val, secrets) !== val
  )
    return null
  if (!isRealTenant(val) || RESIDUAL_NON_SELECTOR_VALUE_RE.test(val)) return null
  if (isSafeEntityId(val, true, secrets) !== null) return val
  return TENANT_HEADER_SAFE_ID_RE.test(val) ? val : null
}

const NO_ATTESTED_CREDENTIAL_HEADERS: ReadonlySet<string> = new Set()

/**
 * Structural tenant-context custody of a request header NAME (value safety is `isSafeTenantHeaderValue`): never a
 * credential (canonical forwarding vocabulary), never a redaction candidate, never hop-by-hop, and never an
 * HTTP-standard transport / content-negotiation / fetch-metadata / framework-framing header. Custom `x-` request
 * selectors in the canonical never-credential shaping set (e.g. `x-tenant`) stay candidates; any other custom header
 * (`x-store-id`, `x-company-id`, `x-org-slug`) is a candidate whose values are then bound to ONE tenant by the tracker.
 */
export function isTenantContextHeaderName(rawName: string): boolean {
  const name = rawName.trim().toLowerCase()
  if (!name || HOP_BY_HOP_HEADERS.has(name) || isRedactionCandidateHeader(name)) return false
  if (isPrincipalCredentialHeader(name, NO_ATTESTED_CREDENTIAL_HEADERS)) return false
  if (!isNonCredentialShapingHeader(name)) return true
  return name.startsWith('x-') && NON_CREDENTIAL_SHAPING_HEADERS.has(name)
}

/**
 * Per-persona non-secret tenant-context header store (only headers personas actually sent). Capacity is isolated per
 * header name so a per-request header (trace / request id) can never starve a persona's real tenant selector.
 *
 * Cross-tenant exclusivity: a selector value names ONE tenant. A value a second tenant sends while holding no selector
 * of its own for that header is observed on 2+ distinct tenants, so it is structurally not a tenant selector: it is
 * purged from every persona and never recorded again. A second tenant that already holds its own selector and sends
 * the first tenant's value is a cross-tenant swap (the sweep's probe), which never re-attributes the value.
 */
export class PersonaTenantHeaderTracker {
  /** persona key -> header name -> value -> observation. */
  private readonly buckets = new Map<string, Map<string, Map<string, ObservedTenantHeader>>>()
  /** header name -> values observed on 2+ distinct tenants (structurally not tenant selectors). */
  private readonly crossTenantValues = new Map<string, Set<string>>()
  private readonly cfg: TenantHeaderTrackerConfig

  constructor(cfg: TenantHeaderTrackerConfig) {
    this.cfg = cfg
  }

  recordObserved(
    personaId: string,
    headers: Readonly<Record<string, unknown>> | null | undefined,
    opts: { readonly secrets?: readonly NamedSecret[]; readonly source?: TenantHeaderSource } = {},
  ): number {
    if (!headers || typeof headers !== 'object') return 0
    const cleanPersona = personaId.trim()
    if (!cleanPersona) return 0
    const resolved = this.cfg.resolveIdentity(cleanPersona)
    if (resolved.role === 'anon' || resolved.tenant === 'public') return 0
    const personaKey = cleanPersona.toLowerCase()
    const secrets = opts.secrets ?? []
    const source: TenantHeaderSource = opts.source ?? 'observed_header'
    let added = 0
    for (const [rawKey, rawVal] of Object.entries(headers)) {
      const headerName = rawKey.trim().toLowerCase()
      if (!isTenantContextHeaderName(headerName) || this.cfg.isSecretKey(headerName)) continue
      const cleanVal = isSafeTenantHeaderValue(rawVal, this.cfg.isSafeEntityId, secrets)
      if (!cleanVal) continue
      const entry: ObservedTenantHeader = {
        headerName,
        value: cleanVal,
        personaId: cleanPersona,
        tenant: resolved.tenant,
        source,
      }
      if (this.crossTenantValues.get(headerName)?.has(cleanVal)) continue
      const prev = this.buckets.get(personaKey)?.get(headerName)?.get(cleanVal)
      if (prev) {
        if (TENANT_HEADER_SOURCE_RANK[source] < TENANT_HEADER_SOURCE_RANK[prev.source]) {
          this.buckets.get(personaKey)!.get(headerName)!.set(cleanVal, entry)
        }
        continue
      }
      // A tenant-context header value belongs to ONE tenant: a cross-tenant swap probe the acting principal sent (recorded
      // into the run vault by the sweep) never makes the owning principal's value a caller-observed header.
      if (this.ownedByOtherTenant(headerName, cleanVal, resolved.tenant)) {
        if (!this.tenantHoldsSelector(headerName, resolved.tenant))
          this.markCrossTenant(headerName, cleanVal)
        continue
      }
      const values = this.valuesFor(personaKey, headerName)
      if (!values || values.size >= this.cfg.maxPerPersona) continue
      values.set(cleanVal, entry)
      added += 1
    }
    return added
  }

  /** Value map for one persona header name; `null` (fail closed) once the persona's name capacity is exhausted. */
  private valuesFor(
    personaKey: string,
    headerName: string,
  ): Map<string, ObservedTenantHeader> | null {
    let bucket = this.buckets.get(personaKey)
    if (!bucket) {
      bucket = new Map()
      this.buckets.set(personaKey, bucket)
    }
    let values = bucket.get(headerName)
    if (!values) {
      if (bucket.size >= this.cfg.maxPerPersona) return null
      values = new Map()
      bucket.set(headerName, values)
    }
    return values
  }

  /** `true` when some persona of `tenant` already holds a recorded selector value for `headerName`. */
  private tenantHoldsSelector(headerName: string, tenant: string): boolean {
    for (const bucket of this.buckets.values()) {
      for (const entry of bucket.get(headerName)?.values() ?? [])
        if (entry.tenant === tenant) return true
    }
    return false
  }

  /** Record `value` as observed on 2+ distinct tenants and purge it from every persona's `headerName` values. */
  private markCrossTenant(headerName: string, value: string): void {
    const shared = this.crossTenantValues.get(headerName) ?? new Set<string>()
    shared.add(value)
    this.crossTenantValues.set(headerName, shared)
    for (const bucket of this.buckets.values()) bucket.get(headerName)?.delete(value)
  }

  private ownedByOtherTenant(headerName: string, value: string, tenant: string): boolean {
    if (!tenant || tenant === 'unresolved') return false
    for (const bucket of this.buckets.values()) {
      const owner = bucket.get(headerName)?.get(value)?.tenant
      if (owner && owner !== tenant && owner !== 'unresolved') return true
    }
    return false
  }

  list(personaId?: string): ObservedTenantHeader[] {
    const targetKey = personaId?.trim().toLowerCase()
    const buckets =
      targetKey === undefined
        ? [...this.buckets.values()]
        : [this.buckets.get(targetKey)].filter(b => b !== undefined)
    const out: ObservedTenantHeader[] = []
    for (const bucket of buckets) {
      for (const values of bucket.values()) out.push(...values.values())
    }
    return out.sort(
      (a, b) =>
        a.personaId.localeCompare(b.personaId) ||
        a.headerName.localeCompare(b.headerName) ||
        TENANT_HEADER_SOURCE_RANK[a.source] - TENANT_HEADER_SOURCE_RANK[b.source] ||
        a.value.localeCompare(b.value),
    )
  }
}

function tryParseJsonBounded(raw: string | null | undefined): unknown {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return undefined
  try {
    return JSON.parse(trimmed.slice(0, MAX_FRAME_PARSE_BYTES))
  } catch {
    return undefined
  }
}

/** Decode structured JSON or Next.js Flight wire bodies carried by a Plane-1 `CapturedWireFrame`. */
export function decodeCapturedFramePayloads(frame: CapturedWireFrame): {
  readonly responsePayload: unknown
  readonly requestPayload: unknown
} {
  let responsePayload: unknown
  if (frame.status >= 200 && frame.status < 300 && frame.rawResponseBody) {
    const flight = () =>
      extractNextActionFlightData(frame.responseHeaders, frame.rawResponseBody, frame.origin)
    responsePayload =
      frame.responseMediaType === 'text/x-component'
        ? flight()
        : (tryParseJsonBounded(frame.rawResponseBody) ?? flight())
  }
  return { responsePayload, requestPayload: tryParseJsonBounded(frame.rawRequestBody) }
}

export interface PathEntityCandidate {
  readonly resourceId: string
  readonly entityKind: string
  readonly fieldName: string
}

/**
 * Parse same-origin redirect / URL path segments (`/<collection>/<opaqueId>`) into candidate parent entities: ANY
 * non-mount, non-opaque collection segment followed by a safe opaque id (`isSafeEntityId`, which already rejects plain
 * path words like `login` / `next`) yields `{ kind: singular(collection), field: <kind>Id }`. Cross-origin URLs and
 * secret-keyed collections (`isSecretKey` on the field name, e.g. `/sessions/<id>`) never harvest.
 */
export function extractRedirectPathEntities(input: {
  readonly origin: string
  readonly urlOrPath: string
  readonly status?: number
  readonly isSecretKey: (rawKey: string) => boolean
  /** Protocol mount segments (`/api`, `/graphql`, `/v2`) that frame a route and never name a collection. */
  readonly isMountSegment: (segment: string) => boolean
  readonly isSafeEntityId: (
    raw: unknown,
    keyed: boolean,
    secrets?: readonly NamedSecret[],
  ) => string | null
  readonly secrets?: readonly NamedSecret[]
}): PathEntityCandidate[] {
  if (input.status !== undefined && (input.status < 200 || input.status >= 400)) return []
  const rawTarget = input.urlOrPath.trim()
  if (!rawTarget || rawTarget.startsWith('#') || /^(?:javascript|data|mailto):/i.test(rawTarget))
    return []
  let pathname: string
  try {
    const base = new URL(input.origin)
    const parsed = new URL(rawTarget, base)
    if (parsed.origin.toLowerCase() !== base.origin.toLowerCase()) return []
    pathname = parsed.pathname
  } catch {
    return []
  }
  if (!pathname) return []
  const segs = pathname.split('/').filter(Boolean).map(decodePathSegment)
  const secrets = input.secrets ?? []
  const out: PathEntityCandidate[] = []
  for (let i = 0; i < segs.length - 1; i += 1) {
    const collection = segs[i]!.trim()
    const entityKind = singularizeEntity(collection)
    if (input.isMountSegment(collection)) continue
    if (!/^[a-z]/.test(entityKind) || input.isSafeEntityId(collection, false, secrets) !== null)
      continue
    const fieldName = `${entityKind.replace(/[-_]+([a-z0-9])/g, (_m, c: string) => c.toUpperCase())}Id`
    if (input.isSecretKey(fieldName)) continue
    const rawId = segs[i + 1]!.trim()
    if (!rawId || input.isMountSegment(rawId)) continue
    const cleanId = input.isSafeEntityId(rawId, false, secrets)
    if (!cleanId) continue
    out.push({ resourceId: cleanId, entityKind, fieldName })
    i += 1
  }
  return out
}

export interface CapturedFrameIngestCallbacks {
  readonly recordHeaders: (
    persona: string,
    headers: Readonly<Record<string, unknown>>,
    secrets: readonly NamedSecret[],
  ) => number
  readonly ingestResponsePayload: (
    frame: CapturedWireFrame,
    payload: unknown,
    ownerPersona: string,
    secrets: readonly NamedSecret[],
  ) => number
  readonly ingestPathIds: (
    frame: CapturedWireFrame,
    ownerPersona: string,
    secrets: readonly NamedSecret[],
  ) => number
  readonly ingestRequestPayload: (
    frame: CapturedWireFrame,
    payload: unknown,
    ownerPersona: string,
    secrets: readonly NamedSecret[],
  ) => number
}

/** Orchestrate header + JSON/Flight response + path + request-body extraction for one Plane-1 `CapturedWireFrame`. */
export function ingestCapturedFrameWith(
  frame: CapturedWireFrame,
  secrets: readonly NamedSecret[],
  cb: CapturedFrameIngestCallbacks,
): { readonly entitiesAdded: number; readonly headersAdded: number } {
  const ownerPersona = frame.persona.trim() || 'anon'
  const headersAdded = cb.recordHeaders(ownerPersona, frame.requestHeaders, secrets)
  let entitiesAdded = 0
  const { responsePayload, requestPayload } = decodeCapturedFramePayloads(frame)
  if (responsePayload && typeof responsePayload === 'object') {
    entitiesAdded += cb.ingestResponsePayload(frame, responsePayload, ownerPersona, secrets)
  }
  if (frame.status >= 200 && frame.status < 400) {
    entitiesAdded += cb.ingestPathIds(frame, ownerPersona, secrets)
  }
  const okReq =
    frame.status >= 200 &&
    frame.status < 300 &&
    requestPayload &&
    typeof requestPayload === 'object'
  if (okReq) entitiesAdded += cb.ingestRequestPayload(frame, requestPayload, ownerPersona, secrets)
  return { entitiesAdded, headersAdded }
}

const OP_TYPE_WORDS: ReadonlySet<string> = new Set(
  'query mutation subscription batch persisted truncated anonymous'.split(' '),
)

export function singularizeEntity(raw: string): string {
  const s = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
  if (!s) return 'resource'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`
  if (s.endsWith('ses') && s.length > 4) return s.slice(0, -2)
  if (s.endsWith('s') && !s.endsWith('ss') && s.length > 3) return s.slice(0, -1)
  return s
}

/** Exact normalized entity kind of one key (`project_id` / `projectId` -> `project`, `invoices` -> `invoice`). */
export function entityKindFromKey(key: string): string | null {
  const trimmed = key.trim()
  if (!trimmed) return null
  if (trimmed.toLowerCase().endsWith('_id') && trimmed.length > 3)
    return singularizeEntity(trimmed.slice(0, -3))
  if (trimmed.endsWith('Id') && trimmed.length > 2) return singularizeEntity(trimmed.slice(0, -2))
  if (/^[a-zA-Z][a-zA-Z0-9_-]{1,36}$/.test(trimmed)) return singularizeEntity(trimmed)
  return null
}

export function firstEntityKindWith(
  parts: readonly string[],
  toKind: (part: string) => string | null,
  skip: (part: string) => boolean,
): string | null {
  for (const part of parts) {
    if (!part || skip(part)) continue
    const fromKey = toKind(part)
    if (fromKey) return fromKey
  }
  return null
}

export function isOpTypeWord(part: string): boolean {
  return OP_TYPE_WORDS.has(part.toLowerCase())
}
