// Shared surface/differential request primitives: types, budgets, benign param-injection helpers.
// Consumed by the discovery surface engine, the discovery SPI, and the floor candidate planner.

import { createHash, randomBytes } from 'node:crypto'
import { BrokerDenied } from '../boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../boundary/transport/broker.ts'
import { universalParamLocations } from '../../replay-spec.ts'
import type { CsrfBind, UniversalParamLocation } from '../../replay-spec.ts'
import type { DifferentialProbeClass } from '../core/ports/floor-and-load.ts'
import type { Store } from '../store.ts'

export type SendResult =
  | { ok: true; ex: BrokerExchangeResult }
  | { ok: false; kind: 'denied' | 'approval' | 'error'; message: string }


export const surfaceParamLocations = universalParamLocations


export type SurfaceParamLocation = UniversalParamLocation


// Shared limits & helpers

export const defaultSurfaceMaxRequests = 150


export const surfaceMaxRequestsCeiling = 300


export type StopReason = 'circuit_open' | 'aborted' | 'budget' | 'approval_required' | 'denied'


export { normalizeEphemeralNoise, responseSimilarity } from '../core/text/response-similarity.ts'


export function clampMaxRequests(requested?: number): number {
  if (requested === undefined || !Number.isFinite(requested)) return defaultSurfaceMaxRequests
  return Math.max(1, Math.min(Math.floor(requested), surfaceMaxRequestsCeiling))
}


export function sha8(s: string): string {
  return createHash('sha256').update(s).digest('hex').slice(0, 8)
}


export function randToken(len = 8): string {
  return randomBytes(len).toString('hex').slice(0, len)
}


export function isPrivateOrLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '')
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0.0.0.0') return true
  if (h === 'metadata.google.internal' || h.startsWith('fe80:') || /^fd[0-9a-f]{2}:/.test(h)) return true
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
  if (!m) return false
  const a = Number(m[1])
  const b = Number(m[2])
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
}


export function setQueryParam(pathAndQuery: string, name: string, value: string): string {
  const url = new URL(pathAndQuery, 'http://kovo.invalid')
  url.searchParams.set(name, value)
  return url.pathname + url.search
}


export const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype'])
const MAX_JSON_PATH_DEPTH = 32
const MAX_PARAM_NAME_LENGTH = 256

export function isForbiddenProtoSegment(segment: string): boolean {
  return FORBIDDEN_PROTO_KEYS.has(segment) || FORBIDDEN_PROTO_KEYS.has(segment.trim())
}

/**
 * Returns true if any dot-separated or bracket-delimited segment of a parameter path targets a
 * JavaScript prototype accessor (`__proto__`, `constructor`, `prototype`).
 */
export function hasForbiddenProtoSegment(paramPath: string): boolean {
  if (!paramPath) return false
  for (const dotPart of paramPath.split('.')) {
    if (isForbiddenProtoSegment(dotPart)) return true
    if (dotPart.includes('[') || dotPart.includes(']')) {
      for (const sub of dotPart.split(/[[\]]/)) {
        if (sub && isForbiddenProtoSegment(sub)) return true
      }
    }
  }
  return false
}

export function assertSafeParamName(paramPath: string, contextLabel = 'Parameter'): void {
  if (typeof paramPath !== 'string' || paramPath.length === 0) {
    throw new BrokerDenied(`${contextLabel} name must be a non-empty string.`)
  }
  if (paramPath.length > MAX_PARAM_NAME_LENGTH || /[\r\n\0]/.test(paramPath)) {
    throw new BrokerDenied(`${contextLabel} name is too long or contains invalid control characters.`)
  }
  if (hasForbiddenProtoSegment(paramPath)) {
    throw new BrokerDenied(`${contextLabel} "${paramPath}" contains a forbidden prototype property segment.`)
  }
}

/**
 * Deep-clone untrusted JSON values into null-prototype object containers while stripping any
 * prototype accessor keys (`__proto__`, `constructor`, `prototype`) at every depth.
 */
export function toSafeJsonContainer(value: unknown, depth = 0): unknown {
  if (depth > MAX_JSON_PATH_DEPTH || value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) {
    return value.map(item => toSafeJsonContainer(item, depth + 1))
  }
  const out = Object.create(null) as Record<string, unknown>
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (isForbiddenProtoSegment(key)) continue
    Object.defineProperty(out, key, {
      value: toSafeJsonContainer((value as Record<string, unknown>)[key], depth + 1),
      writable: true,
      enumerable: true,
      configurable: true,
    })
  }
  return out
}

export function setJsonPath(target: Record<string, unknown>, dotPath: string, value: unknown): void {
  assertSafeParamName(dotPath, 'JSON path')
  const parts = dotPath.split('.')
  if (parts.length > MAX_JSON_PATH_DEPTH) {
    throw new BrokerDenied(`JSON path "${dotPath}" exceeds maximum nesting depth (${MAX_JSON_PATH_DEPTH}).`)
  }
  for (const part of parts) {
    if (!part || isForbiddenProtoSegment(part)) {
      throw new BrokerDenied(`JSON path "${dotPath}" contains an empty or forbidden segment.`)
    }
  }
  let cur: Record<string, unknown> | unknown[] = target
  for (let i = 0; i < parts.length - 1; i += 1) {
    const part = parts[i]!
    const nextIsIndex = /^\d{1,3}$/.test(parts[i + 1] ?? '')
    if (Array.isArray(cur)) {
      const index = /^\d{1,3}$/.test(part) ? Number(part) : 0
      const existing = Object.hasOwn(cur, index) ? cur[index] : undefined
      if (!existing || typeof existing !== 'object') {
        cur[index] = nextIsIndex ? [] : (Object.create(null) as Record<string, unknown>)
      }
      cur = cur[index] as Record<string, unknown> | unknown[]
    } else {
      const existing = Object.hasOwn(cur, part) ? cur[part] : undefined
      if (!existing || typeof existing !== 'object') {
        const nextContainer = nextIsIndex ? [] : (Object.create(null) as Record<string, unknown>)
        Object.defineProperty(cur, part, {
          value: nextContainer,
          writable: true,
          enumerable: true,
          configurable: true,
        })
      }
      cur = cur[part] as Record<string, unknown> | unknown[]
    }
  }
  const last = parts[parts.length - 1]!
  if (Array.isArray(cur)) {
    cur[/^\d{1,3}$/.test(last) ? Number(last) : 0] = value
  } else {
    Object.defineProperty(cur, last, {
      value,
      writable: true,
      enumerable: true,
      configurable: true,
    })
  }
}


export const forbiddenParamHeaders = /^(?:authorization|proxy-authorization|cookie|host|content-length|transfer-encoding|x-kovo-trace-id)$/i


export function escapeXmlText(value: string): string {
  // Escape &, <, > while intentionally preserving ' and " so SQLi quotes reach XML parsers intact.
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}


export function escapeXmlAttr(value: string): string {
  return escapeXmlText(value).replace(/"/g, '&quot;').replace(/'/g, '&apos;')
}


export interface UniversalInjectInput {
  pathAndQuery: string
  param: string
  paramLocation: SurfaceParamLocation
  value: string | number | boolean | Record<string, unknown>
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH'
  headers?: Record<string, string>
  jsonBody?: Record<string, unknown>
  formBody?: Record<string, string>
  xmlTemplate?: string
  graphqlQuery?: string
  session?: string
  csrfBind?: CsrfBind
  runId?: string
  assignmentId?: string
}


export function injectUniversalParam(input: UniversalInjectInput): InjectedRequest {
  const param = input.param || 'q'
  assertSafeParamName(param, 'Parameter')
  const location = input.paramLocation
  const strVal = typeof input.value === 'string'
    ? input.value
    : (typeof input.value === 'number' || typeof input.value === 'boolean' ? String(input.value) : JSON.stringify(input.value))
  const baseExtras: Partial<InjectedRequest> = {
    ...(input.session ? { session: input.session } : {}),
    ...(input.csrfBind !== undefined ? { csrfBind: input.csrfBind } : {}),
    ...(input.runId ? { runId: input.runId } : {}),
    ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
  }

  if (location === 'json') {
    const body = toSafeJsonContainer(input.jsonBody ?? {}) as Record<string, unknown>
    setJsonPath(body, param, input.value)
    return {
      method: input.method && input.method !== 'GET' ? input.method : 'POST',
      pathAndQuery: input.pathAndQuery,
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', ...(input.headers ?? {}) },
      ...baseExtras,
    }
  }

  if (location === 'form') {
    const params = new URLSearchParams()
    if (input.formBody) {
      for (const [k, v] of Object.entries(input.formBody)) {
        if (!hasForbiddenProtoSegment(k)) params.set(k, v)
      }
    } else if (input.jsonBody) {
      for (const [k, v] of Object.entries(input.jsonBody)) {
        if (!hasForbiddenProtoSegment(k) && v !== undefined && v !== null) {
          params.set(k, typeof v === 'object' ? JSON.stringify(v) : String(v))
        }
      }
    }
    if (typeof input.value === 'string' || typeof input.value === 'number' || typeof input.value === 'boolean') {
      params.set(param, String(input.value))
    } else {
      for (const op of Object.keys(input.value)) {
        if (hasForbiddenProtoSegment(op)) continue
        params.set(`${param}[${op}]`, String(input.value[op]))
      }
    }
    return {
      method: input.method && input.method !== 'GET' ? input.method : 'POST',
      pathAndQuery: input.pathAndQuery,
      body: params.toString(),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...(input.headers ?? {}) },
      ...baseExtras,
    }
  }

  if (location === 'path') {
    const qIdx = input.pathAndQuery.indexOf('?')
    const rawPath = qIdx >= 0 ? input.pathAndQuery.slice(0, qIdx) : input.pathAndQuery
    const qs = qIdx >= 0 ? input.pathAndQuery.slice(qIdx) : ''
    const encoded = encodeURIComponent(strVal)
    const tokenPatterns = [`{{val}}`, `{{${param}}}`, `{${param}}`, `:${param}`]
    let nextPath = rawPath
    let replaced = false
    for (const pat of tokenPatterns) {
      if (nextPath.includes(pat)) {
        nextPath = nextPath.split(pat).join(encoded)
        replaced = true
      }
    }
    if (!replaced) {
      nextPath = `${nextPath.replace(/\/+$/, '')}/${encoded}`
    }
    return {
      method: input.method ?? 'GET',
      pathAndQuery: `${nextPath}${qs}`,
      headers: input.headers,
      ...baseExtras,
    }
  }

  if (location === 'header') {
    if (forbiddenParamHeaders.test(param) || /[\r\n\0]/.test(param) || /[\r\n\0]/.test(strVal)) {
      throw new BrokerDenied(`Header parameter "${param}" is forbidden or contains invalid characters.`)
    }
    const headers: Record<string, string> = {}
    if (input.headers) {
      for (const [k, v] of Object.entries(input.headers)) {
        if (!isForbiddenProtoSegment(k)) {
          Object.defineProperty(headers, k, { value: v, writable: true, enumerable: true, configurable: true })
        }
      }
    }
    Object.defineProperty(headers, param, { value: strVal, writable: true, enumerable: true, configurable: true })
    return {
      method: input.method ?? 'GET',
      pathAndQuery: input.pathAndQuery,
      headers,
      ...baseExtras,
    }
  }

  if (location === 'xml') {
    const safeTag = param.replace(/[^A-Za-z0-9_:-]/g, '') || 'param'
    let xmlBody: string
    if (input.xmlTemplate) {
      xmlBody = input.xmlTemplate.replace(/(=["'])\{\{(?:val|[A-Za-z0-9_.-]+)\}\}/g, (_m, prefix: string) =>
        `${prefix}${escapeXmlAttr(strVal)}`,
      )
      xmlBody = xmlBody
        .replaceAll('{{val}}', escapeXmlText(strVal))
        .replaceAll(`{{${param}}}`, escapeXmlText(strVal))
    } else {
      xmlBody = `<?xml version="1.0" encoding="UTF-8"?><request><${safeTag}>${escapeXmlText(strVal)}</${safeTag}></request>`
    }
    const headers: Record<string, string> = { ...(input.headers ?? {}) }
    if (!Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) {
      headers['Content-Type'] = 'application/xml'
    }
    return {
      method: input.method && input.method !== 'GET' ? input.method : 'POST',
      pathAndQuery: input.pathAndQuery,
      body: xmlBody,
      headers,
      ...baseExtras,
    }
  }

  if (location === 'graphql_var') {
    const baseJson = toSafeJsonContainer(input.jsonBody ?? {}) as Record<string, unknown>
    const rawVars = Object.hasOwn(baseJson, 'variables') ? baseJson.variables : undefined
    const variables = (
      rawVars && typeof rawVars === 'object' && !Array.isArray(rawVars)
        ? rawVars
        : (Object.create(null) as Record<string, unknown>)
    ) as Record<string, unknown>
    setJsonPath(variables, param, input.value)
    const rootVar = param.split('.')[0].replace(/[^A-Za-z0-9_]/g, '') || 'q'
    const query = input.graphqlQuery ??
      (Object.hasOwn(baseJson, 'query') && typeof baseJson.query === 'string' && baseJson.query.trim()
        ? baseJson.query
        : `query($${rootVar}: String) { __typename }`)
    const payload = Object.create(null) as Record<string, unknown>
    for (const k of Object.keys(baseJson)) {
      if (isForbiddenProtoSegment(k)) continue
      Object.defineProperty(payload, k, { value: baseJson[k], writable: true, enumerable: true, configurable: true })
    }
    Object.defineProperty(payload, 'query', { value: query, writable: true, enumerable: true, configurable: true })
    Object.defineProperty(payload, 'variables', { value: variables, writable: true, enumerable: true, configurable: true })
    return {
      method: input.method && input.method !== 'GET' ? input.method : 'POST',
      pathAndQuery: input.pathAndQuery,
      body: JSON.stringify(payload),
      headers: { 'Content-Type': 'application/json', ...(input.headers ?? {}) },
      ...baseExtras,
    }
  }

  // Default: query
  if (typeof input.value === 'object' && input.value !== null) {
    const url = new URL(input.pathAndQuery, 'http://kovo.invalid')
    for (const op of Object.keys(input.value)) {
      if (hasForbiddenProtoSegment(op)) continue
      url.searchParams.set(`${param}[${op}]`, String(input.value[op]))
    }
    return {
      method: input.method ?? 'GET',
      pathAndQuery: url.pathname + url.search,
      headers: input.headers,
      ...(input.method === 'POST' && input.jsonBody ? { body: JSON.stringify(toSafeJsonContainer(input.jsonBody)) } : {}),
      ...baseExtras,
    }
  }
  return {
    method: input.method ?? 'GET',
    pathAndQuery: setQueryParam(input.pathAndQuery, param, String(input.value)),
    headers: input.headers,
    ...(input.method === 'POST' && input.jsonBody ? { body: JSON.stringify(toSafeJsonContainer(input.jsonBody)) } : {}),
    ...baseExtras,
  }
}


// probe_differential: benign, non-destructive control-vs-probe matrices

export type { DifferentialProbeClass }


export interface ProbeDifferentialRequest {
  probeClass: DifferentialProbeClass
  origin: string
  /** Endpoint path+query. authz_matrix requires a {{id}} placeholder. */
  pathAndQuery: string
  /** True when the probe runs under the run-scoped staging tenant contract. */
  staging?: boolean
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  /** Parameter under test (sqli_boolean, sqli_time_diff, ssti_math, nosqli_type, xss_context) */
  param?: string
  paramLocation?: SurfaceParamLocation
  jsonBody?: Record<string, unknown>
  formBody?: Record<string, string>
  xmlTemplate?: string
  graphqlQuery?: string
  baselineValue?: string
  persona?: string
  session?: string
  csrfBind?: CsrfBind
  headers?: Record<string, string>
  /** ssrf_canary: candidate URL/webhook/redirect parameter names */
  ssrfParams?: string[]
  injectHeaders?: boolean
  waitMs?: number
  delayMs?: number
  dialect?: 'mysql' | 'postgres' | 'mssql' | 'sqlite'
  customPayload?: string
  candidateFields?: string[]
  jwksUrl?: string
  testHostPoison?: boolean
  runId?: string
  assignmentId?: string
  storage?: Store
  /** authz_matrix function-level bodies (positional array for server actions or keyed object). */
  functionBody?: unknown
  /** authz_matrix & producer-consumer BOLA lifecycle */
  dependencyId?: string
  producerPath?: string
  producerBody?: Record<string, unknown>
  resourceIds?: string[]
  ownerPersona?: string
  otherPersona?: string
  includeAnonymous?: boolean
  includeHeaderBypass?: boolean
  /** workflow_invariant */
  quantityField?: string
  createPath?: string
  expectedTransitions?: string[]
  /** workflow_invariant: readable route whose JSON state proves the conserved value/bound. */
  workflowReadPath?: string
  /** workflow_invariant: collection list used to resolve a seeded transition target. */
  workflowListPath?: string
  /** workflow_invariant: endpoint template (with its original path placeholder) for the transition. */
  workflowTargetTemplate?: string
  /** workflow_invariant: the same transition must be rejected once the object left its prior state. */
  repeatTransition?: boolean
  /** workflow_invariant: a write carrying a numeric price must not rewrite the server-side catalog. */
  priceTrust?: boolean
  /** workflow_invariant: repeating a settled money mutation must not create a second settlement. */
  repeatMutation?: boolean
  /** graphql_audit schema-driven SDL resolver fuzzer */
  sdl?: string
  /**
   * csrf_state_change: GET route that exposes the mutated value, the JSON field that carries it,
   * and the mutation body field. `controlValue` restores/keeps the baseline state and
   * `expectedValue` is the value only the tokenless probe write should produce.
   */
  readPath?: string
  stateField?: string
  bodyField?: string
  controlValue?: string | number | boolean
  expectedValue?: string | number | boolean
  /** GET routes to visit before a CSRF control write so the session jar holds the token. */
  csrfPrimePaths?: string[]
  /** Ordered read routes for CSRF state proof (detail page, parent, collection list). */
  readPathCandidates?: string[]
  /** Body encodings the endpoint actually accepts; the CSRF probe must not send a mismatched one. */
  bodyEncodings?: Array<'json' | 'form'>
  /** Identifier used to locate the mutated record inside a collection read. */
  stateRecordId?: string
  /** Foreign Origin header for the tokenless CSRF probe (never sent on the control). */
  foreignOrigin?: string
  /** bodyShape hints for CSRF writes that use an action envelope (e.g. {field,value}). */
  writeBody?: Record<string, unknown>
  /** webhook_signature_bypass: signature header/body hints and read-back state. */
  webhookHeader?: string
  webhookBody?: Record<string, unknown>
  readStateField?: string
  readStateValue?: string | number | boolean
  /** open_redirect_differential: benign target and observed trusted prefixes for prefix-bypass variants. */
  redirectBaseTargets?: string[]
  /** authz_matrix write-path BOLA: verify cross-tenant mutation with an owner read-back. */
  writePathRead?: boolean
  /** authz_matrix: non-entitled viewer actor for secret-marker disclosure scanning. */
  secretScan?: boolean
  viewerPersona?: string
  /** Persona user ids used to interpret ownership fields in cross-persona GraphQL reads. */
  ownerUserId?: string
  otherUserId?: string
  testMutations?: boolean
  maxDepth?: number
  maxAliases?: number
  maxRequests?: number
  /** ssrf_canary: loopback origins published by the target's own config/discovery routes. */
  internalTargets?: string[]
  /** graphql_audit: candidate root fields mined from discovered collection nouns (no SDL needed). */
  graphqlRoots?: string[]
  /** graphql_audit: other-actor object ids harvested from each root's own collection route. */
  graphqlSeedsByRoot?: Record<string, string[]>
  /** auth_protocol_audit: body/header field names that carry a token. */
  tokenFields?: string[]
  /** auth_protocol_audit: session-derived scalar claims for a forged token payload. */
  identityClaims?: Record<string, string>
  /** csrf_state_change: create-shaped write that is read back through its detail template. */
  createReadTemplate?: string
  /** cache_poison_deception: a different resource path that is guaranteed to be a cache miss. */
  crossControlPath?: string
  /** cache_poison_deception: resolved owner/other resource ids (diagnostics + spec selection). */
  crossActorSeeds?: { owner?: string; other?: string }
  /** cache_poison_deception: tenant/store markers observed in each actor's own session claims. */
  actorMarkers?: { owner?: string; other?: string }
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}


export interface DifferentialResult {
  probeClass: DifferentialProbeClass
  origin: string
  pathAndQuery: string
  verdict: 'signal' | 'no_signal' | 'inconclusive'
  summary: string
  anomalies: Array<Record<string, unknown>>
  details: Record<string, unknown>
  requestsSent: number
  exchangeIds: string[]
  stoppedReason: StopReason | null
  notes: string[]
  durationMs: number
}


export type InjectedRequest = Pick<
  BrokerHttpRequest,
  'pathAndQuery' | 'body' | 'headers' | 'method' | 'persona' | 'session' | 'csrfBind' | 'authMutation' | 'probeClass' | 'cacheVerify' | 'runId' | 'assignmentId'
>
