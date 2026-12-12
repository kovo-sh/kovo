import { createHash } from 'node:crypto'
import { BrokerDenied } from '../transport/broker.ts'
import { isGrantedLoopbackOrigin } from '../transport/request-admission-scope.ts'
import { isSessionDestructiveOperationText } from '../transport/session-destructive-vocabulary.ts'
import type { Grant } from '../transport/broker.ts'
import type { WireTapDeps } from './wire-tap.ts'
import type { NamedSecret } from '../../redact.ts'
import type { RuntimeBrowserSubresources } from '../../core/ports/kovo-scan-runtime.ts'
import {
  detectMethodOverride,
  evaluateBrowserScopeRequest,
  originRoleFor,
} from '../../core/scope/policy.ts'
import {
  graphqlMutationRootFields,
  isReadOnlyGraphqlPayload,
} from '../../protocol/graphql-document-ops.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { classifyHostLiteral } from '../egress/gateway.ts'
import {
  decodeProtocolRequest,
  isProtocolReadOperation,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import type {
  AssetOriginScope,
  BrowserHarvestMode,
  BrowserRequestClassification,
  BrowserSessionBundle,
} from './scoped-browser-types.ts'

const allowedMethods = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const unsafeSelectorPattern = /[<>{};`\\]|javascript:/i

export function resolveBundleAllowedOrigins(
  grant: Grant,
  persona: string | undefined,
  initialOrigin: string,
): string[] {
  const out = new Set<string>([initialOrigin])
  if (persona) {
    const resolved = grant.personas?.get(persona)
    for (const candidate of resolved?.originAllowlist ?? []) {
      try {
        const parsed = new URL(candidate)
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
          out.add(parsed.origin)
        }
      } catch {
        // Ignore malformed allowlist entries.
      }
    }
  }
  return [...out]
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase()
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '[::1]' || lower === '::1'
}

/**
 * The ONE plaintext-loopback grant rule (owned by request admission, re-exported for the WireTap classifier and the
 * visit/pooled loopback proxies' `allowLoopbackOrigin`): a page the classifier admits is never refused again by the
 * proxy's plaintext/loopback gate or by broker admission.
 */
export { isGrantedLoopbackOrigin }

function areSiblingSiteOrigins(originA: string, originB: string): boolean {
  let urlA: URL
  let urlB: URL
  try {
    urlA = new URL(originA)
    urlB = new URL(originB)
  } catch {
    return false
  }
  const hostA = urlA.hostname.toLowerCase()
  const hostB = urlB.hostname.toLowerCase()
  if (hostA === hostB) return true
  if (isLoopbackHost(hostA) && isLoopbackHost(hostB)) return true
  const labelsA = hostA.split('.').filter(Boolean)
  const labelsB = hostB.split('.').filter(Boolean)
  if (labelsA.length >= 2 && labelsB.length >= 2) {
    const tailA = `${labelsA[labelsA.length - 2]}.${labelsA[labelsA.length - 1]}`
    const tailB = `${labelsB[labelsB.length - 2]}.${labelsB[labelsB.length - 1]}`
    if (tailA === tailB) return true
  }
  return false
}

/**
 * Resolve whether a browser subrequest may attach `persona` credentials.
 *
 * Security invariants:
 * - Never attaches credentials to passive asset hydration (`assetHydration === true`).
 * - Always attaches for exact same-origin requests (`targetOrigin === pageOrigin`).
 * - For cross-origin requests (e.g. an SPA on `app.example.com` calling a sibling API on
 *   `api.example.com`), attaches `persona` ONLY when:
 *   1. `grant.canRead(targetOrigin)` is true (strictly in-scope target origin), AND
 *   2. `targetOrigin` is explicitly listed in `grant.personas.get(persona).originAllowlist`
 *      (strictly refusing out-of-scope or third-party origins — zero credential leakage), AND
 *   3. Not explicitly excluded by a non-credentialed `validatedFetch` (`credentials !== 'include'`), AND
 *   4. The request carries credentials, is same-site / sibling API, or is an API/navigation fetch.
 */
export function resolvePersonaForBrowserRequest(params: {
  persona: string | undefined
  pageOrigin: string
  targetOrigin: string
  grant: Pick<Grant, 'canRead' | 'personas'>
  assetHydration: boolean
  resourceType: string
  requestHeaders: Record<string, string>
  validatedFetch?: { origin: string; credentials: 'include' | 'same-origin' | 'omit' } | null
}): string | undefined {
  const {
    persona,
    pageOrigin,
    targetOrigin,
    grant,
    assetHydration,
    resourceType,
    requestHeaders,
    validatedFetch,
  } = params
  if (!persona || assetHydration) return undefined
  if (targetOrigin === pageOrigin) return persona
  if (!grant.canRead(targetOrigin)) return undefined

  const resolvedPersona = grant.personas?.get(persona)
  if (!resolvedPersona || resolvedPersona.originAllowlist.length === 0) return undefined
  let allowlisted = false
  for (const entry of resolvedPersona.originAllowlist) {
    try {
      const parsed = new URL(entry)
      if (
        (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
        parsed.origin === targetOrigin
      ) {
        allowlisted = true
        break
      }
    } catch {
      // Ignore malformed allowlist entries (fail closed).
    }
  }
  if (!allowlisted) return undefined

  if (validatedFetch && validatedFetch.origin === targetOrigin) {
    return validatedFetch.credentials === 'include' ? persona : undefined
  }

  let hasCredentialHeader = false
  let secFetchSite = ''
  let secFetchMode = ''
  for (const [key, value] of Object.entries(requestHeaders)) {
    const lower = key.toLowerCase()
    if ((lower === 'cookie' || lower === 'authorization') && value.trim().length > 0) {
      hasCredentialHeader = true
    } else if (lower === 'sec-fetch-site') {
      secFetchSite = value.trim().toLowerCase()
    } else if (lower === 'sec-fetch-mode') {
      secFetchMode = value.trim().toLowerCase()
    }
  }

  if (hasCredentialHeader) return persona
  if (secFetchSite === 'same-site' || secFetchSite === 'same-origin') return persona
  if (secFetchMode === 'cors' || secFetchMode === 'navigate') return persona
  if (
    resourceType === 'fetch' ||
    resourceType === 'xhr' ||
    resourceType === 'document' ||
    resourceType === 'other'
  ) {
    return persona
  }
  if (areSiblingSiteOrigins(pageOrigin, targetOrigin)) return persona
  return undefined
}

// ---------------------------------------------------------------------------------------------
// Passive asset-origin scope + read-only GraphQL/RPC POST classification
// ---------------------------------------------------------------------------------------------

/**
 * Match a browser request origin against the passive asset scope. Fail-closed: malformed entries,
 * wildcard-all patterns, and non-HTTP origins never match. `*.example.com` matches subdomains,
 * never the apex unless the apex is listed separately.
 */
export function isAssetOriginAllowed(origin: string, scope: AssetOriginScope | undefined): boolean {
  if (!scope) return false
  let parsed: URL
  try {
    parsed = new URL(origin)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  if (scope.allowlist) {
    try {
      if (scope.allowlist(parsed.origin)) return true
    } catch {
      return false
    }
  }
  const hostAndPort = parsed.host.toLowerCase()
  const hostOnly = parsed.hostname.toLowerCase()
  // B5: host-only / wildcard patterns name a public HTTPS host: they match port 443 only (never every port) and
  // never grant a loopback/private address (an explicit `scheme://host:port` entry or the allowlist must name it).
  const localHost = (classifyHostLiteral(hostOnly) ?? 'public') !== 'public'
  const hostPatternEligible = !localHost && effectiveAssetPort(parsed) === 443
  for (const raw of scope.origins ?? []) {
    const pattern = raw.trim().toLowerCase()
    if (!pattern || pattern === '*' || pattern === '*/*') continue
    if (pattern.includes('://')) {
      try {
        if (new URL(pattern).origin === parsed.origin) return true
      } catch {
        /* ignore malformed */
      }
      continue
    }
    if (pattern.startsWith('*.')) {
      const bare = pattern.slice(2)
      if (!bare || !hostPatternEligible) continue
      if (hostOnly !== bare && hostOnly.endsWith(`.${bare}`)) return true
      continue
    }
    if (pattern === hostOnly && hostPatternEligible) return true
    if (pattern !== hostOnly && pattern === hostAndPort && !localHost) return true
  }
  return false
}

function effectiveAssetPort(url: URL): number {
  if (url.port) return Number(url.port)
  return url.protocol === 'https:' ? 443 : 80
}

/** Read-only GraphQL body via the token parser shared with the oracle plane (`isReadOnlyGraphqlPayload`). */
export function isReadOnlyGraphqlOperation(body: string | null | undefined): boolean {
  return typeof body === 'string' && isReadOnlyGraphqlPayload(body)
}

/**
 * Operation IR verdict for a body-carrying request: decoded by the ONE protocol codec stack
 * (`decodeProtocolRequest`: next-action / tRPC / GraphQL / JSON-RPC / REST). Framework RPC shapes and their
 * read-only-ness come from the codecs, never from browser-local path regexes or method-name wordlists.
 */
function decodeBrowserProtocolRequest(input: {
  method: string
  url: URL
  headers?: Record<string, string> | undefined
  body?: string | null | undefined
}): DecodedRequest {
  return decodeProtocolRequest({
    origin: input.url.origin,
    method: input.method,
    path: `${input.url.pathname}${input.url.search}`,
    ...(input.headers ? { headers: input.headers } : {}),
    ...(typeof input.body === 'string' ? { body: input.body } : {}),
  })
}

/**
 * Read-only POST verdict. GraphQL (and REST-decoded raw documents) stay on the token parser shared with the oracle
 * plane (`isReadOnlyGraphqlPayload`, strictly fail-closed on unbalanced / oversized / ambiguous documents); every
 * other protocol (JSON-RPC, tRPC, server actions) takes the Operation IR codec verdict. No method-name wordlists.
 */
export function isReadOnlyProtocolPost(input: {
  url: URL
  headers?: Record<string, string> | undefined
  body?: string | null | undefined
}): boolean {
  const decoded = decodeBrowserProtocolRequest({ ...input, method: 'POST' })
  if (decoded.transport === 'graphql' || decoded.transport === 'rest') {
    return isReadOnlyGraphqlOperation(input.body)
  }
  return isProtocolReadOperation(decoded)
}

// ---------------------------------------------------------------------------------------------
// Session-destructive guard (`safe_interactive` harvest mode)
// ---------------------------------------------------------------------------------------------

/** Operation names carried in a body (GraphQL `operationName` + root mutation fields, JSON-RPC `method`). */
function bodyOperationNames(body: string | null | undefined): string[] {
  if (!body || !body.trim()) return []
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return []
  }
  const names: string[] = []
  const envelopes = Array.isArray(parsed) ? parsed : [parsed]
  for (const envelope of envelopes) {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) continue
    const record = envelope as Record<string, unknown>
    for (const key of ['operationName', 'method']) {
      const value = record[key]
      if (typeof value === 'string') names.push(value)
    }
    if (typeof record.query === 'string') {
      // Unparseable documents expose their whole text to the destructive predicate (fail closed).
      names.push(...(graphqlMutationRootFields(record.query) ?? [record.query]))
    }
  }
  return names
}

/**
 * Hard-abort reason for a `safe_interactive` request: every request whose effective verb is `DELETE` (the literal
 * verb or any method-override carrier — header, `_method` query/form/JSON/multipart field, resolved by the
 * canonical {@link detectMethodOverride}), any body the override scan cannot fully classify, and any body operation
 * name that is session-destructive (the shared `session-destructive-vocabulary.ts` the broker path shield reads). URL
 * paths are never matched against vocabulary here. `null` = not destructive.
 */
export function harvestDestructiveReason(input: {
  method: string
  url: URL
  headers?: Record<string, string | string[] | undefined> | undefined
  body?: string | null
}): string | null {
  const override = detectMethodOverride({
    method: input.method,
    pathAndQuery: `${input.url.pathname}${input.url.search}`,
    ...(input.headers ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  if (override.effectiveMethod === 'DELETE') return 'harvest_delete_blocked'
  if (override.hasOverrideRisk && !override.hasOverride) return 'harvest_override_unscannable'
  if (bodyOperationNames(input.body).some(isSessionDestructiveOperationText))
    return 'harvest_session_destructive'
  return null
}

/** Framework RPC POST: Operation IR decodes a non-REST protocol (server action, tRPC, GraphQL, JSON-RPC). */
export function isFrameworkRpcPost(input: {
  method: string
  url: URL
  headers?: Record<string, string>
  body?: string | null
}): boolean {
  if (input.method.toUpperCase() !== 'POST') return false
  return decodeBrowserProtocolRequest({ ...input, method: 'POST' }).transport !== 'rest'
}

/** `safe_interactive` only applies at Tier >= 2; lower tiers always degrade to `read_only`. */
export function effectiveHarvestMode(
  mode: BrowserHarvestMode | undefined,
  tier: number,
): BrowserHarvestMode {
  return mode === 'safe_interactive' && tier >= 2 ? 'safe_interactive' : 'read_only'
}

/**
 * Single decision point for every intercepted browser request. Read-only GraphQL/RPC POSTs are
 * classified below Tier 3 (the broker remains the authoritative boundary for the wire request).
 *
 * Plaintext `http:` is admitted under the local-lab opt-in, or for an exact in-scope (`canRead`) origin on a
 * loopback host: loopback bytes never leave the machine, so the plaintext-transport gate has nothing to protect,
 * while origin scope (scheme + host + port) stays with `canRead` and the broker. Without this, a grant that
 * explicitly approves `http://127.0.0.1:<port>` (hosted arena runtime, no process env opt-in) aborted its own
 * document navigation with `ERR_BLOCKED_BY_CLIENT` (`invalid_protocol`).
 */
export function classifyBrowserHttpRequest(input: {
  method: string
  url: string
  body?: string | null
  tier: number
  canRead: (origin: string) => boolean
  allowLocalLab: boolean
  assetScope?: AssetOriginScope | undefined
  /** v6 three-tier scope: when present, the single `scope-policy` classifier is authoritative. Required key: callers must state `undefined` explicitly to use the legacy classifier. */
  scopePolicy: ScopePolicy | undefined
  /** Request headers (framework RPC detection in `safe_interactive`). */
  headers?: Record<string, string>
  /** Browser harvest mode; `safe_interactive` (Tier >= 2) admits benign writes and hard-aborts destructive ones. */
  harvestMode?: BrowserHarvestMode
}): BrowserRequestClassification {
  const method = input.method.toUpperCase()
  let parsed: URL
  try {
    parsed = new URL(input.url)
  } catch {
    return {
      allowed: false,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: 'malformed_url',
    }
  }
  const harvestMode = effectiveHarvestMode(input.harvestMode, input.tier)
  if (harvestMode === 'safe_interactive') {
    // Deny-only tightening: evaluated before (and never widening) the scope-policy decision.
    const destructive = harvestDestructiveReason({
      method,
      url: parsed,
      headers: input.headers,
      body: input.body ?? null,
    })
    if (destructive) {
      return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: destructive }
    }
  }
  const grantedLoopback = isGrantedLoopbackOrigin(parsed.origin, input.canRead)
  if (input.scopePolicy) {
    // An exact granted loopback origin (scheme + host + port via `canRead`) that the scope policy assigns NO role is
    // evaluated as a target origin (every mode rule still applies) instead of an early `out_of_scope`; an origin the
    // policy already lists keeps its own role.
    const scopePolicy =
      grantedLoopback && originRoleFor(input.scopePolicy, parsed.origin) === null
        ? {
            ...input.scopePolicy,
            targetOrigins: [...input.scopePolicy.targetOrigins, parsed.origin],
          }
        : input.scopePolicy
    const decision = evaluateBrowserScopeRequest(scopePolicy, {
      origin: parsed.origin,
      method,
      pathAndQuery: `${parsed.pathname}${parsed.search}`,
      body: input.body ?? null,
      redirectHop: true,
    })
    return {
      allowed: decision.allowed,
      assetHydration: decision.allowed && decision.role === 'asset',
      readOnlyGraphql: false,
      reason: decision.allowed ? null : decision.code,
    }
  }
  const inScope = input.canRead(parsed.origin)
  const protocolOk =
    parsed.protocol === 'https:' ||
    (parsed.protocol === 'http:' && (input.allowLocalLab || grantedLoopback))
  const readOnlyGraphql =
    method === 'POST' &&
    isReadOnlyProtocolPost({ url: parsed, headers: input.headers, body: input.body ?? null })

  if (!inScope) {
    // Passive hydration only: GET/HEAD from an explicit asset origin. Everything else fails closed.
    if (protocolOk && isAssetOriginAllowed(parsed.origin, input.assetScope)) {
      if (method === 'GET' || method === 'HEAD') {
        return { allowed: true, assetHydration: true, readOnlyGraphql: false, reason: null }
      }
      return {
        allowed: false,
        assetHydration: false,
        readOnlyGraphql: false,
        reason: 'asset_origin_active_probe',
      }
    }
    return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: 'out_of_scope' }
  }

  if (!protocolOk)
    return {
      allowed: false,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: 'invalid_protocol',
    }
  if (!allowedMethods.has(method))
    return {
      allowed: false,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: 'method_not_allowed',
    }

  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
  }
  if (method === 'POST') {
    if (readOnlyGraphql)
      return { allowed: true, assetHydration: false, readOnlyGraphql: true, reason: null }
    if (input.tier >= 2)
      return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
    return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: 'tier_too_low' }
  }
  // `safe_interactive`: benign create/draft PUT/PATCH at Tier 2 (destructive shapes were aborted above).
  if (harvestMode === 'safe_interactive' && (method === 'PUT' || method === 'PATCH'))
    return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
  if (input.tier >= 3)
    return { allowed: true, assetHydration: false, readOnlyGraphql: false, reason: null }
  return { allowed: false, assetHydration: false, readOnlyGraphql: false, reason: 'tier_too_low' }
}

/** Canonical classifier + persona resolver injected into the single WireTap (`wire-tap.ts`). */
export const wireTapDeps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}

/** Collects secret material seeded into a browser context so EgressSanitizer scrubs every field (H-8). */
export function collectBundleSecrets(
  bundle: BrowserSessionBundle | null | undefined,
): NamedSecret[] {
  if (!bundle) return []
  const out: NamedSecret[] = []
  for (const c of bundle.cookies ?? []) {
    if (c.value && c.value.length >= 6)
      out.push({ value: c.value, placeholder: `[redacted:cookie:${c.name}]` })
  }
  for (const [k, v] of Object.entries(bundle.localStorage ?? {})) {
    if (v && v.length >= 8) out.push({ value: v, placeholder: `[redacted:storage:${k}]` })
  }
  for (const [k, v] of Object.entries(bundle.sessionStorage ?? {})) {
    if (v && v.length >= 8) out.push({ value: v, placeholder: `[redacted:storage:${k}]` })
  }
  for (const [k, v] of Object.entries(bundle.headers ?? {})) {
    const trimmed = v.replace(/^Bearer\s+/i, '').trim()
    if (trimmed.length >= 6)
      out.push({ value: trimmed, placeholder: `[redacted:header:${k.toLowerCase()}]` })
  }
  return out
}

export function validateSafeSelector(selector: string, origin: string, grant: Grant) {
  if (!selector.trim() || selector.length > 256 || unsafeSelectorPattern.test(selector)) {
    grant.audit('denied', origin)
    throw new BrokerDenied('Browser selector must be a safe CSS selector.')
  }
}

// ---------------------------------------------------------------------------------------------
// Document-referenced passive subresources (`<script src>` / stylesheet `<link href>`)
// ---------------------------------------------------------------------------------------------

/** A passive subresource the in-scope document itself references; `href` is absolute and fragment-free. */
export interface PassiveSubresourceReference {
  readonly href: string
  /** Playwright `resourceType` the reference loads as (the only request shape it admits). */
  readonly kind: 'script' | 'stylesheet'
  /** Raw `integrity` (SRI) attribute; `null` when the element carries none. */
  readonly integrity: string | null
}

/** Host facts of one visit's passive subresource gate (`xss_no_sink_witness` diagnostics). */
export type PassiveSubresourceReport = RuntimeBrowserSubresources

/** HTML raw-text / RCDATA elements: their content is never markup, so the tag scan skips to their end tag. */
const RAW_TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'script',
  'style',
  'textarea',
  'title',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
  'noscript',
])

const isAsciiAlpha = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
const isTagNameChar = (c: number): boolean => isAsciiAlpha(c) || (c >= 48 && c <= 57) || c === 45
const isHtmlSpace = (c: number): boolean => c === 32 || c === 9 || c === 10 || c === 12 || c === 13

/** HTML tokenizer attribute pass from `at` (just past the tag name) to the tag's `>`; the first duplicate wins. */
function readTagAttributes(html: string, at: number): { attrs: Map<string, string>; end: number } {
  const attrs = new Map<string, string>()
  let i = at
  while (i < html.length) {
    const c = html.charCodeAt(i)
    if (isHtmlSpace(c) || c === 47) {
      i++
      continue
    }
    if (c === 62) return { attrs, end: i + 1 }
    const nameStart = i
    while (i < html.length) {
      const n = html.charCodeAt(i)
      if (isHtmlSpace(n) || n === 47 || n === 62 || (n === 61 && i > nameStart)) break
      i++
    }
    const name = html.slice(nameStart, i).toLowerCase()
    while (i < html.length && isHtmlSpace(html.charCodeAt(i))) i++
    let value = ''
    if (html.charCodeAt(i) === 61) {
      i++
      while (i < html.length && isHtmlSpace(html.charCodeAt(i))) i++
      const q = html.charCodeAt(i)
      if (q === 34 || q === 39) {
        const close = html.indexOf(String.fromCharCode(q), i + 1)
        const stop = close === -1 ? html.length : close
        value = html.slice(i + 1, stop)
        i = stop + 1
      } else {
        const valueStart = i
        while (i < html.length && !isHtmlSpace(html.charCodeAt(i)) && html.charCodeAt(i) !== 62) i++
        value = html.slice(valueStart, i)
      }
    }
    if (!attrs.has(name)) attrs.set(name, value)
  }
  return { attrs, end: html.length }
}

/** Index of the raw-text element's case-insensitive `</name` end tag at or after `from` (-1 = unterminated). */
function rawTextEnd(html: string, name: string, from: number): number {
  for (let i = html.indexOf('</', from); i !== -1; i = html.indexOf('</', i + 2)) {
    if (html.slice(i + 2, i + 2 + name.length).toLowerCase() === name) return i
  }
  return -1
}

/** Structural start-tag scan (comments and raw-text element content are never markup). */
function scanStartTags(
  html: string,
  visit: (name: string, attrs: Map<string, string>) => void,
): void {
  let i = html.indexOf('<')
  while (i !== -1 && i < html.length) {
    if (html.startsWith('<!--', i)) {
      const close = html.indexOf('-->', i + 4)
      if (close === -1) return
      i = html.indexOf('<', close + 3)
      continue
    }
    if (!isAsciiAlpha(html.charCodeAt(i + 1))) {
      i = html.indexOf('<', i + 1)
      continue
    }
    let j = i + 1
    while (j < html.length && isTagNameChar(html.charCodeAt(j))) j++
    const name = html.slice(i + 1, j).toLowerCase()
    const { attrs, end } = readTagAttributes(html, j)
    visit(name, attrs)
    let next = end
    if (RAW_TEXT_ELEMENTS.has(name)) {
      next = rawTextEnd(html, name, end)
      if (next === -1) return
    }
    i = html.indexOf('<', next)
  }
}

/** Absolute fragment-free http(s) href of an attribute URL, or `null`. */
function subresourceHref(raw: string, base: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed || !URL.canParse(trimmed, base)) return null
  const url = new URL(trimmed, base)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  url.hash = ''
  return url.href
}

/**
 * The `<script src>` and stylesheet `<link href>` subresources an HTML document references, by structural tag scan
 * (never a host / CDN list). Each URL resolves against the document URL and, when the document declares one, its
 * `<base href>` too (a reference either resolution names is the document's own).
 */
export function documentSubresourceReferences(
  html: string,
  documentUrl: string,
): PassiveSubresourceReference[] {
  const found: {
    raw: string
    kind: PassiveSubresourceReference['kind']
    integrity: string | null
  }[] = []
  let base: string | null = null
  scanStartTags(html, (name, attrs) => {
    if (name === 'base' && base === null && attrs.has('href')) {
      base = subresourceHref(attrs.get('href') ?? '', documentUrl)
      return
    }
    const integrity = attrs.get('integrity') ?? null
    if (name === 'script' && attrs.has('src')) {
      found.push({ raw: attrs.get('src') ?? '', kind: 'script', integrity })
      return
    }
    const rel = (attrs.get('rel') ?? '').toLowerCase().split(/[\t\n\f\r ]+/)
    if (name === 'link' && attrs.has('href') && rel.includes('stylesheet')) {
      found.push({ raw: attrs.get('href') ?? '', kind: 'stylesheet', integrity })
    }
  })
  const bases: string[] = base === null ? [documentUrl] : [documentUrl, base]
  const out: PassiveSubresourceReference[] = []
  for (const ref of found) {
    for (const b of bases) {
      const href = subresourceHref(ref.raw, b)
      if (href !== null) out.push({ href, kind: ref.kind, integrity: ref.integrity })
    }
  }
  return out
}

/** SRI digest algorithms (W3C Subresource Integrity), weakest to strongest. */
const SRI_ALGORITHMS = ['sha256', 'sha384', 'sha512'] as const

export type SubresourceIntegrityCheck = 'absent' | 'verified' | 'mismatch' | 'unparseable'

/**
 * W3C SRI check of exact response bytes: the strongest listed algorithm decides, and any of its digests matching
 * passes. Fail-closed: an `integrity` attribute naming no supported digest is `unparseable` (never admitted).
 */
export function verifySubresourceIntegrity(
  integrity: string | null,
  bytes: Buffer,
): SubresourceIntegrityCheck {
  if (integrity === null) return 'absent'
  const byAlg = new Map<string, string[]>()
  for (const token of integrity.split(/[\t\n\f\r ]+/)) {
    const dash = token.indexOf('-')
    const alg = token.slice(0, dash).toLowerCase()
    if (dash <= 0 || !(SRI_ALGORITHMS as readonly string[]).includes(alg)) continue
    const digest = token.slice(dash + 1).split('?')[0] ?? ''
    if (digest) byAlg.set(alg, [...(byAlg.get(alg) ?? []), digest])
  }
  const strongest = [...SRI_ALGORITHMS].reverse().find(alg => byAlg.has(alg))
  if (strongest === undefined) return 'unparseable'
  const actual = createHash(strongest).update(bytes).digest('base64')
  const accepted = (byAlg.get(strongest) ?? []).map(d => d.replace(/-/g, '+').replace(/_/g, '/'))
  return accepted.includes(actual) ? 'verified' : 'mismatch'
}

/**
 * Per-visit ledger of the subresources the visit's in-scope documents referenced (exact URLs, never origins alone),
 * the first parsed document's byte size, and every refused subrequest origin with its count. Lives and dies with one
 * isolated visit.
 */
export class PassiveSubresourceLedger {
  private readonly references = new Map<string, PassiveSubresourceReference>()
  private readonly denials = new Map<string, number>()
  private readonly pinned = new Map<string, string>()
  private documentBytes: number | null = null

  /** Record a brokered in-scope 2xx document: its byte size (first one only) and every subresource it references. */
  observeDocument(documentUrl: string, body: string): void {
    if (this.documentBytes === null) this.documentBytes = Buffer.byteLength(body, 'utf8')
    for (const ref of documentSubresourceReferences(body, documentUrl)) {
      if (!this.references.has(ref.href)) this.references.set(ref.href, ref)
    }
  }

  /** The reference naming exactly this request URL (fragment ignored), if any. */
  referenceFor(url: URL): PassiveSubresourceReference | undefined {
    const href = new URL(url.href)
    href.hash = ''
    return this.references.get(href.href)
  }

  /** A gate-served subresource and the SHA-256 of the pinned bytes it executed. */
  recordPinned(href: string, sha256: string): void {
    this.pinned.set(href, sha256)
  }

  recordDenied(origin: string): void {
    this.denials.set(origin, (this.denials.get(origin) ?? 0) + 1)
  }

  report(): PassiveSubresourceReport {
    return {
      documentBytes: this.documentBytes,
      denied: [...this.denials].map(([origin, count]) => ({ origin, count })),
      pinned: [...this.pinned].map(([href, sha256]) => ({ href, sha256 })),
    }
  }
}

/**
 * Grant of ONE admitted document-referenced subresource hop: the asset origin joins the scope policy as a passive
 * `asset` origin (GET/HEAD hydration only, never probed, never credentialed) so the WireTap classifier and broker
 * admission agree. `canRead` is never widened (an asset origin must never resolve as a credentialed target).
 */
export function passiveSubresourceGrant(grant: Grant, assetOrigin: string): Grant {
  if (!grant.scopePolicy) return grant
  const assetOrigins = [...(grant.scopePolicy.assetOrigins ?? []), assetOrigin]
  return { ...grant, scopePolicy: { ...grant.scopePolicy, assetOrigins } }
}

/** Passive asset scope widened by exactly one admitted document-referenced origin. */
export function passiveSubresourceAssetScope(
  scope: AssetOriginScope | undefined,
  assetOrigin: string,
): AssetOriginScope {
  return { ...scope, origins: [...(scope?.origins ?? []), assetOrigin] }
}

/**
 * Whether the document-referenced subresource gate owns a request origin: an origin no target / auth / asset role,
 * `canRead` grant or operator asset scope already admits (those keep their own WireTap rules unchanged). Only public
 * https hosts (plus loopback / private / plaintext under local lab): a page never picks a granted loopback origin.
 */
export function isUnscopedSubresourceOrigin(
  origin: string,
  grant: Pick<Grant, 'canRead' | 'scopePolicy'>,
  assetScope: AssetOriginScope | undefined,
  allowLocalLab: boolean,
): boolean {
  const url = URL.canParse(origin) ? new URL(origin) : null
  const cls = url && (classifyHostLiteral(url.hostname) ?? 'public')
  const lab = allowLocalLab && (cls === 'public' || cls === 'loopback' || cls === 'private')
  if (!url || grant.canRead(origin) || !(lab || (cls === 'public' && url.protocol === 'https:'))) return false
  if (grant.scopePolicy) return originRoleFor(grant.scopePolicy, origin) === null
  return !isAssetOriginAllowed(origin, assetScope)
}
