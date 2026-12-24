import { createHmac, sign as cryptoSign } from 'node:crypto'
import { canonicalPathAndQuery, normalizeScopeOrigin, originRoleFor, tenantTagForRun } from './policy-origins.ts'
import type { OriginRole, ScopeDecision, ScopeDecisionCode, ScopePolicy, ScopeRequest, ScopeSurface } from './policy-origins.ts'
import { hasDuplicateHeader, headerValue } from './policy-text-scan.ts'
import { parseStrictJsonObject } from './policy-strict-json.ts'
import { detectMethodOverride, isReadOnlyHttpMethod } from './policy-method-override.ts'
import {
  MAX_GRAPHQL_READONLY_BODY_CHARS,
  apqPersistedQuery,
  isGraphqlEnvelopeKey,
  isDocumentBoundApqExtension,
  matchesConfirmedGraphqlEndpoint,
} from './policy-graphql.ts'
import type { ApqTier1Negotiation, VerifiedGraphqlOptions } from './policy-graphql.ts'
import { isReadOnlyGraphqlPost } from '../../protocol/graphql-document-ops.ts'
import { isAuthTokenExchangeRequest, isRouteDenylisted, requestCarriesTenantTag } from './policy-request-guards.ts'
import { manifestSigningBytes, verifyScopeManifest } from './policy-manifest.ts'
import type {
  ScopeManifestPayload,
  ScopeManifestSignOptions,
  ScopeManifestVerifyOptions,
  SignedScopeManifest,
} from './policy-manifest.ts'

/**
 * v6 Layer-1 origin scope + environment contract.
 *
 * This module is the single source of truth for:
 *  - the three origin roles (`targetOrigins`, `authOrigins`, `assetOrigins`),
 *  - environment modes (`prod_readonly`, `staging_isolated`, `ephemeral_lab`), and
 *  - provenance rules that treat auth/asset hops as benign infrastructure.
 *
 * The broker and the scoped browser both classify requests through
 * `evaluateScopeRequest()` so there is exactly one place where "may this request be
 * sent?" is answered. Pure functions only: no store or network imports.
 *
 * Facade: the implementation is split into cohesive pure `policy-*.ts` sub-modules (origins and
 * route canonicalization, method-override detection, GraphQL read-only classification, request
 * guards, signed manifests). Import from this module; it re-exports the public surface unchanged.
 */

export {
  environmentModes,
  originRoles,
  TENANT_TAG_PREFIX,
  normalizeScopeOrigin,
  hasUnsafeAdmissionPath,
  canonicalPathAndQuery,
  routePatternForPath,
  tenantTagForRun,
  originRoleFor,
  provenanceOriginsFor,
  isProvenanceOriginAllowed,
  defaultEnvironmentMode,
} from './policy-origins.ts'
export type {
  EnvironmentMode,
  OriginRole,
  ScopePolicy,
  ScopeSurface,
  ScopeHook,
  ScopeRequest,
  ScopeDecisionCode,
  ScopeDecision,
} from './policy-origins.ts'
export {
  isReadOnlyHttpMethod,
  isMethodOverrideHeader,
  MAX_OVERRIDE_BODY_SCAN_CHARS,
  detectMethodOverride,
} from './policy-method-override.ts'
export type { MethodOverrideDetection } from './policy-method-override.ts'
export { matchesConfirmedGraphqlEndpoint } from './policy-graphql.ts'
export { parseStrictJsonObject } from './policy-strict-json.ts'
export type {
  VerifiedGraphqlOptions,
  ApqTier1Negotiation,
} from './policy-graphql.ts'
export {
  evaluateReadOnlyPrivilegedGuard,
  isAuthTokenExchangeRequest,
  isRouteDenylisted,
  requestCarriesTenantTag,
} from './policy-request-guards.ts'
export type { ReadOnlyPrivilegedReason } from './policy-request-guards.ts'
export {
  canonicalJson,
  verifyScopeManifest,
} from './policy-manifest.ts'
export type {
  ScopeManifestAlgorithm,
  ScopeManifestPayload,
  SignedScopeManifest,
  ScopeManifestSignOptions,
  ScopeManifestVerifyOptions,
  ScopeManifestVerifyFailureCode,
  ScopeManifestVerification,
} from './policy-manifest.ts'

/**
 * Verified read-only GraphQL (`H-3`):
 *  - MUST NOT carry any method-override header or `_method` parameter/field.
 *  - MUST target a host-confirmed GraphQL endpoint; omitted/empty `confirmedEndpoints` never qualifies (no path guess).
 *  - MUST NOT carry duplicate `content-type` / `content-encoding`, non-identity encoding,
 *    multipart, or loose non-GraphQL/non-JSON media types.
 *  - MUST carry either a strict, ambiguity-free JSON `query` envelope or a raw GraphQL `query`
 *    document whose selected operation is a `query` with no mutation/subscription sibling.
 *  - MUST be a read under the ONE protocol codec over the whole request (`isReadOnlyGraphqlPost`): a read-only body
 *    beside a conflicting URL `?query=` / `?operationName=` / `?extensions=` carrier is a write.
 */
export function isVerifiedReadOnlyGraphqlQuery(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: Record<string, string | string[] | undefined>,
  options?: VerifiedGraphqlOptions,
): boolean {
  // H-3 / R3-H-1(b): deny method overrides or override-risk bodies on GraphQL reads.
  const override = detectMethodOverride({
    method: options?.method ?? 'POST',
    pathAndQuery,
    ...(headers !== undefined ? { headers } : {}),
    ...(body !== undefined ? { body } : {}),
  })
  return !override.hasOverrideRisk && isReadOnlyGraphqlRequestShape(pathAndQuery, body, headers, options)
}

/** `isVerifiedReadOnlyGraphqlQuery` minus the override scan, for callers that already ran `detectMethodOverride`. */
function isReadOnlyGraphqlRequestShape(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: Record<string, string | string[] | undefined>,
  options?: VerifiedGraphqlOptions,
): boolean {
  const trimmed = (body ?? '').trim()
  if (!trimmed || trimmed.length > MAX_GRAPHQL_READONLY_BODY_CHARS) return false

  // 0-FP: only a host-confirmed endpoint qualifies; a cold-start POST (any path, even a valid shorthand document) is a write.
  const confirmed = options?.confirmedEndpoints ?? []
  if (!matchesConfirmedGraphqlEndpoint(pathAndQuery, confirmed, options?.origin)) return false

  // H-3: reject duplicate content-type or content-encoding headers.
  if (hasDuplicateHeader(headers, 'content-type') || hasDuplicateHeader(headers, 'content-encoding')) return false

  const contentEncoding = headerValue(headers, 'content-encoding').trim()
  if (contentEncoding && !/^identity$/i.test(contentEncoding)) return false

  const rawContentType = headerValue(headers, 'content-type').toLowerCase().trim()
  const mediaType = rawContentType.split(';', 1)[0]!.trim()
  if (/^multipart\//i.test(mediaType)) return false

  // A URL persisted-query extension can resolve server-side to any operation, whatever document the body carries.
  const queryAt = pathAndQuery.indexOf('?')
  const search = queryAt >= 0 ? pathAndQuery.slice(queryAt + 1).split('#', 1)[0]! : ''
  if (new URLSearchParams(search).has('extensions')) return false

  if (mediaType !== 'application/graphql') {
    const isJson = mediaType === 'application/json' || /^application\/[a-z0-9.+-]+\+json$/i.test(mediaType)
    if (mediaType && !isJson) return false
    // An untyped body that is not a JSON object may only be a raw document (the codec verdict below decides).
    if (trimmed.startsWith('{') ? !isStrictGraphqlEnvelope(trimmed) : Boolean(mediaType) || trimmed.startsWith('[')) return false
  }
  return isReadOnlyGraphqlPost({ path: pathAndQuery, headers: wireHeaders(headers), body })
}

/** Ambiguity-free JSON envelope: unique keys, GraphQL members only, well-typed, no unbound persisted query. */
function isStrictGraphqlEnvelope(text: string): boolean {
  const envelope = parseStrictJsonObject(text)
  if (!envelope || !Object.keys(envelope).every(isGraphqlEnvelopeKey)) return false
  const { query, extensions } = envelope
  if (typeof query !== 'string') return false
  if (extensions === undefined || extensions === null) return true
  if (typeof extensions !== 'object' || Array.isArray(extensions)) return false
  // Reject non-empty extensions (e.g. persistedQuery / APQ hashes that can resolve to mutations) unless the only
  // extension is an APQ registration whose sha256 is bound to THIS document (the server then executes this text).
  return Object.keys(extensions).length === 0 || isDocumentBoundApqExtension(extensions, query)
}

/** Single-valued header record for the protocol codec (repeated values joined per RFC 9110 §5.3). */
function wireHeaders(headers: ScopeRequest['headers']): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers ?? {}).flatMap(([k, v]) => (v === undefined ? [] : [[k, Array.isArray(v) ? v.join(', ') : v]])),
  )
}

/**
 * Classify a hash-only Apollo APQ request (no `query` text, only `extensions.persistedQuery`) at Tier <= 1. The
 * hash can resolve server-side to ANY operation (including mutations), so it is never sent blind: `negotiate` =
 * answer locally with `PersistedQueryNotFound` so Apollo re-sends the full document for the strict read-only
 * parser; `pass` = the hash is in the host's bundle-verified read-only query set. Everything else is `not_apq`.
 */
export function classifyApqTier1Negotiation(input: {
  method: string; pathAndQuery: string; body?: string | null; tier: number; verifiedReadOnlyHashes?: ReadonlySet<string>
}): ApqTier1Negotiation {
  const method = input.method.toUpperCase()
  if (input.tier > 1 || (method !== 'GET' && method !== 'POST')) return { kind: 'not_apq' }
  let envelope: Record<string, unknown> | undefined
  if (method === 'POST') envelope = parseStrictJsonObject((input.body ?? '').trim())
  else {
    const q = input.pathAndQuery.indexOf('?'), params = new URLSearchParams(q >= 0 ? input.pathAndQuery.slice(q + 1).split('#')[0] : '')
    const ext = params.get('extensions')
    envelope = ext === null ? undefined : { ...Object.fromEntries(params), extensions: parseStrictJsonObject(ext) }
  }
  if (!envelope || Object.keys(envelope).some(k => !isGraphqlEnvelopeKey(k))) return { kind: 'not_apq' }
  if (typeof envelope.query === 'string' && envelope.query.trim()) return { kind: 'not_apq' }
  const pq = apqPersistedQuery(envelope.extensions)
  if (!pq) return { kind: 'not_apq' }
  const sha256Hash = String(pq.sha256Hash).toLowerCase()
  return { kind: input.verifiedReadOnlyHashes?.has(sha256Hash) ? 'pass' : 'negotiate', sha256Hash }
}

function allow(role: OriginRole, reason = 'Request is inside the approved scope.'): ScopeDecision {
  return { allowed: true, code: 'allowed', role, reason }
}

function deny(code: ScopeDecisionCode, role: OriginRole | null, reason: string): ScopeDecision {
  return { allowed: false, code, role, reason }
}

/**
 * The one place where broker + browser answer "may this request be sent?".
 *
 * Role rules (independent of environment mode):
 *  - `target`: subject to the environment contract below.
 *  - `auth`: redirect transit (GET/HEAD/OPTIONS) and OAuth/OIDC token exchange only.
 *  - `asset`: redirect transit and passive browser GET/HEAD hydration only.
 */
export function evaluateScopeRequest(policy: ScopePolicy, request: ScopeRequest): ScopeDecision {
  const role = originRoleFor(policy, request.origin)
  if (!role) {
    return deny('out_of_scope', null, `Origin ${request.origin} is outside the approved scope.`)
  }
  const canonical = canonicalPathAndQuery(request.pathAndQuery)
  const method = (request.method || 'GET').toUpperCase()
  const override = detectMethodOverride({
    method,
    pathAndQuery: canonical ?? request.pathAndQuery,
    ...(request.headers !== undefined ? { headers: request.headers } : {}),
    ...(request.body !== undefined ? { body: request.body } : {}),
  })
  const effectiveMethod = override.effectiveMethod
  const readOnly = !override.hasOverrideRisk && isReadOnlyHttpMethod(effectiveMethod, request.body)
  const surface: ScopeSurface = request.surface ?? 'broker'
  const origin = normalizeScopeOrigin(request.origin) ?? request.origin

  if (role === 'auth') {
    if (request.redirectHop && readOnly) {
      return canonical === null
        ? deny('invalid_path', role, 'Request path is not canonical or contains ambiguous path syntax.')
        : allow('auth', `IdP redirect transit to ${origin}.`)
    }
    if (canonical !== null && isAuthTokenExchangeRequest(canonical, method, request.headers)) {
      return allow('auth', `SSO token exchange with ${origin}.`)
    }
    return deny('auth_origin_active_probe', 'auth', `Origin ${origin} is an authentication/IdP origin; active probing is forbidden (redirects and token exchange only).`)
  }

  if (role === 'asset') {
    if (request.redirectHop && readOnly) {
      return canonical === null
        ? deny('invalid_path', role, 'Request path is not canonical or contains ambiguous path syntax.')
        : allow('asset', `Asset redirect transit to ${origin}.`)
    }
    if (surface === 'browser' && (method === 'GET' || method === 'HEAD')) {
      return canonical === null
        ? deny('invalid_path', role, 'Request path is not canonical or contains ambiguous path syntax.')
        : allow('asset', `Passive asset hydration from ${origin}.`)
    }
    return deny('asset_origin_active_probe', 'asset', `Origin ${origin} is a passive asset/CDN origin; only browser GET/HEAD hydration is permitted.`)
  }

  // Target origin. Ambiguous paths keep their normal read-only/mutation classification here;
  // canonical rejection happens at the admission boundary and on every redirect hop.
  if (policy.mode === 'ephemeral_lab') return allow('target')

  if (readOnly) return allow('target')
  const confirmedEndpoints = request.confirmedGraphqlEndpoints ?? policy.confirmedGraphqlEndpoints
  // `override` was scanned above with this canonical path, headers and body; never re-scan the body.
  const graphqlRead = canonical !== null && !override.hasOverrideRisk && effectiveMethod === 'POST'
    && isReadOnlyGraphqlRequestShape(canonical, request.body, request.headers, {
      ...(confirmedEndpoints !== undefined ? { confirmedEndpoints } : {}), origin, method: effectiveMethod,
    })
  if (graphqlRead) {
    return allow('target', 'Verified read-only GraphQL query.')
  }

  if (policy.mode === 'prod_readonly') {
    const overrideSuffix = override.hasOverride ? ` (method override via ${override.carriers.join(', ')})` : ''
    return deny('readonly_environment', 'target', `prod_readonly refuses state-changing ${effectiveMethod} ${request.pathAndQuery}${overrideSuffix} without an approval prompt.`)
  }

  // staging_isolated
  if (canonical !== null && isRouteDenylisted(policy, canonical)) {
    return deny('staging_denylist', 'target', `Route ${canonical} is on the staging denylist and cannot be mutated.`)
  }
  if (request.hook === 'setup' || request.hook === 'cleanup') {
    return allow('target', `Explicit ${request.hook} hook context.`)
  }
  const ignoreHostInjected = Boolean(request.derivedEnvironmentMode ?? policy.derivedEnvironmentMode)
  if (canonical !== null && requestCarriesTenantTag({ ...request, pathAndQuery: canonical }, policy.tenantTag, { ignoreHostInjected })) {
    return allow('target', 'Mutation targets a run-tagged synthetic test tenant.')
  }
  return deny('staging_untagged_mutation', 'target', `staging_isolated mutations must target the run-tagged tenant "${policy.tenantTag ?? tenantTagForRun(policy.runId ?? '')}" or an explicit setup/cleanup hook.`)
}

/** Browser-facing alias; the classification lives in exactly one place. */
export function evaluateBrowserScopeRequest(policy: ScopePolicy, request: Omit<ScopeRequest, 'surface'>): ScopeDecision {
  return evaluateScopeRequest(policy, { ...request, surface: 'browser' })
}

export function signScopeManifest(
  payload: ScopeManifestPayload,
  options: ScopeManifestSignOptions,
): SignedScopeManifest {
  const bytes = manifestSigningBytes(payload)
  let signature: string
  if (options.algorithm === 'hmac-sha256') {
    signature = createHmac('sha256', options.secret).update(bytes).digest('base64url')
  } else {
    signature = cryptoSign(null, bytes, options.privateKey).toString('base64url')
  }
  return {
    payload,
    algorithm: options.algorithm,
    ...(options.keyId ? { keyId: options.keyId } : {}),
    signature,
  }
}

/** Fail-closed scope evaluation backed by a cryptographically verified scope manifest. */
export function evaluateSignedScopeRequest(
  manifest: unknown,
  verifyOptions: ScopeManifestVerifyOptions,
  request: ScopeRequest,
): ScopeDecision {
  const verified = verifyScopeManifest(manifest, verifyOptions)
  if (!verified.valid) {
    return deny('invalid_scope_manifest', null, verified.reason)
  }
  return evaluateScopeRequest(verified.payload.policy, request)
}
