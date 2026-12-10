/**
 * Observed auth custody facts + RFC 6749 / SAML 2.0 wire auth-sink grammar (pure, synchronous, zero I/O beyond hashing).
 *
 * `ObservedAuthCustodyFacts` is the frozen, secret-free record of what an operator login capture (or the vault's
 * persisted custody manifest) proved about authentication: which `(origin, method, path)` tuples minted a credential the
 * app then sent, which origins spoke an IdP wire protocol, which principals were attested (salted SHA-256 digests only),
 * which credential carriers (cookie / header names) the auth lifecycle used, and which routes answered without any
 * credential. It never holds a raw password, token, cookie value, query string, or principal identifier, and the
 * validator never echoes a rejected value.
 *
 * The wire grammar recognises auth sinks purely from protocol parameters (RFC 6749 §4.1-§4.4, OIDC Core §3, SAML 2.0
 * Bindings §3.4-§3.6) — never from path segments, so a docs page under an `auth` path is not a sink and a renamed token
 * endpoint still is.
 */
import { createHash } from 'node:crypto'

import { canonicalMethod } from './method-semantics.ts'

/** One observed endpoint: canonical origin, upper-case method, and path (never a query string or fragment). */
export interface AuthCustodyRoute {
  readonly origin: string
  readonly method: string
  readonly path: string
}

export interface ObservedAuthCustodyFacts {
  /** Endpoints whose responses minted a credential the app then sent (observed login / refresh targets). */
  readonly verifiedLoginTargets: readonly AuthCustodyRoute[]
  /** Origins observed speaking an IdP wire protocol (authorization / SAML request or IdP redirect target). */
  readonly idpOrigins: readonly string[]
  /** `sha256:<hex>` digests of attested principal identifiers (`attestPrincipalValue`); never the identifier itself. */
  readonly attestedPrincipalValues: readonly string[]
  /** Credential carrier namespaces the auth lifecycle used: `cookie:<name>` / `header:<lower-case field name>`. */
  readonly authLifecycleNamespaces: readonly string[]
  /** Bodiless reads observed answering 2xx with no credential on the request. */
  readonly publicRoutes: readonly AuthCustodyRoute[]
}

export type AuthCustodyFactsRejection =
  | 'origin_not_canonical'
  | 'method_not_token'
  | 'path_not_bare'
  | 'principal_not_digest'
  | 'namespace_not_carrier_token'

/** Thrown on an invalid fact; carries the field and reason code only, never the rejected value. */
export class AuthCustodyFactsError extends TypeError {
  readonly field: keyof ObservedAuthCustodyFacts
  readonly reason: AuthCustodyFactsRejection
  constructor(field: keyof ObservedAuthCustodyFacts, reason: AuthCustodyFactsRejection) {
    super(`observed auth custody fact rejected: ${field} (${reason})`)
    this.name = 'AuthCustodyFactsError'
    this.field = field
    this.reason = reason
  }
}

/** RFC 9110 §5.6.2 `token` (method names, cookie names, header field names). */
const TCHAR_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/
const PRINCIPAL_DIGEST_RE = /^sha256:[0-9a-f]{64}$/
const CARRIER_NAMESPACE_RE = /^(?:cookie|header):(.+)$/
const PRINCIPAL_DIGEST_DOMAIN = 'kovo.auth-custody.principal.v1\u0000'

/** Domain-separated SHA-256 digest of a principal identifier (e.g. a JWT `sub`); the only principal form facts hold. */
export function attestPrincipalValue(identifier: string): string {
  const hex = createHash('sha256')
    .update(PRINCIPAL_DIGEST_DOMAIN + identifier, 'utf8')
    .digest('hex')
  return `sha256:${hex}`
}

function canonicalOrigin(field: keyof ObservedAuthCustodyFacts, raw: string): string {
  const url = URL.canParse(raw) ? new URL(raw) : null
  if (!url || (url.protocol !== 'http:' && url.protocol !== 'https:') || url.origin !== raw) {
    throw new AuthCustodyFactsError(field, 'origin_not_canonical')
  }
  return url.origin
}

function freezeRoutes(
  field: 'verifiedLoginTargets' | 'publicRoutes',
  routes: readonly AuthCustodyRoute[],
): readonly AuthCustodyRoute[] {
  const byKey = new Map<string, AuthCustodyRoute>()
  for (const route of routes) {
    const origin = canonicalOrigin(field, route.origin)
    const method = canonicalMethod(route.method)
    if (!TCHAR_TOKEN_RE.test(method)) throw new AuthCustodyFactsError(field, 'method_not_token')
    const path = route.path
    if (!path.startsWith('/') || path.includes('?') || path.includes('#')) {
      throw new AuthCustodyFactsError(field, 'path_not_bare')
    }
    byKey.set(JSON.stringify([origin, method, path]), Object.freeze({ origin, method, path }))
  }
  return Object.freeze(
    [...byKey.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, r]) => r),
  )
}

function freezeStrings(values: Iterable<string>): readonly string[] {
  return Object.freeze([...new Set(values)].sort())
}

/** `cookie:<token>` / `header:<token>` credential carrier namespace (RFC 6265 cookie-name / RFC 9110 field-name). */
export function isAuthCarrierNamespace(value: string): boolean {
  const name = CARRIER_NAMESPACE_RE.exec(value)?.[1]
  return name !== undefined && TCHAR_TOKEN_RE.test(name)
}

function carrierNamespace(raw: string): string {
  if (!isAuthCarrierNamespace(raw)) {
    throw new AuthCustodyFactsError('authLifecycleNamespaces', 'namespace_not_carrier_token')
  }
  return raw.startsWith('header:') ? raw.toLowerCase() : raw
}

/**
 * Validate, canonicalize (dedupe + sort), and deep-freeze facts. Fails closed with `AuthCustodyFactsError` on any
 * origin with a path / userinfo / non-http scheme, a path carrying a query or fragment (where secrets travel), a
 * principal that is not a `sha256:` digest, or a namespace that is not a `cookie:` / `header:` carrier token.
 */
export function freezeObservedAuthCustodyFacts(
  input: ObservedAuthCustodyFacts,
): ObservedAuthCustodyFacts {
  const principals = input.attestedPrincipalValues.map(value => {
    if (!PRINCIPAL_DIGEST_RE.test(value)) {
      throw new AuthCustodyFactsError('attestedPrincipalValues', 'principal_not_digest')
    }
    return value
  })
  return Object.freeze({
    verifiedLoginTargets: freezeRoutes('verifiedLoginTargets', input.verifiedLoginTargets),
    idpOrigins: freezeStrings(input.idpOrigins.map(o => canonicalOrigin('idpOrigins', o))),
    attestedPrincipalValues: freezeStrings(principals),
    authLifecycleNamespaces: freezeStrings(input.authLifecycleNamespaces.map(carrierNamespace)),
    publicRoutes: freezeRoutes('publicRoutes', input.publicRoutes),
  })
}

/**
 * The one consolidated protocol error-code table (registered wire tokens only, never prose):
 * RFC 6749 §4.1.2.1 / §5.2, RFC 6750 §3.1, RFC 8628 §3.5, OIDC Core 1.0 §3.1.2.6, SAML 2.0 Core §3.2.2.2.
 */
export const PROTOCOL_ERROR_CODES = Object.freeze({
  rfc6749Authorization: Object.freeze([
    'invalid_request',
    'unauthorized_client',
    'access_denied',
    'unsupported_response_type',
    'invalid_scope',
    'server_error',
    'temporarily_unavailable',
  ]),
  rfc6749Token: Object.freeze([
    'invalid_request',
    'invalid_client',
    'invalid_grant',
    'unauthorized_client',
    'unsupported_grant_type',
    'invalid_scope',
  ]),
  rfc6750Bearer: Object.freeze(['invalid_request', 'invalid_token', 'insufficient_scope']),
  rfc8628Device: Object.freeze([
    'authorization_pending',
    'slow_down',
    'access_denied',
    'expired_token',
  ]),
  oidcAuthentication: Object.freeze([
    'interaction_required',
    'login_required',
    'account_selection_required',
    'consent_required',
    'invalid_request_uri',
    'invalid_request_object',
    'request_not_supported',
    'request_uri_not_supported',
    'registration_not_supported',
  ]),
  saml2TopLevelStatus: Object.freeze(
    ['Success', 'Requester', 'Responder', 'VersionMismatch'].map(
      code => `urn:oasis:names:tc:SAML:2.0:status:${code}`,
    ),
  ),
  saml2SecondLevelStatus: Object.freeze(
    [
      'AuthnFailed',
      'InvalidAttrNameOrValue',
      'InvalidNameIDPolicy',
      'NoAuthnContext',
      'NoAvailableIDP',
      'NoPassive',
      'NoSupportedIDP',
      'PartialLogout',
      'ProxyCountExceeded',
      'RequestDenied',
      'RequestUnsupported',
      'RequestVersionDeprecated',
      'RequestVersionTooHigh',
      'RequestVersionTooLow',
      'ResourceNotRecognized',
      'TooManyResponses',
      'UnknownAttrProfile',
      'UnknownPrincipal',
      'UnsupportedBinding',
    ].map(code => `urn:oasis:names:tc:SAML:2.0:status:${code}`),
  ),
} as const)

export type ProtocolErrorFamily = keyof typeof PROTOCOL_ERROR_CODES

export function isProtocolErrorCode(family: ProtocolErrorFamily, code: string): boolean {
  return PROTOCOL_ERROR_CODES[family].includes(code)
}

/** OAuth Authorization Endpoint Response Types registry (RFC 6749 §3.1.1, OAuth 2.0 Multiple Response Types). */
const RESPONSE_TYPE_TOKENS: ReadonlySet<string> = new Set(['code', 'token', 'id_token', 'none'])
/** RFC 6749 §4.1.3 / §4.3.2 / §4.4.2 / §6 registered grant types; any absolute URI is an §4.5 extension grant. */
const REGISTERED_GRANT_TYPES = Object.freeze([
  'authorization_code',
  'password',
  'client_credentials',
  'refresh_token',
] as const)
type RegisteredGrantType = (typeof REGISTERED_GRANT_TYPES)[number]
const ABSOLUTE_URI_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\S+$/
/** SAML 2.0 Bindings §3.4.4 / §3.5.4: base64 message (line breaks allowed in the POST binding). */
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/
const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded'

export interface AuthWireRequest {
  readonly method: string
  readonly url: string
  /** Captured request body; `null` when none was sent or the recorder kept none. */
  readonly body: { readonly contentType: string; readonly text: string } | null
}

export type AuthWireSink =
  | {
      readonly kind: 'oauth2_authorization_request'
      readonly responseTypes: readonly string[]
      readonly carrier: 'query' | 'form_body'
    }
  | {
      readonly kind: 'oauth2_authorization_response'
      readonly outcome: 'code' | 'token' | 'error'
      /** Registered RFC 6749 / OIDC error code on an error response, else `null`. */
      readonly errorCode: string | null
      readonly carrier: 'query' | 'fragment'
    }
  | {
      readonly kind: 'oauth2_token_request'
      readonly grantType: RegisteredGrantType | 'extension_uri'
    }
  | {
      readonly kind: 'saml2_message'
      readonly binding: 'http_redirect' | 'http_post'
      readonly message: 'request' | 'response' | 'artifact'
    }

/** Single-valued parameter, or `null` when absent, empty, or repeated (RFC 6749 §3.1: never more than once). */
function single(params: URLSearchParams, name: string): string | null {
  const values = params.getAll(name)
  return values.length === 1 && values[0] !== '' ? (values[0] ?? null) : null
}

function formBody(request: AuthWireRequest): URLSearchParams | null {
  if (canonicalMethod(request.method) !== 'POST' || request.body === null) return null
  const mediaType = request.body.contentType.split(';', 1)[0]?.trim().toLowerCase()
  return mediaType === FORM_MEDIA_TYPE ? new URLSearchParams(request.body.text) : null
}

function authorizationRequest(params: URLSearchParams): readonly string[] | null {
  const responseType = single(params, 'response_type')
  if (responseType === null || single(params, 'client_id') === null) return null
  const tokens = responseType.split(' ')
  return tokens.every(t => RESPONSE_TYPE_TOKENS.has(t))
    ? Object.freeze([...new Set(tokens)].sort())
    : null
}

function authorizationResponse(
  params: URLSearchParams,
  carrier: 'query' | 'fragment',
): AuthWireSink | null {
  const error = single(params, 'error')
  if (error !== null) {
    const registered =
      isProtocolErrorCode('rfc6749Authorization', error) ||
      isProtocolErrorCode('oidcAuthentication', error)
    return registered
      ? { kind: 'oauth2_authorization_response', outcome: 'error', errorCode: error, carrier }
      : null
  }
  if (single(params, 'code') !== null && single(params, 'state') !== null) {
    return { kind: 'oauth2_authorization_response', outcome: 'code', errorCode: null, carrier }
  }
  if (
    carrier === 'fragment' &&
    single(params, 'access_token') !== null &&
    single(params, 'token_type') !== null
  ) {
    return { kind: 'oauth2_authorization_response', outcome: 'token', errorCode: null, carrier }
  }
  return null
}

function samlMessage(params: URLSearchParams): 'request' | 'response' | 'artifact' | null {
  const present = (['SAMLRequest', 'SAMLResponse', 'SAMLart'] as const).filter(name =>
    params.has(name),
  )
  if (present.length !== 1) return null
  const value = single(params, present[0] ?? '')?.replace(/\s+/g, '')
  if (!value || !BASE64_RE.test(value)) return null
  return present[0] === 'SAMLRequest'
    ? 'request'
    : present[0] === 'SAMLResponse'
      ? 'response'
      : 'artifact'
}

/**
 * Classify one request as an auth wire sink by protocol grammar alone, or `null`. The result carries only grammar
 * tokens (response / grant types, registered error codes, binding names) — never a client id, code, token, or
 * SAML message.
 */
export function matchAuthWireSink(request: AuthWireRequest): AuthWireSink | null {
  if (!URL.canParse(request.url)) return null
  const url = new URL(request.url)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  const method = canonicalMethod(request.method)
  const query = url.searchParams
  const form = formBody(request)

  const grantType = form ? single(form, 'grant_type') : null
  if (grantType !== null) {
    const registered = REGISTERED_GRANT_TYPES.find(type => type === grantType)
    if (registered) return { kind: 'oauth2_token_request', grantType: registered }
    if (ABSOLUTE_URI_RE.test(grantType))
      return { kind: 'oauth2_token_request', grantType: 'extension_uri' }
  }

  const samlPost = form ? samlMessage(form) : null
  if (samlPost) return { kind: 'saml2_message', binding: 'http_post', message: samlPost }
  const samlRedirect = method === 'GET' ? samlMessage(query) : null
  if (samlRedirect)
    return { kind: 'saml2_message', binding: 'http_redirect', message: samlRedirect }

  const queryTypes = method === 'GET' ? authorizationRequest(query) : null
  if (queryTypes) {
    return { kind: 'oauth2_authorization_request', responseTypes: queryTypes, carrier: 'query' }
  }
  const formTypes = form ? authorizationRequest(form) : null
  if (formTypes) {
    return { kind: 'oauth2_authorization_request', responseTypes: formTypes, carrier: 'form_body' }
  }

  return (
    authorizationResponse(query, 'query') ??
    authorizationResponse(new URLSearchParams(url.hash.slice(1)), 'fragment')
  )
}
