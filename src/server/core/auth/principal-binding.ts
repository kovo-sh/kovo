/**
 * Principal binding ADT (Council c79 W0-B, `layer: core`). A request's principal is decided by the RECORDED WIRE
 * CREDENTIAL PLANE together with the persona handle, never by a persona label string alone: a named persona whose wire
 * carried no observed credential is `unbound` (fail-closed), and only an explicit unauthenticated alias with an absent
 * credential is `anonymous` (`guest` and every other role-shaped id stay authenticated personas).
 *
 * Also the ONE codec of broker session scopes (`SessionScope`), replacing raw `jar-` / `upstream-login:` prefix checks.
 * Relation functions only: this module never mints capability tokens. Pure, synchronous, zero I/O.
 */

import { isUnauthenticatedPersonaId } from './unauthenticated-persona.ts'

declare const principalIdTag: unique symbol
declare const credentialDigestTag: unique symbol

/** Normalized (trimmed, non-empty, non-anonymous) persona handle of an authenticated principal. */
export type PrincipalId = string & { readonly [principalIdTag]: true }
/** Lowercase SHA-256 hex digest of the principal credential material observed on the wire. */
export type CredentialDigest = string & { readonly [credentialDigestTag]: true }

/**
 * Recorded wire credential plane of one request. `present.fingerprint` is the SHA-256 hex digest of the credential
 * material (`null` = present but no unambiguous digest); `scrubbed_unknown` = the plane was scrubbed before it was
 * recorded, so presence itself is unknown.
 */
export type WireCredential =
  | { readonly kind: 'absent' }
  | { readonly kind: 'present'; readonly fingerprint: string | null }
  | { readonly kind: 'scrubbed_unknown' }

export type UnboundPrincipalReason = 'empty_handle' | 'missing_credential' | 'ambiguous_credential'

export type PrincipalBinding =
  | { readonly kind: 'anonymous' }
  | {
      readonly kind: 'authenticated'
      readonly principalId: PrincipalId
      readonly credentialDigest: CredentialDigest | null
    }
  | { readonly kind: 'unbound'; readonly reason: UnboundPrincipalReason }

export interface PrincipalBindingInput {
  /** Persona handle as labeled by the caller (trimmed here; never case-folded, so distinct labels never merge). */
  readonly handle: string
  readonly credential: WireCredential
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/

function credentialDigestOf(fingerprint: string | null): CredentialDigest | null {
  return fingerprint !== null && SHA256_HEX_RE.test(fingerprint)
    ? (fingerprint as CredentialDigest)
    : null
}

/**
 * Classify one `(handle, wire credential)` observation. Empty handle -> `unbound:empty_handle`; a scrubbed plane ->
 * `unbound:ambiguous_credential`; an unauthenticated alias is `anonymous` only with an absent credential (a credential
 * on the wire contradicts the label -> `unbound:ambiguous_credential`); a named persona needs an observed credential
 * (`absent` -> `unbound:missing_credential`).
 */
export function classifyPrincipalBinding(input: PrincipalBindingInput): PrincipalBinding {
  const handle = input.handle.trim()
  if (handle === '') return { kind: 'unbound', reason: 'empty_handle' }
  const { credential } = input
  switch (credential.kind) {
    case 'scrubbed_unknown':
      return { kind: 'unbound', reason: 'ambiguous_credential' }
    case 'absent':
      return isUnauthenticatedPersonaId(handle)
        ? { kind: 'anonymous' }
        : { kind: 'unbound', reason: 'missing_credential' }
    case 'present':
      if (isUnauthenticatedPersonaId(handle))
        return { kind: 'unbound', reason: 'ambiguous_credential' }
      return {
        kind: 'authenticated',
        principalId: handle as PrincipalId,
        credentialDigest: credentialDigestOf(credential.fingerprint),
      }
    default:
      return assertNever(credential)
  }
}

/**
 * Principal identity relation. `unbound` on either side is `undecidable` (never `same`). Two authenticated bindings
 * are `same` by principal id (a re-login rotating the credential stays the same principal); distinct ids that carry
 * the SAME credential digest are `undecidable` (one wire credential behind two labels is never two principals).
 */
export function samePrincipal(
  a: PrincipalBinding,
  b: PrincipalBinding,
): 'same' | 'distinct' | 'undecidable' {
  if (a.kind === 'unbound' || b.kind === 'unbound') return 'undecidable'
  if (a.kind === 'anonymous' || b.kind === 'anonymous')
    return a.kind === b.kind ? 'same' : 'distinct'
  if (a.principalId === b.principalId) return 'same'
  const sharedCredential = a.credentialDigest !== null && a.credentialDigest === b.credentialDigest
  return sharedCredential ? 'undecidable' : 'distinct'
}

/**
 * Broker session scope of one exchange: the persona's `baseline` (shared run-wide) session, a round-scoped cookie/CSRF
 * jar (`jarId` = the jar's hex digest) riding the persona's existing upstream session, a round's `frozen_jar` (seeded
 * like a round jar on first use, then never absorbing a response's `Set-Cookie` / anti-forgery carrier, so every send
 * presents one credential snapshot), or an `upstream_login` round that mints its own login (`origin` = the originating
 * caller round key).
 */
export type SessionScope =
  | { readonly kind: 'baseline' }
  | { readonly kind: 'round_jar'; readonly jarId: string }
  | { readonly kind: 'frozen_jar'; readonly jarId: string }
  | { readonly kind: 'upstream_login'; readonly origin: string }

/** Wire grammar of a round jar broker handle (`jar-<hex>`, within the broker's `/^[a-z0-9_-]{1,32}$/` alphabet). */
const ROUND_JAR_HANDLE_PREFIX = 'jar-'
/** Wire grammar of a frozen jar broker handle (`frz-<hex>`, same alphabet). */
const FROZEN_JAR_HANDLE_PREFIX = 'frz-'
/** Caller session-key mark of a round that needs its OWN upstream login. */
const UPSTREAM_LOGIN_SESSION_KEY_PREFIX = 'upstream-login:'
const BASELINE_SESSION_KEY = 'default'

/** Encode a scope as its session key / broker handle string (the ONE writer of the scope prefixes). */
export function sessionScopeKey(scope: SessionScope): string {
  switch (scope.kind) {
    case 'baseline':
      return BASELINE_SESSION_KEY
    case 'round_jar':
      return `${ROUND_JAR_HANDLE_PREFIX}${scope.jarId}`
    case 'frozen_jar':
      return `${FROZEN_JAR_HANDLE_PREFIX}${scope.jarId}`
    case 'upstream_login':
      return `${UPSTREAM_LOGIN_SESSION_KEY_PREFIX}${scope.origin}`
    default:
      return assertNever(scope)
  }
}

/**
 * Decode a session key / broker handle (exact, untrimmed). `null` = a named session that is none of these scopes
 * (an explicit isolated session label such as `control-1`).
 */
export function sessionScopeOf(session: string | undefined): SessionScope | null {
  if (session === undefined || session === '' || session === BASELINE_SESSION_KEY)
    return { kind: 'baseline' }
  if (session.startsWith(ROUND_JAR_HANDLE_PREFIX)) {
    return { kind: 'round_jar', jarId: session.slice(ROUND_JAR_HANDLE_PREFIX.length) }
  }
  if (session.startsWith(FROZEN_JAR_HANDLE_PREFIX))
    return { kind: 'frozen_jar', jarId: session.slice(FROZEN_JAR_HANDLE_PREFIX.length) }
  if (session.startsWith(UPSTREAM_LOGIN_SESSION_KEY_PREFIX)) {
    return {
      kind: 'upstream_login',
      origin: session.slice(UPSTREAM_LOGIN_SESSION_KEY_PREFIX.length),
    }
  }
  return null
}

function assertNever(value: never): never {
  throw new Error(`unhandled principal-binding variant: ${JSON.stringify(value)}`)
}
