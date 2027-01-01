/**
 * Caller-header, bearer, and synthetic auth-probe primitives for request admission (split from `request-admission.ts`).
 */
import { createHash } from 'node:crypto'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import {
  CREDENTIAL_HEADERS,
  isNonCredentialShapingHeader,
} from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { REPLAY_REWRITTEN } from '../../core/http/hop-by-hop.ts'
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseCompactJws } from './broker-wire-custody.ts'
import type {
  BrokerAuthMutation,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from './request-admission-types.ts'

/**
 * RFC 7235 / RFC 6265 request credential carriers (`authorization`, `proxy-authorization`, `cookie`): the canonical
 * credential vocabulary minus its custom `x-*` API-key carriers. `lower` is a trimmed lowercase wire name.
 */
export function isRfcRequestCredentialHeader(lower: string): boolean {
  return CREDENTIAL_HEADERS.has(lower) && !lower.startsWith('x-')
}

/**
 * Header names a caller may never set directly (exact lowercase equality): the RFC credential carriers the broker
 * injects from persona custody, the framing the transport recomputes per send (the canonical `REPLAY_REWRITTEN`
 * projection minus `connection`, which callers keep setting), and the host-minted trace id.
 */
function isForbiddenCallerHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return (
    isRfcRequestCredentialHeader(lower) ||
    (REPLAY_REWRITTEN.has(lower) && lower !== 'connection') ||
    lower === 'x-kovo-trace-id'
  )
}

/** Predicate view of {@link isForbiddenCallerHeader} (`FORBIDDEN_CALLER_HEADERS.test(name)`) for engine policy callers. */
export const FORBIDDEN_CALLER_HEADERS: { readonly test: (name: string) => boolean } = Object.freeze(
  {
    test: isForbiddenCallerHeader,
  },
)

export const SYNTHETIC_INVALID_BEARER_PREFIX = 'kovo-invalid-auth-probe-'
export const SYNTHETIC_INVALID_BEARER_SENTINEL = 'kovo-invalid-probe'
export const SYNTHETIC_INVALID_API_KEY_PREFIX = 'kovo-invalid-api-key-probe-'
const SYNTHETIC_INVALID_BEARER_HEADER_RE = /^Bearer\s+kovo-invalid-auth-probe-[a-f0-9]{12,64}\s*$/i
const SYNTHETIC_INVALID_PROBE_BEARER_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i

export function isSyntheticAuthMutation(
  mutation: BrokerAuthMutation | undefined,
): mutation is SyntheticAuthMutation {
  return (
    mutation?.kind === 'synthetic_invalid_bearer' || mutation?.kind === 'synthetic_invalid_api_key'
  )
}

/**
 * Wire name of a `synthetic_invalid_api_key` control header: `X-API-Key` when the caller names none, else the caller's
 * name verbatim when it is any RFC 9110 token the caller may set (never an RFC credential carrier, transport framing or
 * host trace header) that the shared wire grammar does not classify as request-shaping (`isNonCredentialShapingHeader`:
 * content negotiation, routing, proxies, fetch metadata). No API-key name list: the control's invalid value proves
 * nothing about the header's name. `null` = refused.
 */
export function resolveSyntheticApiKeyHeaderName(headerName?: string): string | null {
  if (headerName === undefined || headerName.trim() === '') return 'X-API-Key'
  const trimmed = headerName.trim()
  const lower = trimmed.toLowerCase()
  if (
    !isHttpToken(trimmed) ||
    isForbiddenCallerHeader(trimmed) ||
    isNonCredentialShapingHeader(lower)
  )
    return null
  return trimmed
}

export function isSyntheticInvalidBearerHeader(
  name: string,
  value: string,
  allowFixedSentinel = true,
): boolean {
  return (
    name.toLowerCase() === 'authorization' &&
    (SYNTHETIC_INVALID_BEARER_HEADER_RE.test(value) ||
      (allowFixedSentinel && SYNTHETIC_INVALID_PROBE_BEARER_RE.test(value)))
  )
}

/**
 * How a caller-set `Authorization` value is admitted (C92 M4 `CallerAuthAdmission`), judged structurally — never by a
 * JOSE `alg` list or a header-name list:
 * - `synthetic_invalid_probe`: the host's fixed invalid-bearer sentinel / run-nonced synthetic probe value;
 * - `unsecured_jws`: an RFC 7515 compact JWS with an EMPTY signature — it carries no key material, so it can never be a
 *   custody credential (signature-bypass probes);
 * - `ledger_derived`: a SIGNED compact JWS whose SHA-256 the host's run derivation ledger recorded (derived inside broker custody); any other signed token is denied,
 *   so a leaked or copied real credential can never ride the caller plane as a forgery;
 * - `observed_ephemeral`: an H-8 provenance-bound token observed in an in-scope response of this run (in a proof round,
 *   only one the host itself sends: `isEphemeralTokenAuthorized`);
 * - `redeemed_artifact`: a captured non-vault token registered for this request's `(run, round, fork, origin)`, under
 *   any RFC 9110 auth-scheme
 *   (wire provenance `ephemeral_observed`: an in-run captured value, never a caller self-minted forgery);
 * - `denied`.
 */
type CallerAuthAdmission =
  | { readonly kind: 'synthetic_invalid_probe' }
  | { readonly kind: 'unsecured_jws' }
  | { readonly kind: 'ledger_derived' }
  | { readonly kind: 'observed_ephemeral' }
  | { readonly kind: 'redeemed_artifact' }
  | { readonly kind: 'denied' }

function classifyCallerAuthorization(
  value: string,
  options: ValidateCallerHeadersOptions,
): CallerAuthAdmission {
  const allowSelfMinted = options.allowSelfMintedBearer ?? true
  if (
    allowSelfMinted &&
    isSyntheticInvalidBearerHeader(
      'authorization',
      value,
      options.allowSyntheticInvalidProbe ?? true,
    )
  )
    return { kind: 'synthetic_invalid_probe' }
  const credential = authorizationCredentialOf(value)
  if (credential === null) return { kind: 'denied' }
  const { token, sha256 } = credential
  const bearer = credential.scheme === 'bearer'
  if (allowSelfMinted) {
    if (bearer && parseCompactJws(token)?.signatureBytes === 0) return { kind: 'unsecured_jws' }
    if (options.isLedgerDerivedJws?.(sha256) === true) return { kind: 'ledger_derived' }
  }
  // The registered bounds of a scanned response token: no shorter or longer one is ever observed or redeemed.
  const { minLeafChars, maxLeafChars } = EPHEMERAL_TOKEN_SCAN_BUDGETS
  if (token.length < minLeafChars || token.length > maxLeafChars) return { kind: 'denied' }
  // The run-wide observed-token channel stays Bearer-only, for explore convenience; it attests no proof.
  if (bearer && options.isAuthorizedEphemeralBearer?.(sha256) === true)
    return { kind: 'observed_ephemeral' }
  if (options.isRedeemedToken?.(sha256) === true) return { kind: 'redeemed_artifact' }
  return { kind: 'denied' }
}

/**
 * The denied well-formed credential on a request whose redeemed-token channel is wired (`isRedeemedToken`): name the
 * ways a round registers a credential an anonymous `2xx` response of THAT round minted, before the probe presents it.
 */
function redeemedTokenHint(value: string, options: ValidateCallerHeadersOptions): string {
  if (options.isRedeemedToken === undefined) return ''
  if (authorizationCredentialOf(value) === null) return ''
  return (
    ` No redeemed token matches this credential for this round and origin. If a login of this round returned it as ` +
    `JSON, let the host send it: const jar = kovo.jar({ bearer: '/access_token' }), then jar.fetch the login and the ` +
    `protected read with no Authorization header. If a POST of any user of this round minted it, keep that response: ` +
    `const jar = kovo.jar({ bearer: '/access_token', from: resp }), then jar.fetch as that token. For a redemption proof, declare that response leaf with kovo.probe(fn, { params: { credentialPath: '/access_token' } }) ` +
    `(or send that request as kovo.control('redeem', fn)) before sending the anonymous Authorization probe.`
  )
}

/**
 * The one secret of an `Authorization` value under any RFC 9110 §11.4 scheme (`Bearer x`, `ApiKey x`, `Token token="x"`)
 * and its SHA-256; `null` off-grammar, for a bare scheme, or when several auth-params leave the secret ambiguous.
 */
export function authorizationCredentialOf(
  value: string,
): { readonly scheme: string; readonly token: string; readonly sha256: string } | null {
  const credentials = parseAuthCredentials(value)
  if (credentials === null) return null
  const [only, ...rest] =
    'token68' in credentials ? [credentials.token68] : credentials.params.map(param => param.value)
  if (only === undefined || rest.length > 0) return null
  const sha256 = createHash('sha256').update(only, 'utf8').digest('hex')
  return { scheme: credentials.scheme, token: only, sha256 }
}

/** RFC 9110 token validation shared by caller headers and WebSocket subprotocol offers (core `field-syntax` leaf). */
export { isHttpToken as isValidHttpToken } from '../../core/http/field-syntax.ts'

export function isValidWebsocketSubprotocol(value: string): boolean {
  return isHttpToken(value) && !/[\x00-\x20\x7f]/.test(value)
}

export function validateCallerHeaders(
  headers: HeaderBag,
  options: ValidateCallerHeadersOptions = {},
):
  | { ok: true; headers: Record<string, string>; ephemeralObservedAuth?: boolean }
  | { ok: false; reasonCode: 'forbidden_header' | 'invalid_header'; reason: string } {
  const allowSelfMinted = options.allowSelfMintedBearer ?? true,
    allowSynthProbe = options.allowSyntheticInvalidProbe ?? true
  const normalized = new Map<string, string>()
  let ephemeralObservedAuth = false
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (!isHttpToken(k) || hasFieldValueCtl(v)) {
      return { ok: false, reasonCode: 'invalid_header', reason: 'Invalid request header.' }
    }
    const canonicalName = k.toLowerCase()
    if (normalized.has(canonicalName)) {
      return {
        ok: false,
        reasonCode: 'invalid_header',
        reason: `Duplicate case-insensitive request header "${canonicalName}".`,
      }
    }
    const forbiddenHeader = isForbiddenCallerHeader(canonicalName)
    if (options.isVaultSecretValue?.(v) === true) {
      return {
        ok: false,
        reasonCode: 'forbidden_header',
        reason:
          `Header "${k}" ` +
          (forbiddenHeader ? 'cannot be set directly because it carries' : 'carries') +
          ` a persona's vault credential on an anonymous request; ` +
          `send the request as that persona instead, or, for a public app key, first fetch the app's own ` +
          `JavaScript file that contains it without any credential.` +
          (canonicalName === 'authorization' ? redeemedTokenHint(v, options) : ''),
      }
    }
    if (forbiddenHeader) {
      const admission: CallerAuthAdmission =
        canonicalName === 'authorization'
          ? classifyCallerAuthorization(v, options)
          : { kind: 'denied' }
      switch (admission.kind) {
        case 'synthetic_invalid_probe':
        case 'unsecured_jws':
        case 'ledger_derived':
          break
        case 'observed_ephemeral':
        case 'redeemed_artifact':
          ephemeralObservedAuth = true
          break
        case 'denied':
          return {
            ok: false,
            reasonCode: 'forbidden_header',
            reason:
              canonicalName === 'authorization'
                ? `Header "${k}" cannot be set directly; reference an approved persona handle instead.` +
                  (allowSelfMinted && allowSynthProbe
                    ? ` For an anon header-presence-only guard differential, the ONLY allowed synthetic value is ` +
                      `exactly "Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}".`
                    : '') +
                  redeemedTokenHint(v, options)
                : `Header "${k}" cannot be set directly; reference an approved persona handle instead.`,
          }
        default:
          return assertNever(admission)
      }
    }
    normalized.set(canonicalName, v)
  }
  const admitted = Object.fromEntries(normalized) // own keys only: `__proto__` stays a field
  return ephemeralObservedAuth
    ? { ok: true, headers: admitted, ephemeralObservedAuth: true }
    : { ok: true, headers: admitted }
}
