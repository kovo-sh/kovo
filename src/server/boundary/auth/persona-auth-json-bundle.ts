import { extractScrubbableCookieMapNeedles } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaCredentialBundle,
} from '../custody/vault.ts'
import { bearerOf, cookieCodec, earliestJwtExpMs, getJsonPath } from './auth-credential-codec.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import {
  selectLoginToken,
  discoverLoginTokenCandidates,
  type TokenReplayPurpose,
} from './persona-token-discovery.ts'

/** Allowlist-bound replay of a GET on the probe target; `cookies` (when set) is scoped to that target by the caller. */
export type JsonLoginReplayProbe = (
  bearer: string | null,
  cookies: PersonaCredentialBundle | undefined,
  purpose: TokenReplayPurpose,
) => Promise<{ status: number; body: string } | null>

function buildJsonBearerSession(
  token: string,
  refreshToken: string | null,
  scrubTokens: readonly string[],
  bundle?: PersonaCredentialBundle,
): MintedPersonaSession {
  return {
    headerType: 'bearer',
    value: token,
    expiresAt: earliestJwtExpMs([token]) ?? undefined,
    adapterUsed: 'json',
    scrubTokens: [token, ...(refreshToken ? [refreshToken] : []), ...scrubTokens],
    ...(bundle
      ? { bundle: { ...bundle, headers: { ...bundle.headers, Authorization: `Bearer ${token}` } } }
      : {}),
  }
}

/** A cookie session over its scoped jar (domain/path/Secure/expiry): `value` stays as the flat legacy view. */
function buildJsonCookieSession(
  bundle: PersonaCredentialBundle,
  priorScrubTokens: readonly string[],
): MintedPersonaSession {
  const cookies = new Map((bundle.cookies ?? []).map(({ name, value }) => [name, value]))
  return {
    headerType: 'cookie',
    value: cookieCodec.serializeCookieHeader(cookies),
    adapterUsed: 'json',
    scrubTokens: [...new Set([...extractScrubbableCookieMapNeedles(cookies), ...priorScrubTokens])],
    bundle,
  }
}

/** What an accepted refresh response handed back: its `Set-Cookie` lines and the tokens read from its body. */
export interface JsonRefreshRotation {
  readonly headers: Headers
  readonly url: URL
  readonly accessToken: string | null
  readonly refreshToken: string | null
}

/**
 * The session after an accepted refresh: rotated `Set-Cookie` records overlay the held jar (deletions included). A
 * bearer session needs a new access token and a cookie session a new cookie; without it the refresh fails closed.
 */
export function rotateJsonSession(
  current: MintedPersonaSession,
  rotation: JsonRefreshRotation,
): MintedPersonaSession {
  const rotated = cookieCodec.readSetCookie(rotation.headers, rotation.url)
  const bundle = rotated.length ? cookieCodec.merge(current.bundle, rotated) : current.bundle
  const priorScrubTokens = current.scrubTokens ?? []
  if (current.headerType === 'cookie') {
    if (!bundle || !rotated.some(cookie => !cookieCodec.isTombstone(cookie)))
      throw new PersonaAuthError('AUTH_FAILED', 'JSON refresh response set no session cookie.')
    return buildJsonCookieSession(bundle, priorScrubTokens)
  }
  if (!rotation.accessToken)
    throw new PersonaAuthError('AUTH_FAILED', 'JSON refresh response missing access token.')
  const cookies = new Map(rotated.map(({ name, value }) => [name, value]))
  const scrubTokens = [
    ...new Set([...extractScrubbableCookieMapNeedles(cookies), ...priorScrubTokens]),
  ]
  return buildJsonBearerSession(rotation.accessToken, rotation.refreshToken, scrubTokens, bundle)
}

export interface JsonLoginSessionInputs {
  readonly loginUrl: URL
  readonly csrfCookies: readonly PersonaCookieRecord[]
  readonly tokenJsonPath: string | undefined
  readonly refreshToken: string | null
  /** Submitted secrets that must never be mistaken for a minted credential. */
  readonly submittedSecrets: readonly string[]
  /** Allowlist-bound replay probe: every discovered candidate (a lone one included) must pass it. */
  readonly probe: JsonLoginReplayProbe | null
}

/** Minted JSON-login session plus the body path its bearer came from (drives refresh-response parsing). */
export interface JsonLoginSessionResult {
  readonly session: MintedPersonaSession
  readonly tokenPath: string | null
}

async function readLoginToken(
  res: Response,
  body: unknown,
  inputs: JsonLoginSessionInputs,
  bundle: PersonaCredentialBundle | undefined,
): Promise<{ token: string; path: string | null } | null> {
  const headerToken = bearerOf(res.headers.get('authorization'))
  if (headerToken) return { token: headerToken, path: null }
  const { tokenJsonPath } = inputs
  // A configured tokenJsonPath is authoritative: a non-JSON/empty body (`body === null`) fails closed instead of
  // silently falling through to token discovery or a cookie-only session.
  if (tokenJsonPath) {
    const token = getJsonPath(body, tokenJsonPath)
    if (!token) {
      const shape = body === null ? 'a non-JSON or empty body' : 'a JSON body without it'
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `JSON login succeeded (${res.status}) but tokenJsonPath "${tokenJsonPath}" was not found in response (${shape}).`,
      )
    }
    return { token, path: tokenJsonPath }
  }
  const exclude = [
    ...inputs.submittedSecrets,
    ...(inputs.refreshToken ? [inputs.refreshToken] : []),
  ]
  const discovery = discoverLoginTokenCandidates(body, exclude)
  const hasCookieSession = Boolean(bundle?.cookies?.length)
  const { probe } = inputs
  const replay =
    probe &&
    ((bearer: string | null, withSession: boolean, purpose: TokenReplayPurpose) =>
      probe(bearer, withSession ? bundle : undefined, purpose))
  // A candidate replay cannot confirm never becomes the bearer: with a cookie session the login keeps that session;
  // without one it fails closed.
  const selection = await selectLoginToken(discovery, { hasCookieSession, probe: replay })
  if (selection.token) return { token: selection.token.value, path: selection.token.path }
  if (selection.verdict !== 'none' && !hasCookieSession) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `JSON login returned HTTP ${res.status} with ${discovery.candidates.length} credential-shaped fields ` +
        `but none could be confirmed (${selection.reason}). Specify tokenJsonPath or verifyPath.`,
    )
  }
  return null
}

export async function assembleJsonLoginSession(
  res: Response,
  body: unknown,
  inputs: JsonLoginSessionInputs,
): Promise<JsonLoginSessionResult> {
  const loginCookies = cookieCodec.readSetCookie(res.headers, inputs.loginUrl)
  // Prefetch cookies accompany a session cookie minted by login. They cannot establish a session on their own.
  const bundle = cookieCodec.merge(undefined, loginCookies)?.cookies?.length
    ? cookieCodec.merge(undefined, [...inputs.csrfCookies, ...loginCookies])
    : undefined
  const found = await readLoginToken(res, body, inputs, bundle)
  if (found) {
    const cookies = new Map((bundle?.cookies ?? []).map(({ name, value }) => [name, value]))
    const scrubTokens = extractScrubbableCookieMapNeedles(cookies)
    const session = buildJsonBearerSession(found.token, inputs.refreshToken, scrubTokens, bundle)
    return { session, tokenPath: found.path }
  }
  // The scoped jar keeps `frameForSessionOrigin` from widening a login-host cookie to every allowlisted origin.
  if (bundle?.cookies?.length)
    return { session: buildJsonCookieSession(bundle, []), tokenPath: null }
  throw new PersonaAuthError(
    'AUTH_FAILED',
    `JSON login returned HTTP ${res.status} without Set-Cookie headers or a recognizable token field. ` +
      'Specify tokenJsonPath or verify the login endpoint.',
  )
}
