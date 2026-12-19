import { extractScrubbableCookieMapNeedles } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaCredentialBundle,
} from '../custody/vault.ts'
import { cookiesToHeader, readSetCookieRecords } from './persona-auth-cookies.ts'
import { decodeJwtPayload, extractBearerToken, getJsonPath } from './persona-auth-tokens.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { mergeBundleCookies } from './persona-cookie-jar.ts'
import { selectLoginToken, discoverLoginTokenCandidates } from './persona-token-discovery.ts'

/** Allowlist-bound replay of a GET on the probe target; `cookies` (when set) is scoped to that target by the caller. */
export type JsonLoginReplayProbe = (
  bearer: string | null,
  cookies: PersonaCredentialBundle | undefined,
) => Promise<{ status: number; body: string } | null>

export function buildJsonBearerSession(
  token: string,
  refreshToken: string | null,
  scrubTokens: readonly string[],
  bundle?: PersonaCredentialBundle,
): MintedPersonaSession {
  const exp = decodeJwtPayload(token)?.exp
  return {
    headerType: 'bearer',
    value: token,
    expiresAt: exp ? exp * 1000 : undefined,
    adapterUsed: 'json',
    scrubTokens: [token, ...(refreshToken ? [refreshToken] : []), ...scrubTokens],
    ...(bundle
      ? { bundle: { ...bundle, headers: { ...bundle.headers, Authorization: `Bearer ${token}` } } }
      : {}),
  }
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
  const headerToken = extractBearerToken(res.headers.get('authorization'))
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
    ((bearer: string | null, withSession: boolean) =>
      probe(bearer, withSession ? bundle : undefined))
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
  const loginCookies = readSetCookieRecords(res.headers, inputs.loginUrl)
  // Prefetch cookies accompany a session cookie minted by login. They cannot establish a session on their own.
  const bundle = mergeBundleCookies(undefined, loginCookies)?.cookies?.length
    ? mergeBundleCookies(undefined, [...inputs.csrfCookies, ...loginCookies])
    : undefined
  const cookies = new Map((bundle?.cookies ?? []).map(({ name, value }) => [name, value]))
  const scrubTokens = extractScrubbableCookieMapNeedles(cookies)
  const found = await readLoginToken(res, body, inputs, bundle)
  if (found) {
    const session = buildJsonBearerSession(found.token, inputs.refreshToken, scrubTokens, bundle)
    return { session, tokenPath: found.path }
  }
  if (bundle && cookies.size) {
    // Keep the scoped jar (domain/path/Secure/expiry) so `frameForSessionOrigin` never widens a
    // login-host cookie to every allowlisted origin; `value` stays as the flat legacy view.
    const session: MintedPersonaSession = {
      headerType: 'cookie',
      value: cookiesToHeader(cookies),
      adapterUsed: 'json',
      scrubTokens,
      bundle,
    }
    return { session, tokenPath: null }
  }
  throw new PersonaAuthError(
    'AUTH_FAILED',
    `JSON login returned HTTP ${res.status} without Set-Cookie headers or a recognizable token field. ` +
      'Specify tokenJsonPath or verify the login endpoint.',
  )
}
