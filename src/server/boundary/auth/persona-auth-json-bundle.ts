import { isPublicSuffixHost } from '../../public-suffix.ts'
import { extractScrubbableCookieMapNeedles } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaCredentialBundle,
} from '../custody/vault.ts'
import { cookiesToHeader } from './persona-auth-cookies.ts'
import { decodeJwtPayload, extractBearerToken, getJsonPath } from './persona-auth-tokens.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { mergeBundleCookies, parseSetCookieLine } from './persona-cookie-jar.ts'

export function readJsonLoginCookies(headers: Headers, url: URL): PersonaCookieRecord[] {
  const cookies: PersonaCookieRecord[] = []
  for (const line of headers.getSetCookie()) {
    const cookie = parseSetCookieLine(line, url)
    if (!cookie || (cookie.secure && url.protocol !== 'https:')) continue
    if (
      cookie.domain !== url.hostname &&
      (!url.hostname.endsWith(`.${cookie.domain}`) || isPublicSuffixHost(cookie.domain))
    )
      continue
    cookies.push(cookie)
  }
  return cookies
}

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

const STANDARD_TOKEN_PATHS = [
  'access_token',
  'token',
  'accessToken',
  'session.token',
  'session.access_token',
  'session.accessToken',
  'data.token',
  'data.access_token',
  'data.accessToken',
]

function readLoginToken(
  res: Response,
  body: unknown,
  tokenJsonPath: string | undefined,
): string | null {
  const headerToken = extractBearerToken(res.headers.get('authorization'))
  if (headerToken) return headerToken
  if (tokenJsonPath && body) {
    const token = getJsonPath(body, tokenJsonPath)
    if (!token) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `JSON login succeeded (${res.status}) but tokenJsonPath "${tokenJsonPath}" was not found in response.`,
      )
    }
    return token
  }
  for (const path of STANDARD_TOKEN_PATHS) {
    const token = getJsonPath(body, path)
    if (token) return token
  }
  return null
}

export function assembleJsonLoginSession(
  res: Response,
  body: unknown,
  loginUrl: URL,
  csrfCookies: readonly PersonaCookieRecord[],
  tokenJsonPath: string | undefined,
  refreshToken: string | null,
): MintedPersonaSession {
  const token = readLoginToken(res, body, tokenJsonPath)
  const loginCookies = readJsonLoginCookies(res.headers, loginUrl)
  // Prefetch cookies accompany a session cookie minted by login. They cannot establish a session on their own.
  const bundle = mergeBundleCookies(undefined, loginCookies)?.cookies?.length
    ? mergeBundleCookies(undefined, [...csrfCookies, ...loginCookies])
    : undefined
  const cookies = new Map((bundle?.cookies ?? []).map(({ name, value }) => [name, value]))
  const scrubTokens = extractScrubbableCookieMapNeedles(cookies)
  if (token) return buildJsonBearerSession(token, refreshToken, scrubTokens, bundle)
  if (cookies.size) {
    return {
      headerType: 'cookie',
      value: cookiesToHeader(cookies),
      adapterUsed: 'json',
      scrubTokens,
    }
  }
  throw new PersonaAuthError(
    'AUTH_FAILED',
    `JSON login returned HTTP ${res.status} without Set-Cookie headers or a recognizable token field. ` +
      'Specify tokenJsonPath or verify the login endpoint.',
  )
}
