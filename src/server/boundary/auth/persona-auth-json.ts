/**
 * Persona-auth JSON API login strategy: optional CSRF prefetch, credential POST and session minting
 * with an optional single-flight bearer refresh. Hosted by `PersonaAuthManager`.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import {
  captchaAbortMessage,
  decodeJwtPayload,
  getJsonPath,
  rejectUnexpectedRedirect,
  sanitizeErrorText,
} from './persona-auth-tokens.ts'
import { assembleJsonLoginSession, buildJsonBearerSession } from './persona-auth-json-bundle.ts'
import { cookiesToHeader, readSetCookieRecords } from './persona-auth-cookies.ts'
import { SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { classifyAuthState, normalizeVerifyPath } from './session-liveness.ts'
import { CSRF_RESPONSE_HEADER_NAMES, extractCsrfFromBody } from '../../core/http/csrf-extract.ts'
import type { JsonLoginReplayProbe } from './persona-auth-json-bundle.ts'
import { credentialOriginHeaders, mergeBundleCookies } from './persona-cookie-jar.ts'
import { defaultUserAgent } from '../transport/transport-config.ts'
import {
  frameForSessionOrigin,
  refreshPersonaSession,
  writePersonaSessionFile,
} from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  ResolvedPersona,
} from '../custody/vault.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import {
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
  runPersonaRefreshFlight,
} from './persona-refresh-flight.ts'

/** Login-scoped inputs a JSON bearer session needs to persist itself and drive its refresh-token loop. */
interface JsonBearerContext {
  readonly deps: PersonaAuthStrategyDeps
  readonly persona: ResolvedPersona
  readonly config: PersonaLoginConfig
  readonly password: string
  readonly tenantId: string | null | undefined
  readonly runId: string | undefined
  readonly refreshToken: string | null
  readonly refreshUrl: string | null
  readonly tokenPath: string
  readonly refreshTokenPath: string
  readonly refreshIntervalSec: number
}

/**
 * `User-Agent` for every JSON credential request: the operator-configured value (matched case-insensitively)
 * wins, else the shared transport default — some JSON auth endpoints reject requests without one.
 */
function credentialUserAgent(explicit: Record<string, string> | null | undefined): {
  'User-Agent': string
} {
  const configured = Object.entries(explicit ?? {}).find(
    ([name]) => name.toLowerCase() === 'user-agent',
  )?.[1]
  return { 'User-Agent': configured || defaultUserAgent }
}

function jsonBearerRefresh(
  ctx: JsonBearerContext,
  session: MintedPersonaSession,
): Pick<AuthenticateResult, 'refresh' | 'refreshIntervalSec'> {
  const { deps, persona, config, password, tenantId, runId, refreshToken, refreshUrl } = ctx
  const { tokenPath, refreshTokenPath, refreshIntervalSec } = ctx
  const flightKey = personaRefreshFlightKey('json', persona)
  recordPersonaRefreshToken(flightKey, refreshToken, runId)
  let currentRefreshToken = refreshToken
  const doRefresh =
    refreshUrl && refreshToken
      ? (refreshSignal?: AbortSignal): Promise<void> => {
          deps.killSwitch.assertAllowed(tenantId ?? null)
          if (refreshSignal?.aborted) {
            return Promise.reject(
              refreshSignal.reason instanceof Error
                ? refreshSignal.reason
                : new PersonaAuthError('AUTH_FAILED', 'JSON token refresh aborted.'),
            )
          }
          return runPersonaRefreshFlight(
            flightKey,
            async () => {
              currentRefreshToken = latestPersonaRefreshToken(flightKey, currentRefreshToken)
              const refreshTarget = await deps.assertCredentialTarget(
                refreshUrl,
                persona.originAllowlist,
                'JSON refresh URL',
              )
              const rr = await deps.credentialFetch(
                refreshUrl,
                {
                  method: 'POST',
                  headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json',
                    ...credentialOriginHeaders(refreshUrl, config.headers),
                    ...credentialUserAgent(config.headers),
                  },
                  body: JSON.stringify({ refresh_token: currentRefreshToken }),
                },
                refreshTarget,
                refreshSignal,
                deps.timeoutMs,
                tenantId,
              )
              const rt = await rr.text()
              rejectUnexpectedRedirect(rr, 'JSON refresh')
              if (!rr.ok) {
                // kovo-cap: render:refresh-failure-detail-excerpt
                throw new PersonaAuthError(
                  'AUTH_FAILED',
                  `JSON refresh failed (${rr.status}): ${sanitizeErrorText(rt.slice(0, 160), [currentRefreshToken ?? '', password])}`,
                )
              }
              let rb: unknown = null
              try {
                rb = rt ? JSON.parse(rt) : null
              } catch {
                rb = null
              }
              const nextToken = rb ? getJsonPath(rb, tokenPath) : null
              if (!nextToken)
                throw new PersonaAuthError(
                  'AUTH_FAILED',
                  'JSON refresh response missing access token.',
                )
              const nextRefresh = rb ? getJsonPath(rb, refreshTokenPath) : null
              currentRefreshToken = nextRefresh ?? currentRefreshToken
              recordPersonaRefreshToken(flightKey, currentRefreshToken, runId)
              const currentSession = refreshPersonaSession(persona) ?? session
              writePersonaSessionFile(
                persona.sessionPath!,
                buildJsonBearerSession(
                  nextToken,
                  currentRefreshToken,
                  currentSession.scrubTokens ?? [],
                  currentSession.bundle,
                ),
              )
            },
            { runId },
          )
        }
      : undefined
  return doRefresh ? { refresh: doRefresh, refreshIntervalSec } : {}
}

type CsrfDelivery =
  | { mode: 'header'; token: string; header: string }
  | { mode: 'body'; token: string; headerToken: string }
  | { mode: 'cookie-echo'; token: string }

/**
 * Typed MFA / CAPTCHA / lockout interstitial on a credential response, decided by the shared wire-auth-error
 * envelope (`classifyAuthState`): never by body wording, so a 2xx login whose page or JSON merely mentions a
 * challenge vendor or an MFA setting proceeds to session minting.
 */
function rejectBlockedCredentialResponse(
  status: number,
  text: string,
  target: string,
  email: string,
  mfaAbortMessage: (email: string) => string,
): void {
  const state = classifyAuthState({ status, body: text })
  if (state.status !== 'blocked') return
  switch (state.reason) {
    case 'captcha':
      throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(target))
    case 'mfa':
      throw new PersonaAuthError('MFA_REQUIRED', mfaAbortMessage(email))
    case 'lockout':
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Authentication aborted: ${target} reports the account locked.`,
      )
  }
}

const HTML_ATTR_RE = /(?<=\s)([^\s=/<>]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+))/g

function readHtmlAttr(tag: string, attrName: string): string | null {
  for (const [, name, doubleQuoted, singleQuoted, unquoted] of tag.matchAll(HTML_ATTR_RE)) {
    if (name?.toLowerCase() === attrName)
      return (doubleQuoted ?? singleQuoted ?? unquoted ?? '').trim()
  }
  return null
}

function detectCsrfDelivery(
  headers: Headers,
  text: string,
  cookies: ReadonlyMap<string, string>,
): CsrfDelivery | null {
  const echoCookie = cookies.get('XSRF-TOKEN')
  if (echoCookie) {
    let token: string
    try {
      token = decodeURIComponent(echoCookie)
    } catch {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        'CSRF prefetch returned an invalid XSRF-TOKEN encoding.',
      )
    }
    if (/[^\x20-\x7e]/.test(token)) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        'CSRF prefetch returned an invalid X-XSRF-TOKEN header value.',
      )
    }
    return { mode: 'cookie-echo', token }
  }

  const bodyToken = extractCsrfFromBody(headers.get('content-type') ?? '', text, readHtmlAttr)
  const djangoCookie = cookies.get('csrftoken')
  const djangoToken =
    headers.get('x-csrftoken') || (djangoCookie && (bodyToken?.value || djangoCookie))
  if (djangoToken) return { mode: 'header', header: 'X-CSRFToken', token: djangoToken }
  const headerToken = CSRF_RESPONSE_HEADER_NAMES.map(name => headers.get(name)).find(Boolean)
  if (bodyToken?.sourceKind === 'json' && bodyToken.detectedName === 'csrfToken') {
    return { mode: 'body', token: bodyToken.value, headerToken: headerToken || bodyToken.value }
  }
  const token = headerToken || bodyToken?.value
  return token ? { mode: 'header', header: 'X-CSRF-Token', token } : null
}

export async function jsonLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
  runId?: string,
): Promise<AuthenticateResult> {
  const loginUrl = config.loginUrl || `${targetOrigin}/api/auth/login`
  const emailField = config.emailField || 'email'
  const passwordField = config.passwordField || 'password'
  const contentType =
    Object.entries(config.headers ?? {}).find(
      ([name]) => name.toLowerCase() === 'content-type',
    )?.[1] ?? 'application/json'
  const formEncoded =
    contentType.split(';', 1)[0]?.trim().toLowerCase() === 'application/x-www-form-urlencoded'
  const loginHeaders: Record<string, string> = {
    'Content-Type': formEncoded ? contentType : 'application/json',
    Accept: 'application/json',
    ...credentialOriginHeaders(loginUrl, config.headers),
    ...credentialUserAgent(config.headers),
  }
  const loginTarget = await deps.assertCredentialTarget(
    loginUrl,
    persona.originAllowlist,
    'JSON login URL',
  )
  let csrfCookies: PersonaCookieRecord[] = []
  let csrfBody: { csrfToken: string; json: true } | undefined

  // Optional CSRF pre-fetch: cookie + token seeding for JSON logins behind CSRF middleware.
  if (config.csrfPrefetchUrl) {
    const csrfTarget = await deps.assertCredentialTarget(
      config.csrfPrefetchUrl,
      persona.originAllowlist,
      'CSRF pre-fetch URL',
    )
    const csrfRes = await deps.credentialFetch(
      config.csrfPrefetchUrl,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json,text/html;q=0.9,*/*;q=0.8',
          ...credentialUserAgent(config.headers),
        },
        redirect: 'manual',
      },
      csrfTarget,
      signal,
      Math.min(deps.timeoutMs, 8_000),
      tenantId,
    )
    // kovo-cap: physical:CSRF_PREFETCH_BODY_OOM_GUARD — bytes of the CSRF pre-fetch body scanned for a token.
    const csrfText = (await csrfRes.text()).slice(0, 100_000)
    rejectBlockedCredentialResponse(
      csrfRes.status,
      csrfText,
      config.csrfPrefetchUrl,
      email,
      deps.mfaAbortMessage,
    )
    if (!csrfRes.ok)
      throw new PersonaAuthError('AUTH_FAILED', `CSRF prefetch failed (${csrfRes.status}).`)

    const prefetched = mergeBundleCookies(
      undefined,
      readSetCookieRecords(csrfRes.headers, csrfTarget.url),
    )
    csrfCookies = (prefetched?.cookies ?? []).filter(
      cookie =>
        (!cookie.secure || loginTarget.url.protocol === 'https:') &&
        (cookie.domain === loginTarget.url.hostname ||
          loginTarget.url.hostname.endsWith(`.${cookie.domain}`)),
    )
    const cookies = new Map(csrfCookies.map(({ name, value }) => [name, value]))
    if (cookies.size) loginHeaders.Cookie = cookiesToHeader(cookies)

    const csrf = detectCsrfDelivery(csrfRes.headers, csrfText, cookies)
    switch (csrf?.mode) {
      case 'body':
        csrfBody = { csrfToken: csrf.token, json: true }
        loginHeaders['X-CSRF-Token'] = csrf.headerToken
        break
      case 'cookie-echo':
        loginHeaders['X-XSRF-TOKEN'] = csrf.token
        break
      case 'header':
        loginHeaders[csrf.header] = csrf.token
        break
    }
  }

  const fields = {
    ...(config.extraBodyFields ?? {}),
    ...csrfBody,
    [emailField]: email,
    [passwordField]: password,
  }
  const requestBody = formEncoded
    ? new URLSearchParams(
        Object.entries(fields).map(([key, value]) => [key, String(value)]),
      ).toString()
    : JSON.stringify(fields)
  const res = await deps.credentialFetch(
    loginUrl,
    {
      method: 'POST',
      headers: loginHeaders,
      body: requestBody,
    },
    loginTarget,
    signal,
    deps.timeoutMs,
    tenantId,
  )

  const rawText = await res.text()
  rejectUnexpectedRedirect(res, 'JSON login')
  rejectBlockedCredentialResponse(res.status, rawText, loginUrl, email, deps.mfaAbortMessage)

  let body: unknown = null
  try {
    body = rawText ? JSON.parse(rawText) : null
  } catch {
    body = null
  }

  if (!res.ok) {
    const rec = body && typeof body === 'object' ? (body as Record<string, unknown>) : {}
    // kovo-cap: render:login-failure-detail-excerpt
    const detail = String(rec.error || rec.message || rawText.slice(0, 160) || `HTTP ${res.status}`)
    throw new PersonaAuthError(
      res.status === 401 || res.status === 403 ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
      `JSON login failed (${res.status}): ${sanitizeErrorText(detail, [password])}`,
    )
  }

  const refreshTokenPath = config.refreshTokenJsonPath || 'refresh_token'
  const refreshToken = getJsonPath(body, refreshTokenPath)
  const probeUrl = new URL(
    normalizeVerifyPath(config.verifyPath),
    config.verifyOrigin ?? loginTarget.url,
  ).href
  const probe: JsonLoginReplayProbe = async (bearer, cookieBundle) => {
    const probeTarget = await deps.assertCredentialTarget(
      probeUrl,
      persona.originAllowlist,
      'Token replay probe URL',
    )
    const probeOrigin = probeTarget.url.origin
    // Only cookies the custody jar would attach to the probe origin ride along — never a widened header.
    const jar = cookieBundle && {
      headerType: 'cookie' as const,
      value: '',
      adapterUsed: 'json',
      bundle: cookieBundle,
    }
    const frameCookies = jar
      ? (frameForSessionOrigin(jar, [probeOrigin], probeOrigin)?.cookies ?? [])
      : []
    const headers: Record<string, string> = {
      Accept: '*/*',
      ...credentialUserAgent(config.headers),
    }
    if (bearer) headers.Authorization = `Bearer ${bearer}`
    if (frameCookies.length)
      headers.Cookie = frameCookies.map(({ name, value }) => `${name}=${value}`).join('; ')
    const probeInit = { method: 'GET', headers, redirect: 'manual' as const }
    const probeTimeoutMs = Math.min(deps.timeoutMs, 8_000)
    const probeRes = await deps.credentialFetch(
      probeUrl,
      probeInit,
      probeTarget,
      signal,
      probeTimeoutMs,
      tenantId,
    )
    // kovo-cap: physical:SESSION_LIVENESS_BUDGET — replay evidence body bound shared with session liveness.
    return {
      status: probeRes.status,
      body: (await probeRes.text()).slice(0, SESSION_LIVENESS_BUDGET.maxBodyChars),
    }
  }
  const { session: minted, tokenPath: discoveredTokenPath } = await assembleJsonLoginSession(
    res,
    body,
    {
      loginUrl: loginTarget.url,
      csrfCookies,
      tokenJsonPath: config.tokenJsonPath,
      refreshToken,
      submittedSecrets: [email, password],
      probe,
    },
  )
  const session = deps.finishSession(persona.sessionPath, minted, persist)
  const { headerType, expiresAt } = session
  let refresh: Pick<AuthenticateResult, 'refresh' | 'refreshIntervalSec'> = {}
  if (persist && headerType === 'bearer') {
    const tokenPath = config.tokenJsonPath || discoveredTokenPath || 'access_token'
    const interval = Math.floor(
      ((decodeJwtPayload(getJsonPath(body, tokenPath) ?? '')?.exp ?? 0) * 1000 - Date.now()) / 2000,
    )
    const refreshIntervalSec =
      config.refreshIntervalSec ?? Math.max(60, Math.min(900, interval || 300))
    refresh = jsonBearerRefresh(
      {
        deps,
        persona,
        config,
        password,
        tenantId,
        runId,
        refreshToken,
        refreshUrl: config.refreshUrl ?? null,
        tokenPath,
        refreshTokenPath,
        refreshIntervalSec,
      },
      session,
    )
  }
  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'json',
    headerType,
    session,
    ...(headerType === 'bearer' ? { expiresAt } : {}),
    ...refresh,
  }
}
