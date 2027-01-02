/**
 * Persona-auth JSON API login strategy: optional CSRF prefetch, credential POST and session minting
 * with an optional single-flight session refresh. Hosted by `PersonaAuthManager`.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { err, isErr, mapResult, ok, type Result } from '../../core/fx/result.ts'
import { readAnswer, type CredentialUnanswered } from './credential-unanswered.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  CredentialPlaintextGrant,
  CredentialTargetScope,
  GrantUnanswered,
  PersonaAuthStrategyDeps,
  PersonaSessionRenewer,
  Renewal,
} from './persona-auth-types.ts'
import {
  cookieCodec,
  credentialOriginHeaders,
  getJsonPath,
  sanitizeErrorText,
} from './auth-credential-codec.ts'
import {
  assembleJsonLoginSession,
  readSourcedToken,
  rotateJsonSession,
} from './persona-auth-json-bundle.ts'
import { hiddenValues } from './login-observation.ts'
import type { FailedAttempt, FailedRenewal } from './sign-in-failure.ts'
import { throttledResponse } from './sign-in-rate-limit.ts'
import { redirectTargetOf } from './sign-in-write-surface.ts'
import { toLosslessHeaderList } from '../../core/http/header-planes.ts'
import { SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { loginInterstitialOf, normalizeVerifyPath } from './session-liveness.ts'
import {
  CSRF_RESPONSE_HEADER_NAMES,
  DEFAULT_CSRF_REQUEST_HEADER,
  csrfCookieNameRegex,
  doubleSubmitHeaderNameOf,
  extractCsrfFromBody,
  isGenericMetaToken,
} from '../../core/http/csrf-extract.ts'
import type { JsonLoginReplayProbe, JsonLoginSessionResult } from './persona-auth-json-bundle.ts'
import { cookiePathMatches, recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import { defaultUserAgent } from '../transport/transport-config.ts'
import {
  frameForSessionOrigin,
  refreshPersonaSession,
  commitPersonaSessionSnapshot,
} from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  ResolvedPersona,
} from '../custody/vault.ts'
import { secureCookieRidesTo } from '../custody/lab-cookie-origin.ts'
import { frameForGateway, namedBySignIn } from '../custody/lab-gateway.ts'
import { loginRequestHeaders } from '../custody/vault-login-headers.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  joinRunRefreshFlight,
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
  refreshIntervalSecOf,
  resolveRefreshCadence,
} from './persona-refresh-flight.ts'

function captchaAbortMessage(target: string): string {
  return (
    `Authentication aborted: CAPTCHA / Cloudflare Turnstile challenge detected on ${target}. Kovo never bypasses ` +
    'CAPTCHA or anti-bot challenges — use a cookie-based or token-based persona, or disable CAPTCHA for dedicated ' +
    'test accounts.'
  )
}

/** What `sent` was answered with, and the text of it. */
async function answerOf(
  sent: Promise<Result<Response, CredentialUnanswered>>,
): Promise<Result<{ readonly res: Response; readonly text: string }, CredentialUnanswered>> {
  const answered = await sent
  if (isErr(answered)) return answered
  const res = answered.value
  return mapResult(await readAnswer(() => res.text()), text => ({ res, text }))
}

/** What a sign-in ends with when one of its requests has no answer Kovo can use. */
function unansweredSignIn(why: CredentialUnanswered): FailedAttempt {
  const { message } = why
  switch (why.kind) {
    case 'not_connected':
    case 'cut_off':
      return { kind: 'unreachable', signInTried: true, message, observation: null }
    case 'refused_by_policy':
      return { kind: 'origin_refused', message, observation: null }
    // Somebody answered: it counts like every other answer that is no sign-in.
    case 'unreadable_answer':
      throw new PersonaAuthError('AUTH_FAILED', message)
    default:
      return assertNever(why)
  }
}

/** Ends the proof of a sign-in's session: a replay without an answer decides nothing, neither as a control nor as the test. */
class ReplayUnanswered extends Error {
  readonly why: CredentialUnanswered

  constructor(why: CredentialUnanswered) {
    super(why.message)
    this.why = why
  }
}

/** The value of a step of a replay, which ends the proof when there is none. */
function replayed<T>(step: Result<T, CredentialUnanswered>): T {
  if (isErr(step)) throw new ReplayUnanswered(step.error)
  return step.value
}

function rejectUnexpectedRedirect(res: Response, label: string): void {
  if (res.status >= 300 && res.status < 400) {
    const location = res.headers.get('location') ?? ''
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${label} returned an unexpected ${res.status} redirect${location ? ` to ${location.slice(0, 200)}` : ''}; Kovo never replays credentials across redirects.`,
    )
  }
}

/** Login-scoped inputs a JSON login session needs to persist itself and drive its refresh loop. */
interface JsonRefreshContext extends Pick<JsonLoginSessionResult, 'tokenSource' | 'carrier'> {
  readonly deps: PersonaAuthStrategyDeps
  readonly persona: ResolvedPersona
  readonly credentialScope: CredentialTargetScope
  readonly config: PersonaLoginConfig
  readonly password: string
  readonly tenantId: string | null | undefined
  readonly runId: string | undefined
  readonly refreshToken: string | null
  readonly refreshTokenPath: string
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

/** Set one request header, replacing every differently-cased spelling of the same name. */
function setHeader(headers: Record<string, string>, name: string, value: string): void {
  for (const key of Object.keys(headers))
    if (key.toLowerCase() === name.toLowerCase()) delete headers[key]
  headers[name] = value
}

/** The one refresh request a persona's declared `refreshGrantKind` sends; a refused grant is never re-sent in another format. */
type RefreshGrantSpec =
  | {
      readonly kind: 'rfc6749_form'
      readonly refreshToken: string
      readonly client: ReadonlyArray<readonly [string, string]>
    }
  | { readonly kind: 'json_body'; readonly refreshToken: string }
  | { readonly kind: 'cookie_only' }

/** RFC 6749 §2.3.1 client identification parameters, which a client declares on the refresh as it does on the login. */
const OAUTH_CLIENT_PARAMETERS = ['client_id', 'client_secret'] as const

/** The refresh grant this login can send, or null when there is none (the refresher then re-runs the login). */
function refreshGrantOf(
  config: PersonaLoginConfig,
  refreshToken: string | null,
): RefreshGrantSpec | null {
  const kind = config.refreshGrantKind ?? 'json_body'
  switch (kind) {
    case 'cookie_only':
      return { kind }
    case 'json_body':
      return refreshToken ? { kind, refreshToken } : null
    case 'rfc6749_form': {
      if (!refreshToken) return null
      const client = OAUTH_CLIENT_PARAMETERS.flatMap(name => {
        const value = config.extraBodyFields?.[name]
        return typeof value === 'string' ? [[name, value] as const] : []
      })
      return { kind, refreshToken, client }
    }
    default:
      return assertNever(kind)
  }
}

/** The grant's own headers and body. A cookie grant sends the jar cookies scoped to the refresh URL, and no body. */
function refreshGrantWire(
  grant: RefreshGrantSpec,
  session: MintedPersonaSession,
  url: URL,
): { readonly headers: Record<string, string>; readonly body?: string } {
  switch (grant.kind) {
    case 'rfc6749_form':
      return {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams([
          ['grant_type', 'refresh_token'],
          ['refresh_token', grant.refreshToken],
          ...grant.client.map(([name, value]) => [name, value]),
        ]).toString(),
      }
    case 'json_body':
      return {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: grant.refreshToken }),
      }
    case 'cookie_only': {
      const cookies = (
        frameForSessionOrigin(session, [url.origin], requireCanonicalOrigin(url.origin))?.cookies ??
        []
      ).filter(cookie => cookiePathMatches(url.pathname, cookie.path))
      if (!cookies.length)
        throw new PersonaAuthError(
          'AUTH_FAILED',
          'JSON refresh by cookie has no session cookie scoped to the refresh URL.',
        )
      const csrf = detectCsrfDelivery(new Headers(), '', cookies)
      return {
        headers: {
          ...Object.fromEntries(csrf.headers),
          Cookie: cookieCodec.serializeCookieHeader(cookies),
        },
      }
    }
    default:
      return assertNever(grant)
  }
}

function jsonSessionRefresh(
  ctx: JsonRefreshContext,
  session: MintedPersonaSession,
): PersonaSessionRenewer | null {
  const { deps, persona, credentialScope, config, password, tenantId, runId, refreshToken } = ctx
  const { tokenSource, carrier, refreshTokenPath } = ctx
  const { refreshUrl } = config
  if (!refreshUrl || !refreshGrantOf(config, refreshToken)) return null
  const flightKey = personaRefreshFlightKey('json', persona)
  recordPersonaRefreshToken(flightKey, refreshToken, runId)
  let currentRefreshToken = refreshToken
  const doRefresh = (refreshSignal?: AbortSignal): ReturnType<PersonaSessionRenewer> => {
    deps.killSwitch.assertAllowed(tenantId ?? null)
    if (refreshSignal?.aborted) {
      return Promise.reject(
        refreshSignal.reason instanceof Error
          ? refreshSignal.reason
          : new PersonaAuthError('AUTH_FAILED', 'JSON token refresh aborted.'),
      )
    }
    return joinRunRefreshFlight(
      flightKey,
      async (flight): Promise<Result<Renewal, FailedRenewal | GrantUnanswered>> => {
        currentRefreshToken = latestPersonaRefreshToken(flightKey, currentRefreshToken)
        const target = await deps.assertCredentialTarget(
          refreshUrl,
          credentialScope,
          'JSON refresh URL',
        )
        if (isErr(target)) return err({ kind: 'grant_unanswered', why: target.error })
        const refreshTarget = target.value
        const grant = refreshGrantOf(config, currentRefreshToken)
        if (!grant)
          throw new PersonaAuthError('AUTH_FAILED', 'JSON refresh has no refresh token to send.')
        const wire = refreshGrantWire(
          grant,
          refreshPersonaSession(persona) ?? session,
          refreshTarget.url,
        )
        // Past this point the single-use refresh credential is on the wire: the exchange runs to completion and
        // records the rotated one even when every waiter detached.
        flight.commitSend()
        const answered = await answerOf(
          deps.credentialFetch(
            refreshUrl,
            {
              method: 'POST',
              headers: {
                Accept: 'application/json',
                ...credentialOriginHeaders(refreshUrl, config.headers),
                ...credentialUserAgent(config.headers),
                ...wire.headers,
              },
              ...(wire.body === undefined ? {} : { body: wire.body }),
            },
            refreshTarget,
            'token_refresh',
            flight.signal,
            deps.timeoutMs,
            tenantId,
          ),
        )
        if (isErr(answered)) return err({ kind: 'grant_unanswered', why: answered.error })
        const { res: rr, text: rt } = answered.value
        rejectUnexpectedRedirect(rr, 'JSON refresh')
        if (!rr.ok) {
          const secrets = [currentRefreshToken ?? '', password]
          const said = sanitizeErrorText(rt, secrets)
          const hidden = hiddenValues(secrets, [])
          const throttled = throttledResponse(rr, said, 'POST', refreshUrl, hidden)
          if (throttled !== null) return err(throttled)
          // kovo-cap: render:refresh-failure-detail-excerpt
          throw new PersonaAuthError(
            'AUTH_FAILED',
            `JSON refresh failed (${rr.status}): ${sanitizeErrorText(rt.slice(0, 160), secrets)}`,
          )
        }
        let rb: unknown = null
        try {
          rb = rt ? JSON.parse(rt) : null
        } catch {
          rb = null
        }
        currentRefreshToken = getJsonPath(rb, refreshTokenPath) ?? currentRefreshToken
        // Recorded before the session is judged: the token just sent may already be spent.
        if (currentRefreshToken) flight.rotated(currentRefreshToken)
        const rotated = rotateJsonSession(refreshPersonaSession(persona) ?? session, {
          headers: rr.headers,
          url: refreshTarget.url,
          accessToken: readSourcedToken(tokenSource, rr.headers, rb),
          carrier,
          refreshToken: currentRefreshToken,
        })
        // Who the account is, its login said: a renewal that answers with somebody else's token changes nothing of that.
        const { signedInAs } = session
        commitPersonaSessionSnapshot(persona.sessionPath!, { ...rotated, signedInAs })
        return ok('renewed')
      },
      { persist: true, runId, signal: refreshSignal },
    )
  }
  // A rejected refresh grant is recoverable: the run refresher re-runs the credential login.
  return Object.assign(doRefresh, { recovery: 'credential_login' as const })
}

/** Login-request CSRF carriers: lowercased request header -> token, plus the JSON body key echoed back (if any). */
interface CsrfDelivery {
  headers: Map<string, string>
  bodyField: { name: string; token: string } | null
}

/**
 * Typed MFA / CAPTCHA / lockout interstitial on a credential response, decided by the typed error envelope or a `423`
 * (`loginInterstitialOf`): never by body wording, so a 2xx login whose page or JSON merely mentions a
 * challenge vendor or an MFA setting proceeds to session minting.
 */
function blockedCredentialResponse(
  status: number,
  text: string,
  target: string,
  email: string,
  mfaAbortMessage: (email: string) => string,
): FailedAttempt | null {
  const interstitial = loginInterstitialOf(status, text)
  const blocked = { kind: 'blocked', observation: null } as const
  switch (interstitial) {
    case null:
      return null
    case 'captcha':
      return { ...blocked, by: 'captcha', message: captchaAbortMessage(target) }
    case 'mfa':
      return { ...blocked, by: 'second_factor', message: mfaAbortMessage(email) }
    case 'lockout':
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Authentication aborted: ${target} reports the account locked.`,
      )
    default:
      return assertNever(interstitial)
  }
}

/**
 * C99 M5: the CSRF carriers a prefetch response hands the login request, read only through the canonical
 * `csrf-extract` primitives (no per-framework cookie / key switch). A response-header token echoes under its own
 * header name; a body token rides `DEFAULT_CSRF_REQUEST_HEADER` and, when it came from a JSON key, is echoed back in
 * the login body under that same key; a readable (non-`HttpOnly`) double-submit cookie pairs with its canonical
 * reader header, carrying the body token when the page rendered one (a masked form of the cookie secret) and else
 * the decoded cookie value. A generic `<meta name="*token">` counts only when neither a response header nor such a
 * cookie carries a token. An undecodable or non-printable cookie value fails closed.
 */
function detectCsrfDelivery(
  headers: Headers,
  text: string,
  cookies: readonly PersonaCookieRecord[],
): CsrfDelivery {
  const delivery: CsrfDelivery = { headers: new Map(), bodyField: null }
  const responseHeader = CSRF_RESPONSE_HEADER_NAMES.map(
    name => [name, headers.get(name)] as const,
  ).find(([, value]) => value)
  if (responseHeader?.[1]) delivery.headers.set(responseHeader[0], responseHeader[1])
  const echoCookie = cookies.find(c => !c.httpOnly && c.value && csrfCookieNameRegex.test(c.name))
  const harvested = extractCsrfFromBody(headers.get('content-type') ?? '', text)
  const outranked =
    harvested && isGenericMetaToken(harvested) && (echoCookie || responseHeader?.[1])
  const bodyToken = outranked ? null : harvested
  if (bodyToken) {
    if (!delivery.headers.has(DEFAULT_CSRF_REQUEST_HEADER))
      delivery.headers.set(DEFAULT_CSRF_REQUEST_HEADER, bodyToken.value)
    if (bodyToken.sourceKind === 'json')
      delivery.bodyField = { name: bodyToken.detectedName, token: bodyToken.value }
  }
  if (echoCookie) {
    const header = doubleSubmitHeaderNameOf(echoCookie.name)
    delivery.headers.set(
      header,
      bodyToken?.value ?? decodeEchoCookie(echoCookie.name, echoCookie.value),
    )
  }
  return delivery
}

function decodeEchoCookie(name: string, raw: string): string {
  let token: string
  try {
    token = decodeURIComponent(raw)
  } catch {
    throw new PersonaAuthError('AUTH_FAILED', `CSRF prefetch returned an invalid ${name} encoding.`)
  }
  if (/[^\x20-\x7e]/.test(token))
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `CSRF prefetch returned a non-printable ${name} header value.`,
    )
  return token
}

export async function jsonLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  plaintext: CredentialPlaintextGrant,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
  runId?: string,
): Promise<Result<AuthenticateResult, FailedAttempt>> {
  const credentialScope = { allowlist: persona.originAllowlist, plaintext }
  const loginUrl = config.loginUrl || `${targetOrigin}/api/auth/login`
  const emailField = config.emailField || 'email'
  const passwordField = config.passwordField || 'password'
  const hidden = hiddenValues([password], [email])
  const contentType =
    Object.entries(config.headers ?? {}).find(
      ([name]) => name.toLowerCase() === 'content-type',
    )?.[1] ?? 'application/json'
  const formEncoded =
    contentType.split(';', 1)[0]?.trim().toLowerCase() === 'application/x-www-form-urlencoded'
  const loginHeaders: Record<string, string> = {
    ...loginRequestHeaders(config, {
      Accept: 'application/json',
      ...credentialOriginHeaders(loginUrl, config.headers),
    }),
  }
  // `Content-Type` always names the encoding the body is really sent in, and a blank operator `User-Agent` still
  // falls back to the transport default, so neither is taken verbatim from the operator headers.
  setHeader(loginHeaders, 'Content-Type', formEncoded ? contentType : 'application/json')
  setHeader(loginHeaders, 'User-Agent', credentialUserAgent(config.headers)['User-Agent'])
  const admitted = await deps.assertCredentialTarget(loginUrl, credentialScope, 'JSON login URL')
  if (isErr(admitted)) return err(unansweredSignIn(admitted.error))
  const loginTarget = admitted.value
  let csrfCookies: PersonaCookieRecord[] = []
  let csrfBody: Record<string, string> | undefined

  // Optional CSRF pre-fetch: cookie + token seeding for JSON logins behind CSRF middleware.
  if (config.csrfPrefetchUrl) {
    const target = await deps.assertCredentialTarget(
      config.csrfPrefetchUrl,
      credentialScope,
      'CSRF pre-fetch URL',
    )
    if (isErr(target)) return err(unansweredSignIn(target.error))
    const csrfTarget = target.value
    const prefetch = await answerOf(
      deps.credentialFetch(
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
        'csrf_prefetch',
        signal,
        Math.min(deps.timeoutMs, 8_000),
        tenantId,
      ),
    )
    if (isErr(prefetch)) return err(unansweredSignIn(prefetch.error))
    const { res: csrfRes, text: csrfText } = prefetch.value
    const refused =
      throttledResponse(csrfRes, csrfText, 'GET', config.csrfPrefetchUrl, hidden) ??
      blockedCredentialResponse(
        ...([csrfRes.status, csrfText, config.csrfPrefetchUrl, email] as const),
        deps.mfaAbortMessage,
      )
    if (refused !== null) return err(refused)
    if (!csrfRes.ok)
      throw new PersonaAuthError('AUTH_FAILED', `CSRF prefetch failed (${csrfRes.status}).`)

    const prefetched = cookieCodec.merge(
      undefined,
      cookieCodec.readSetCookie(csrfRes.headers, csrfTarget.url),
    )
    csrfCookies = (prefetched?.cookies ?? []).filter(
      cookie =>
        secureCookieRidesTo(cookie, loginTarget.url) &&
        recordedCookieAdmitsHost(cookie.domain, loginTarget.url.hostname),
    )
    const cookies = new Map(csrfCookies.map(({ name, value }) => [name, value]))
    if (cookies.size) setHeader(loginHeaders, 'Cookie', cookieCodec.serializeCookieHeader(cookies))

    const csrf = detectCsrfDelivery(csrfRes.headers, csrfText, csrfCookies)
    for (const [header, token] of csrf.headers) setHeader(loginHeaders, header, token)
    if (csrf.bodyField) csrfBody = { [csrf.bodyField.name]: csrf.bodyField.token }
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
  const answered = await answerOf(
    deps.credentialFetch(
      loginUrl,
      {
        method: 'POST',
        headers: loginHeaders,
        body: requestBody,
      },
      loginTarget,
      'sign_in',
      signal,
      deps.timeoutMs,
      tenantId,
    ),
  )
  if (isErr(answered)) return err(unansweredSignIn(answered.error))
  const { res, text: rawText } = answered.value
  rejectUnexpectedRedirect(res, 'JSON login')
  const refused =
    throttledResponse(res, rawText, 'POST', loginUrl, hidden) ??
    blockedCredentialResponse(res.status, rawText, loginUrl, email, deps.mfaAbortMessage)
  if (refused !== null) return err(refused)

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
    const message = `JSON login failed (${res.status}): ${sanitizeErrorText(detail, [password])}`
    if (res.status === 401 || res.status === 403)
      return err({ kind: 'credentials_refused', message, observation: null })
    throw new PersonaAuthError('AUTH_FAILED', message)
  }

  const refreshTokenPath = config.refreshTokenJsonPath || 'refresh_token'
  const refreshToken = getJsonPath(body, refreshTokenPath)
  const probeUrl = new URL(
    normalizeVerifyPath(config.verifyPath),
    config.verifyOrigin ?? loginTarget.url,
  ).href
  const gateway = persona.labGateway ?? { kind: 'none' as const }
  const probe: JsonLoginReplayProbe = async (credential, cookieBundle, purpose) => {
    const probeTarget = replayed(
      await deps.assertCredentialTarget(probeUrl, credentialScope, 'Token replay probe URL'),
    )
    const probeOrigin = requireCanonicalOrigin(probeTarget.url.origin)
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
    const own = credential ? { [credential.name]: credential.value } : {}
    const sent = frameForGateway(
      { headers: own, cookies: frameCookies, storage: null },
      gateway,
      probeOrigin,
      { kind: 'as_given' },
    )
    for (const [name, value] of Object.entries(sent?.headers ?? {})) setHeader(headers, name, value)
    if (sent?.cookies.length) headers.Cookie = cookieCodec.serializeCookieHeader(sent.cookies)
    const probeInit = { method: 'GET', headers, redirect: 'manual' as const }
    const probeTimeoutMs = Math.min(deps.timeoutMs, 8_000)
    const { res: probeRes, text: probeText } = replayed(
      await answerOf(
        deps.credentialFetch(
          probeUrl,
          probeInit,
          probeTarget,
          purpose,
          signal,
          probeTimeoutMs,
          tenantId,
        ),
      ),
    )
    // kovo-cap: physical:SESSION_LIVENESS_BUDGET — replay evidence body bound shared with session liveness.
    return {
      status: probeRes.status,
      wwwAuthenticate: probeRes.headers.get('www-authenticate'),
      redirectTo: redirectTargetOf(
        probeRes.status,
        toLosslessHeaderList(probeRes.headers),
        probeTarget.url,
      ),
      body: probeText.slice(0, SESSION_LIVENESS_BUDGET.maxBodyChars),
    }
  }
  let assembled: JsonLoginSessionResult
  try {
    assembled = await assembleJsonLoginSession(res, body, {
      loginUrl: loginTarget.url,
      csrfCookies,
      tokenJsonPath: config.tokenJsonPath,
      tokenCarrier: config.tokenCarrier,
      refreshToken,
      submittedSecrets: [email, password],
      probe,
    })
  } catch (error) {
    if (error instanceof ReplayUnanswered) return err(unansweredSignIn(error.why))
    throw error
  }
  const { session: minted, tokenSource, carrier } = assembled
  const signedInAs = namedBySignIn(gateway, [minted.value])
  const named = signedInAs === undefined ? minted : { ...minted, signedInAs }
  const session = deps.finishSession(persona.sessionPath, named, persist)
  const { headerType, expiresAt } = session
  const holdsToken = tokenSource.kind !== 'cookie_only'
  // A cookie session has a refresh of its own only when the operator declared the cookie grant.
  const refreshable =
    persist &&
    (holdsToken || (config.refreshGrantKind === 'cookie_only' && config.refreshUrl !== undefined))
  const renewer = refreshable
    ? jsonSessionRefresh(
        {
          deps,
          persona,
          credentialScope,
          config,
          password,
          tenantId,
          runId,
          refreshToken,
          tokenSource,
          carrier,
          refreshTokenPath,
        },
        session,
      )
    : null
  // The minted credential's own `exp` drives the cadence (a bearer from the body or `Authorization` header, or a cookie).
  const refreshIntervalSec = renewer
    ? refreshIntervalSecOf(
        'json',
        resolveRefreshCadence('json', {
          credentials: holdsToken
            ? [session.value]
            : (session.bundle?.cookies ?? []).map(({ value }) => value),
          configuredSec: config.refreshIntervalSec,
          nowMs: Date.now(),
        }),
      )
    : undefined
  return ok({
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'json',
    headerType,
    ...{ pageGets: [], accountAnswers: [], heldBack: [], unopenedPage: null },
    session,
    ...(holdsToken ? { expiresAt } : {}),
    ...(renewer ? { refresh: renewer, refreshIntervalSec } : {}),
  })
}
