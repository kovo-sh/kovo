/**
 * Persona-auth Supabase (GoTrue) platform integration: hosted-project host classification and credential-host
 * scoping, target-origin provider discovery (Clerk FAPI + Supabase URL / public anon key), and the password-grant
 * login strategy with its single-flight refresh-token loop. The facade owns the inline config extractor and its
 * scan bound and hands them in through `ProviderDiscoveryHost`.
 */
import { z } from 'zod'
import { SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import type * as PersonaAuthFacade from './persona-auth.ts'
import {
  captchaAbortMessage,
  decodeClerkPublishableKey,
  rejectUnexpectedRedirect,
  sanitizeErrorText,
} from './persona-auth-tokens.ts'
import { isExactAllowlistedOrigin, isOriginInScope } from './persona-auth-cookies.ts'
import { isClerkCredentialHost } from './persona-auth-login.ts'
import { writePersonaSessionFile } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import {
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
  runPersonaRefreshFlight,
} from './persona-refresh-flight.ts'

/** Facade-owned inline Supabase config extractor plus its input scan bound (kept beside its pinned patterns). */
export interface ProviderDiscoveryHost {
  readonly extractSupabaseConfigFromText: typeof PersonaAuthFacade.extractSupabaseConfigFromText
  readonly maxScanChars: number
}

const HOSTED_SUPABASE_HOST_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}\.supabase\.(?:co|in|net)$/i

export function isHostedSupabaseHost(originOrHost: string): boolean {
  try {
    const parsed = originOrHost.includes('://')
      ? new URL(originOrHost)
      : new URL(`https://${originOrHost}`)
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port)
      return false
    return HOSTED_SUPABASE_HOST_PATTERN.test(normalizeHostname(parsed.hostname))
  } catch {
    return false
  }
}

/**
 * A Supabase Auth credential destination must either lie inside the persona allowlist, or be a
 * strict hosted Supabase project origin (`https://<ref>.supabase.co|in|net`) explicitly named by
 * the operator (`loginUrl`) or explicitly allowlisted. Untrusted HTML/JS-discovered origins are
 * NEVER self-authorizing (R2-H-3).
 */
export function isSupabaseCredentialHost(
  originOrHost: string,
  allowlist: readonly string[],
  operatorNamed?: string,
  /** @deprecated Ignored for R2-H-3 security; untrusted discovered origins are never self-authorizing. */
  _deprecatedDiscoveredOrigin?: string | null,
): boolean {
  void _deprecatedDiscoveredOrigin
  let parsed: URL
  try {
    parsed = originOrHost.includes('://')
      ? new URL(originOrHost)
      : new URL(`https://${originOrHost}`)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  if (parsed.username || parsed.password) return false
  if (isOriginInScope(parsed.origin, allowlist)) return true
  if (isExactAllowlistedOrigin(parsed.origin, allowlist)) return true
  if (!isHostedSupabaseHost(parsed.origin)) return false
  if (operatorNamed) {
    try {
      if (new URL(operatorNamed).origin === parsed.origin) return true
    } catch {
      // Ignore malformed operator URL.
    }
  }
  return false
}

function supabaseAuthAllowlist(
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  loginUrl: string,
): readonly string[] {
  try {
    const parsed = new URL(loginUrl)
    if (
      isHostedSupabaseHost(parsed.origin) &&
      isSupabaseCredentialHost(parsed.origin, persona.originAllowlist, config.loginUrl)
    ) {
      return [...persona.originAllowlist, parsed.origin]
    }
  } catch {
    // Malformed loginUrl will be rejected by assertCredentialTarget.
  }
  return persona.originAllowlist
}

export async function inspectProviderTargetOrigin(
  deps: PersonaAuthStrategyDeps,
  discovery: ProviderDiscoveryHost,
  targetOrigin: string,
  allowlist: readonly string[],
  signal?: AbortSignal,
  operatorLoginUrl?: string,
  tenantId?: string | null,
): Promise<{
  html: string
  headers: Headers
  clerkFapiOrigin: string | null
  hasClerk: boolean
  supabaseOrigin: string | null
  supabaseAnonKey: string | null
  hasSupabase: boolean
}> {
  const { extractSupabaseConfigFromText, maxScanChars: MAX_SUPABASE_SCAN_CHARS } = discovery
  const empty = {
    html: '',
    headers: new Headers(),
    clerkFapiOrigin: null,
    hasClerk: false,
    supabaseOrigin: null,
    supabaseAnonKey: null,
    hasSupabase: false,
  }
  deps.killSwitch.assertAllowed(tenantId ?? null)
  try {
    const target = await deps.assertCredentialTarget(targetOrigin, allowlist, 'Target origin')
    // No redirects while discovering provider configuration: a redirect target must never decide
    // which Clerk/IdP host receives credentials.
    const res = await deps.credentialFetch(
      targetOrigin,
      {
        method: 'GET',
        headers: { Accept: 'text/html,application/xhtml+xml,*/*' },
        redirect: 'manual',
      },
      target,
      signal,
      Math.min(deps.timeoutMs, 8_000),
      tenantId,
    )
    if (res.status < 200 || res.status >= 300) {
      return { ...empty, headers: res.headers }
    }
    // kovo-cap: physical:PROVIDER_DISCOVERY_HTML_OOM_GUARD — bytes of the target document scanned for provider config.
    const html = (await res.text()).slice(0, 250_000)
    let clerkFapiOrigin: string | null = null
    const publishableKey = /\b(pk_(?:live|test)_[A-Za-z0-9+/=_-]{12,})\b/.exec(html)?.[1]
    if (publishableKey !== undefined) {
      const decoded = decodeClerkPublishableKey(publishableKey)
      // A target document can contain an attacker-controlled publishable key; only a Clerk host
      // bound to an allowlisted host may become the credential destination. Registrable-domain
      // siblings are NOT sufficient on shared suffixes (github.io, vercel.app, ...).
      if (decoded && isClerkCredentialHost(decoded, allowlist)) clerkFapiOrigin = decoded
    }
    if (!clerkFapiOrigin) {
      const fapiHost = /https:\/\/(clerk\.[a-z0-9.-]+\.[a-z]{2,})/i.exec(html)?.[1]
      if (fapiHost !== undefined && isClerkCredentialHost(`https://${fapiHost}`, allowlist)) {
        clerkFapiOrigin = `https://${fapiHost.toLowerCase()}`
      }
    }
    const hasClerkHeader = Boolean(
      res.headers.get('x-clerk-auth-status') ||
      res.headers.get('x-clerk-auth-reason') ||
      res.headers.get('x-clerk-auth-signature'),
    )
    const hasClerk = Boolean(
      clerkFapiOrigin ||
      hasClerkHeader ||
      /data-clerk-publishable-key|@clerk\/|clerk-js|__clerk_db_jwt/i.test(html),
    )

    let { supabaseOrigin, supabaseAnonKey } = extractSupabaseConfigFromText(
      html,
      allowlist,
      operatorLoginUrl,
    )

    // Scan up to 4 same-origin JS bundles when Supabase URL or public anon key is not inline in HTML.
    if (!supabaseOrigin || !supabaseAnonKey) {
      const targetOriginUrl = new URL(targetOrigin)
      const scriptUrls: string[] = []
      const seenScripts = new Set<string>()
      for (const match of html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi)) {
        const rawSrc = match[1]?.trim()
        if (!rawSrc || rawSrc.startsWith('data:') || rawSrc.startsWith('javascript:')) continue
        try {
          const resolved = new URL(rawSrc, targetOriginUrl)
          if (resolved.origin !== targetOriginUrl.origin) continue
          if (!/\.(?:m?js|cjs)(?:$|\?)/i.test(resolved.pathname)) continue
          const href = resolved.toString()
          if (seenScripts.has(href)) continue
          seenScripts.add(href)
          scriptUrls.push(href)
          if (scriptUrls.length >= 4) break
        } catch {
          // Ignore malformed script URL.
        }
      }
      for (const scriptUrl of scriptUrls) {
        if (supabaseOrigin && supabaseAnonKey) break
        try {
          const sRes = await deps.credentialFetch(
            scriptUrl,
            {
              method: 'GET',
              headers: { Accept: 'application/javascript,text/javascript,*/*' },
              redirect: 'manual',
            },
            target,
            signal,
            Math.min(deps.timeoutMs, 4_000),
            tenantId,
          )
          if (sRes.status < 200 || sRes.status >= 300) continue
          const jsText = (await sRes.text()).slice(0, MAX_SUPABASE_SCAN_CHARS)
          const found = extractSupabaseConfigFromText(jsText, allowlist, operatorLoginUrl)
          if (!supabaseOrigin && found.supabaseOrigin) supabaseOrigin = found.supabaseOrigin
          if (!supabaseAnonKey && found.supabaseAnonKey) supabaseAnonKey = found.supabaseAnonKey
        } catch (err) {
          if (err instanceof KillSwitchTrippedError) throw err
          // Best-effort JS bundle discovery.
        }
      }
    }

    // R2-H-3: Do NOT switch auto-adapter to Supabase on unapproved third-party `supabase.co` URLs;
    // require either an authorized Supabase origin (allowlist or operator loginUrl) or a self-hosted
    // Supabase anon key paired with the Supabase JS client on the target origin.
    const hasSupabase = Boolean(
      supabaseOrigin || (supabaseAnonKey && /@supabase\/supabase-js/i.test(html)),
    )
    return {
      html,
      headers: res.headers,
      clerkFapiOrigin,
      hasClerk,
      supabaseOrigin,
      supabaseAnonKey,
      hasSupabase,
    }
  } catch (err) {
    if (err instanceof KillSwitchTrippedError) throw err
    return empty
  }
}

function parseTokenResponse(text: string): Record<string, unknown> | null {
  const body: unknown = JSON.parse(text)
  return body && typeof body === 'object' && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : null
}

function parseSuccessfulGrant(text: string, operation: 'login' | 'refresh') {
  try {
    return parseTokenResponse(text)
  } catch {
    // Native parse errors can include excerpts from the response, which may contain credentials.
    throw new PersonaAuthError('AUTH_FAILED', `Supabase ${operation} response was not valid JSON.`)
  }
}

const TOKEN_GRANT_CHALLENGE = z.enum(['captcha_failed', 'insufficient_aal'])
const TOKEN_GRANT_ERROR = z.object({ error_code: TOKEN_GRANT_CHALLENGE })

function tokenGrantChallenge(res: Response, text: string) {
  if (res.status < 400 || res.status >= 500) return undefined
  const header = res.headers.get('x-sb-error-code')
  if (header !== null) return TOKEN_GRANT_CHALLENGE.safeParse(header).data
  if (text.length > SESSION_LIVENESS_BUDGET.maxBodyChars) return undefined
  try {
    return TOKEN_GRANT_ERROR.safeParse(parseTokenResponse(text)).data?.error_code
  } catch {
    return undefined // A non-JSON error goes through the normal failed-grant path.
  }
}

function tokenErrorMessage(text: string, status: number): string {
  try {
    const body = parseTokenResponse(text)
    return String(body?.error_description || body?.msg || body?.error || `HTTP ${status}`)
  } catch {
    return `HTTP ${status} (non-JSON error response)`
  }
}

function readTokenGrant(
  body: Record<string, unknown> | null,
  fallbackExpiresIn: number,
  fallbackRefreshToken = '',
) {
  const accessToken = typeof body?.access_token === 'string' ? body.access_token : ''
  const refreshToken =
    typeof body?.refresh_token === 'string' && body.refresh_token
      ? body.refresh_token
      : fallbackRefreshToken
  const expiresInSec =
    typeof body?.expires_in === 'number' && body.expires_in > 0
      ? body.expires_in
      : fallbackExpiresIn
  const expiresAt =
    typeof body?.expires_at === 'number' ? body.expires_at * 1000 : Date.now() + expiresInSec * 1000
  return { accessToken, refreshToken, expiresInSec, expiresAt }
}

export async function supabaseLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  discovery: ProviderDiscoveryHost,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  detectedSupabase?: { origin: string | null; apiKey: string | null },
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
  runId?: string,
): Promise<AuthenticateResult> {
  const ext = config as PersonaLoginConfig & {
    apikey?: string
    apiKey?: string
    headers?: Record<string, string>
  }
  const safeCustomHeaders: Record<string, string> = {}
  let explicitApiKey = ext.apiKey?.trim() || ext.apikey?.trim() || ''
  if (ext.headers && typeof ext.headers === 'object') {
    for (const [k, v] of Object.entries(ext.headers)) {
      const name = k.trim()
      const value = typeof v === 'string' ? v.trim() : ''
      if (!name || !value || !/^[A-Za-z0-9-]{1,64}$/.test(name)) continue
      const lower = name.toLowerCase()
      if (
        lower === 'host' ||
        lower === 'content-length' ||
        lower === 'cookie' ||
        lower === 'connection' ||
        lower === 'transfer-encoding' ||
        lower === 'upgrade'
      ) {
        continue
      }
      if (lower === 'apikey') {
        if (!explicitApiKey) explicitApiKey = value
        continue
      }
      safeCustomHeaders[name] = value
    }
  }

  let discoveredOrigin = detectedSupabase?.origin ?? null
  let discoveredApiKey = detectedSupabase?.apiKey ?? null
  if (!detectedSupabase && (!explicitApiKey || !config.loginUrl)) {
    const inspected = await inspectProviderTargetOrigin(
      deps,
      discovery,
      targetOrigin,
      persona.originAllowlist,
      signal,
      config.loginUrl,
      tenantId,
    )
    discoveredOrigin = inspected.supabaseOrigin
    discoveredApiKey = inspected.supabaseAnonKey
  }

  const apiKey = explicitApiKey || discoveredApiKey || ''

  let loginUrl: string
  if (config.loginUrl) {
    const parsed = new URL(config.loginUrl)
    if (!parsed.pathname.includes('/auth/v1/token')) {
      const basePath = parsed.pathname.replace(/\/+$/, '')
      parsed.pathname = basePath.endsWith('/auth/v1')
        ? `${basePath}/token`
        : `${basePath}/auth/v1/token`
    }
    if (!parsed.searchParams.has('grant_type')) {
      parsed.searchParams.set('grant_type', 'password')
    }
    loginUrl = parsed.toString()
  } else if (
    discoveredOrigin &&
    isSupabaseCredentialHost(discoveredOrigin, persona.originAllowlist, config.loginUrl)
  ) {
    loginUrl = `${discoveredOrigin}/auth/v1/token?grant_type=password`
  } else {
    loginUrl = `${targetOrigin}/auth/v1/token?grant_type=password`
  }

  const supabaseAllowlist = supabaseAuthAllowlist(persona, config, loginUrl)
  const baseHeaders: Record<string, string> = {
    ...safeCustomHeaders,
    'Content-Type': 'application/json',
    Accept: 'application/json',
    ...(apiKey ? { apikey: apiKey } : {}),
  }

  const postTokenGrant = async (
    url: string,
    label: string,
    grant: Record<string, string>,
    requestSignal?: AbortSignal,
  ) => {
    const target = await deps.assertCredentialTarget(url, supabaseAllowlist, `${label} URL`)
    const res = await deps.credentialFetch(
      url,
      { method: 'POST', headers: baseHeaders, body: JSON.stringify(grant) },
      target,
      requestSignal,
      deps.timeoutMs,
      tenantId,
    )
    const text = await res.text()
    rejectUnexpectedRedirect(res, label)
    const challenge = tokenGrantChallenge(res, text)
    if (challenge === 'captcha_failed')
      throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(url))
    if (challenge === 'insufficient_aal')
      throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
    return { res, text }
  }

  const { res, text } = await postTokenGrant(
    loginUrl,
    'Supabase login',
    { email, password },
    signal,
  )
  if (!res.ok) {
    const msg = tokenErrorMessage(text, res.status)
    throw new PersonaAuthError(
      res.status === 400 || res.status === 401 ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
      `Supabase login failed (${res.status}): ${sanitizeErrorText(msg, [password])}`,
    )
  }

  const {
    accessToken,
    refreshToken: initialRefreshToken,
    expiresAt,
    expiresInSec,
  } = readTokenGrant(parseSuccessfulGrant(text, 'login'), 3600)
  if (!accessToken) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      'Supabase login response did not include access_token.',
    )
  }
  let refreshToken = initialRefreshToken

  const session = deps.finishSession(
    persona.sessionPath,
    {
      headerType: 'bearer',
      value: accessToken,
      expiresAt,
      adapterUsed: 'supabase',
      scrubTokens: [accessToken, refreshToken].filter(Boolean),
    },
    persist,
  )

  const refreshUrlObj = new URL(loginUrl)
  refreshUrlObj.searchParams.set('grant_type', 'refresh_token')
  const refreshUrl = refreshUrlObj.toString()

  const refreshIntervalSec =
    config.refreshIntervalSec ?? Math.max(15, Math.min(1800, Math.floor(expiresInSec * 0.75)))
  const flightKey = personaRefreshFlightKey('supabase', persona)
  if (persist) recordPersonaRefreshToken(flightKey, refreshToken, runId)
  const doRefresh = (refreshSignal?: AbortSignal): Promise<void> => {
    deps.killSwitch.assertAllowed(tenantId ?? null)
    if (refreshSignal?.aborted) {
      return Promise.reject(
        refreshSignal.reason instanceof Error
          ? refreshSignal.reason
          : new PersonaAuthError('AUTH_FAILED', 'Supabase token refresh aborted.'),
      )
    }
    if (!refreshToken) return Promise.resolve()
    return runPersonaRefreshFlight(
      flightKey,
      async () => {
        refreshToken = latestPersonaRefreshToken(flightKey, refreshToken) ?? refreshToken
        const { res, text } = await postTokenGrant(
          refreshUrl,
          'Supabase token refresh',
          { refresh_token: refreshToken },
          refreshSignal,
        )
        if (!res.ok) {
          throw new PersonaAuthError(
            'AUTH_FAILED',
            `Supabase token refresh failed (${res.status}): ${sanitizeErrorText(text, [password, refreshToken])}`,
          )
        }
        const {
          accessToken: nextAccess,
          refreshToken: nextRefresh,
          expiresAt: nextExpiresAt,
        } = readTokenGrant(parseSuccessfulGrant(text, 'refresh'), expiresInSec, refreshToken)
        if (!nextAccess)
          throw new PersonaAuthError(
            'AUTH_FAILED',
            'Supabase refresh response missing access_token.',
          )
        refreshToken = nextRefresh
        recordPersonaRefreshToken(flightKey, nextRefresh, runId)
        writePersonaSessionFile(persona.sessionPath!, {
          headerType: 'bearer',
          value: nextAccess,
          expiresAt: nextExpiresAt,
          adapterUsed: 'supabase',
          scrubTokens: [nextAccess, nextRefresh].filter(Boolean),
        })
      },
      { runId },
    )
  }

  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'supabase',
    headerType: 'bearer',
    expiresAt,
    session,
    refreshIntervalSec: persist && refreshToken ? refreshIntervalSec : undefined,
    refresh: persist && refreshToken ? doRefresh : undefined,
  }
}
