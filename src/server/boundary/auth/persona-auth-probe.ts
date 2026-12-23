/**
 * Persona sign-in probe (`testPersonaAuth`): replays one persona's custody against an allowlisted origin through the
 * request broker, follows at most one same-origin non-login redirect, and diffs the authenticated response against an
 * anonymous one so identical public shells are reported `inconclusive` instead of a false-green sign-in. Every verdict is
 * recorded on the persona (`PersonaSignInCheck`): account coverage counts only accounts whose last check was `ok`.
 */
import { createHash } from 'node:crypto'
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import type { PersonaAuthTestOutcome } from '../../../domain.ts'
import type { BrokerExchangeResult, RequestBroker } from '../transport/broker.ts'
import { readCompleteBrokerBody } from '../transport/broker-captured-body.ts'
import { readRecord } from '../transport/persona-self-principal.ts'
import { recordPersonaSignInCheck, storedVerifyPathOf } from '../custody/persona-sign-in-check.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import {
  describeLoginAdapter,
  detectSessionExpiry,
  PersonaAuthError,
  PersonaAuthManager,
} from './persona-auth.ts'
import { PersonaRateLimitedError } from './persona-auth-types.ts'
import { describeRateLimit, rateLimitAnswer } from './sign-in-rate-limit.ts'
import {
  calibrationForRequest,
  normalizeVerifyPath,
  stableAuthDocument,
} from './session-liveness.ts'
import { personaSignInFailureError } from './session-liveness-refusal.ts'
import type { SignInObservation } from './sign-in-observation.ts'
import { personaSecrets, refreshPersonaSession, resolveRunPersonas } from '../custody/vault.ts'
import { redact } from '../../redact.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

function lowercaseHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = v
  }
  return out
}

function resolveSameOriginRedirectPath(origin: string, location: string): string | null {
  try {
    const resolved = new URL(location, origin)
    if (resolved.origin !== origin) return null
    return `${resolved.pathname}${resolved.search}`
  } catch {
    return null
  }
}

/**
 * The sign-in page this persona's dead session redirects to: its own recorded `loginUrl`, else the one login URL the
 * project's personas record on `origin` (a cookie / bearer / header persona records none of its own). Several distinct
 * recorded URLs on that origin leave it unknown (never a guess).
 */
function recordedLoginUrl(
  storage: Store,
  projectId: string,
  own: string | undefined,
  origin: string,
): string | undefined {
  if (own) return own
  const recorded = new Set<string>()
  for (const sibling of storage.session.listProjectPersonas(projectId)) {
    const url = sibling.loginConfig?.loginUrl
    if (url && URL.canParse(url) && new URL(url).origin === origin) recorded.add(url)
  }
  return recorded.size === 1 ? [...recorded][0] : undefined
}

interface PersonaAuthTestInput {
  projectId: string
  personaId: string
  origin?: string
  path?: string
}

interface PersonaAuthTestResult {
  ok: boolean
  outcome: PersonaAuthTestOutcome
  origin: string
  path: string
  status: number
  durationMs: number
  authHint: string
  /** What the browser sign-in saw when it failed (step, page, status, rendered inputs); null otherwise. */
  signIn: SignInObservation | null
  /** Seconds the server asked to wait on a `rate_limited` outcome; null when it named none, and on every other one. */
  retryAfterSec: number | null
}

/** Any pre-redaction capture of the broker (`BrokerHttpRequest.onRawResponse`), as far as identity reading needs it. */
type RawCheckBody = { readonly body: string; readonly bodyTruncated: boolean }

/**
 * Digests of who a check signed in as: the credential the broker sent, and the top-level `id` of the JSON record the
 * checked path answered (read pre-redaction, so a scrubbed value never makes two users look alike). The id only
 * compares between accounts checked on the same address, where one id is one user.
 */
function accountKeysOf(
  address: string,
  exchange: BrokerExchangeResult,
  raw: RawCheckBody | null,
): string[] {
  const credential = exchange.principalCredentialFingerprint
  const body = raw === null ? null : readCompleteBrokerBody(raw)
  const record = body?.kind === 'complete' ? readRecord(body.text, exchange.mediaType) : null
  return [
    ...(credential !== undefined && credential !== 'anon' ? [`credential:${credential}`] : []),
    ...(record !== null
      ? [`user:${createHash('sha256').update(`${address}\0${record.id}`).digest('hex')}`]
      : []),
  ]
}

/** What the running check has learned so far, so a check that throws is still recorded on the path it opened. */
interface PendingCheck {
  path: string
  readonly accountKeys: string[]
}

/** Check that a persona signs in (on its stored verify path unless `input.path` names one) and record the verdict. */
export async function testPersonaAuth(
  storage: Store,
  broker: RequestBroker,
  input: PersonaAuthTestInput,
  personaAuth?: PersonaAuthManager,
): Promise<PersonaAuthTestResult> {
  // An unusable `path` argument is the caller's mistake, never a check of the account.
  const check: PendingCheck = { path: normalizeVerifyPath(input.path), accountKeys: [] }
  const record = (outcome: PersonaAuthTestOutcome, checkedPath: string) =>
    recordPersonaSignInCheck(storage, input.projectId, input.personaId, {
      outcome,
      path: checkedPath,
      checkedAt: Date.now(),
      accountKeys: outcome === 'ok' ? check.accountKeys : [],
    })
  try {
    const result = await probePersonaAuth(storage, broker, input, check, personaAuth)
    record(result.outcome, result.path)
    return result
  } catch (err) {
    // A tripped kill switch says nothing about the account; any other error is a sign-in that did not work.
    if (!(err instanceof KillSwitchTrippedError)) record('failed', check.path)
    throw err
  }
}

async function probePersonaAuth(
  storage: Store,
  broker: RequestBroker,
  input: PersonaAuthTestInput,
  check: PendingCheck,
  personaAuth: PersonaAuthManager | undefined,
): Promise<PersonaAuthTestResult> {
  const project = storage.project(input.projectId)
  const tenantId = project.tenantId ?? null
  // The broker's injected kill switch (`BrokerOptions.killSwitch`, else the process-wide one) gates every probe request.
  const ks = broker.getKillSwitch()
  ks.assertAllowed(tenantId)

  const resolved = resolveRunPersonas(storage, project.id, [input.personaId])
  const persona = [...resolved.values()][0]
  if (!persona) throw new Error('Persona not found.')

  const origin =
    input.origin && persona.originAllowlist.includes(input.origin)
      ? input.origin
      : persona.originAllowlist[0]
  if (!origin) throw new Error('Persona has no allowlisted origin configured.')

  const initialPath = normalizeVerifyPath(
    input.path ?? storedVerifyPathOf(storage, project.id, persona.id, origin),
  )
  check.path = initialPath

  // Playwright / browser-form logins need more than 20 s for launch, hydration, and redirect.
  const timeoutMs = persona.authKind === 'login' ? 60_000 : 20_000
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), timeoutMs)
  const ksBound = ks.bindSignal(controller.signal, tenantId)
  try {
    let loginAdapterHint: string | null = null
    if (persona.authKind === 'login') {
      const authManager = personaAuth ?? new PersonaAuthManager({ killSwitch: ks })
      try {
        ks.assertAllowed(tenantId)
        const custodyBefore = authManager.custodyTelemetry()
        const authRes = await authManager.authenticatePersona(
          storage,
          project.id,
          persona.id,
          ksBound.signal,
        )
        refreshPersonaSession(persona)
        loginAdapterHint = describeLoginAdapter(
          authRes.adapterUsed,
          custodyBefore,
          authManager.custodyTelemetry(),
        )
      } catch (err) {
        if (err instanceof KillSwitchTrippedError) throw err
        if (ks.isActive(tenantId)) ks.assertAllowed(tenantId)
        const safeSecrets = personaSecrets(resolved)
        const scrub = (message: string) => redact(message, safeSecrets)
        // An origin-policy refusal is a typed verdict (the secret never left the host), not a sign-in failure.
        if (err instanceof PersonaAuthError && err.code === 'ORIGIN_REFUSED') {
          return {
            ok: false,
            outcome: 'refused',
            origin,
            path: initialPath,
            status: 0,
            durationMs: 0,
            authHint: scrub(err.message),
            signIn: null,
            retryAfterSec: null,
          }
        }
        // A throttled sign-in never judged the credentials: its verdict is the wait the server asked for.
        if (err instanceof PersonaRateLimitedError) {
          return {
            ok: false,
            outcome: 'rate_limited',
            origin,
            path: initialPath,
            status: err.observation?.httpStatus ?? 0,
            durationMs: 0,
            authHint: scrub(err.message),
            signIn: err.observation,
            retryAfterSec: err.retryAfterSec,
          }
        }
        // The sign-in adapter's own structural refusal of the credentials (the form stayed on sign-in, no session was
        // minted, or the login API answered 401/403) is a typed `rejected` verdict, not an untyped sign-in failure.
        if (err instanceof PersonaAuthError && err.code === 'INVALID_CREDENTIALS') {
          return {
            ok: false,
            outcome: 'rejected',
            origin,
            path: initialPath,
            status: 0,
            durationMs: 0,
            authHint: scrub(err.message),
            signIn: err.observation,
            retryAfterSec: null,
          }
        }
        // A browser sign-in that failed on a step reports what it saw there: a one-time-code or CAPTCHA step it may
        // not answer is the app blocking the sign-in, anything else a failed sign-in.
        if (err instanceof PersonaAuthError && err.observation !== null) {
          const blocked = err.code === 'MFA_REQUIRED' || err.code === 'CAPTCHA_DETECTED'
          return {
            ok: false,
            outcome: blocked ? 'blocked' : 'failed',
            origin,
            path: initialPath,
            status: err.observation.httpStatus ?? 0,
            durationMs: 0,
            authHint: scrub(err.message),
            signIn: err.observation,
            retryAfterSec: null,
          }
        }
        // Liveness refusals keep their typed code/verdict and carry an actionable, secret-free message.
        throw personaSignInFailureError(err, scrub)
      }
    }

    ks.assertAllowed(tenantId)
    const secrets = personaSecrets(resolved)
    const grant = {
      origin,
      ...(project.tenantId != null ? { tenantId: project.tenantId } : {}),
      tier: 2 as const,
      maxRpsPerOrigin: 6,
      allowLocalLab: project.environment === 'local-lab' && isLocalLabEnvEnabled(),
      personas: resolved,
      secrets,
      canRead: (target: string) => persona.originAllowlist.includes(target),
      audit: () => {
        /* health check only */
      },
    }

    const raw: { body: RawCheckBody | null } = { body: null }
    const onRawResponse = (capture: RawCheckBody) => {
      raw.body = capture
    }
    const loginUrl = recordedLoginUrl(storage, project.id, persona.loginConfig?.loginUrl, origin)
    const firstAuthRes = await broker.executeHttp(
      {
        origin,
        method: 'GET',
        pathAndQuery: initialPath,
        persona: persona.handle,
        followRedirects: false,
        hopCustody: 'shared_explore',
        onRawResponse,
      },
      grant,
      ksBound.signal,
    )

    let res = firstAuthRes
    let effectivePath = initialPath
    let authRedirectPath: string | null = null
    let totalDurationMs = firstAuthRes.durationMs
    let headersLower = lowercaseHeaders(res.respHeaders)
    const firstExpiry = detectSessionExpiry({
      ...calibrationForRequest(persona.livenessCalibration, 'GET', new URL(initialPath, origin)),
      status: firstAuthRes.status,
      request: { method: 'GET', pathAndQuery: initialPath },
      headers: firstAuthRes.respHeaders,
      body: firstAuthRes.body,
      bodyIncomplete: firstAuthRes.bodyTruncated,
      requestOrigin: origin,
      loginUrl,
    })

    // Follow at most 1 same-origin non-login redirect (e.g. GET / -> 302 /dashboard).
    // Never follow a 3xx login redirect into a 200 sign-in page and misreport it as authenticated.
    if (
      !firstExpiry.expired &&
      !firstExpiry.blocked &&
      res.status >= 300 &&
      res.status < 400 &&
      headersLower['location']
    ) {
      const sameOriginNext = resolveSameOriginRedirectPath(origin, headersLower['location'])
      if (sameOriginNext && sameOriginNext !== initialPath) {
        authRedirectPath = sameOriginNext
        effectivePath = sameOriginNext
        const hopped = await broker.executeHttp(
          {
            origin,
            method: 'GET',
            pathAndQuery: sameOriginNext,
            persona: persona.handle,
            followRedirects: false,
            hopCustody: 'shared_explore',
            onRawResponse,
          },
          grant,
          ksBound.signal,
        )
        res = hopped
        totalDurationMs += hopped.durationMs
        headersLower = lowercaseHeaders(res.respHeaders)
      }
    }

    check.accountKeys.push(...accountKeysOf(`${origin}${effectivePath}`, res, raw.body))

    const finalExpiry =
      res === firstAuthRes
        ? firstExpiry
        : detectSessionExpiry({
            ...calibrationForRequest(
              persona.livenessCalibration,
              'GET',
              new URL(effectivePath, origin),
            ),
            status: res.status,
            request: { method: 'GET', pathAndQuery: effectivePath },
            headers: res.respHeaders,
            body: res.body,
            bodyIncomplete: res.bodyTruncated,
            requestOrigin: origin,
            loginUrl,
          })

    const limited = rateLimitAnswer(res.status, Object.entries(res.respHeaders), Date.now())
    const hints: string[] = []
    if (limited !== null)
      hints.push(describeRateLimit('The app', `GET ${origin}${effectivePath}`, limited))
    if (authRedirectPath) {
      hints.push(`redirect -> ${redact(authRedirectPath, secrets).slice(0, 80)}`)
    }
    if (headersLower['www-authenticate']) {
      hints.push(
        `www-authenticate: ${redact(headersLower['www-authenticate'], secrets).slice(0, 60)}`,
      )
    }
    if (res.status >= 300 && res.status < 400 && headersLower['location']) {
      hints.push(`redirect -> ${redact(headersLower['location'], secrets).slice(0, 80)}`)
    }
    if (finalExpiry.blocked) {
      hints.push(`Session verification blocked (${finalExpiry.blocked})`)
    } else if (finalExpiry.redirectTarget) {
      hints.push('Session expired (redirected to login)')
    } else if (finalExpiry.reason === 'http_403_session_expired') {
      hints.push('Session expired (HTTP 403)')
    } else if (finalExpiry.expired && res.status >= 200 && res.status < 300) {
      // A signed-out 2xx (vendor auth-status header, RPC login redirect, anonymous shell); 401/403 keep their hint.
      hints.push(`Session expired (${finalExpiry.reason})`)
    }

    // Signed-out signals (status, login redirects, vendor auth-status headers, RPC redirects) are `classifyAuthState`'s
    // alone, read through `detectSessionExpiry`; this probe never re-derives them.
    const successfulStatus = res.status >= 200 && res.status < 300
    let inconclusive = successfulStatus && Boolean(finalExpiry.inconclusive)
    let ok = successfulStatus && !finalExpiry.expired && !finalExpiry.blocked && !inconclusive
    if (inconclusive) hints.push(`Session verification inconclusive (${finalExpiry.inconclusive})`)

    // Diff authenticated vs anonymous GET so identical public 200 SPA shells are flagged
    // inconclusive instead of returning a false-green sign-in verification. A target-supplied
    // `signed-in` status header is untrusted and never skips the differential.
    if (ok) {
      try {
        const firstAnonRes = await broker.executeHttp(
          {
            origin,
            method: 'GET',
            pathAndQuery: initialPath,
            followRedirects: false,
            hopCustody: 'shared_explore',
          },
          grant,
          ksBound.signal,
        )
        let anonRes = firstAnonRes
        let anonHeadersLower = lowercaseHeaders(anonRes.respHeaders)
        let anonRedirectPath: string | null = null

        if (anonRes.status >= 300 && anonRes.status < 400 && anonHeadersLower['location']) {
          const anonSameOriginNext = resolveSameOriginRedirectPath(
            origin,
            anonHeadersLower['location'],
          )
          if (anonSameOriginNext) {
            anonRedirectPath = anonSameOriginNext
            if (anonSameOriginNext === authRedirectPath) {
              anonRes = await broker.executeHttp(
                {
                  origin,
                  method: 'GET',
                  pathAndQuery: anonSameOriginNext,
                  followRedirects: false,
                  hopCustody: 'shared_explore',
                },
                grant,
                ksBound.signal,
              )
              anonHeadersLower = lowercaseHeaders(anonRes.respHeaders)
            }
          }
        }

        const redirectDiverged = authRedirectPath !== anonRedirectPath
        const statusDiverged = res.status !== anonRes.status
        const bodyIdentical =
          !redirectDiverged &&
          !statusDiverged &&
          (res.bodySha256 === anonRes.bodySha256 ||
            stableAuthDocument(res.body, 'diff') === stableAuthDocument(anonRes.body, 'diff'))

        if (!redirectDiverged && !statusDiverged && anonRes.bodyTruncated) {
          ok = false
          inconclusive = true
          hints.push('Inconclusive: the anonymous response body was truncated')
        } else if (bodyIdentical) {
          ok = false
          inconclusive = true
          hints.push(
            `Inconclusive: authenticated and anonymous GET ${effectivePath} returned identical HTTP ${res.status} (${res.mediaType || 'response'}) — test against a protected path such as /api/me or /dashboard`,
          )
        } else if (statusDiverged) {
          hints.push(`diff vs anonymous (HTTP ${anonRes.status})`)
        } else if (redirectDiverged) {
          hints.push(
            anonRedirectPath
              ? `diff vs anonymous (redirect -> ${redact(anonRedirectPath, secrets).slice(0, 60)})`
              : `diff vs anonymous (HTTP ${anonRes.status} on ${initialPath})`,
          )
        } else {
          hints.push(
            loginAdapterHint
              ? 'signed-in (differs from anonymous)'
              : `Authenticated GET differs from anonymous (${res.mediaType || 'ok'})`,
          )
        }
      } catch (err) {
        if (err instanceof KillSwitchTrippedError || ks.isActive(tenantId)) {
          ks.assertAllowed(tenantId)
          throw err
        }
        // Fail closed: without the anonymous differential a public 200 shell is indistinguishable from signed-in.
        ok = false
        inconclusive = true
        const reason = err instanceof Error ? err.message : String(err)
        hints.push(`Inconclusive: anonymous comparison request failed (${redact(reason, secrets)})`)
      }
    }

    if (!hints.length) {
      if (res.status >= 200 && res.status < 300) {
        hints.push(
          loginAdapterHint ? 'signed-in' : `Authenticated GET accepted (${res.mediaType || 'ok'})`,
        )
      } else if (res.status === 401 || res.status === 403) {
        hints.push('Rejected with auth error — verify credentials or session freshness')
      } else {
        hints.push(`HTTP ${res.status} (${res.mediaType || 'response'})`)
      }
    }
    if (loginAdapterHint) {
      hints.push(loginAdapterHint)
    }

    const rejected = res.status === 401 || res.status === 403
    const outcome: PersonaAuthTestOutcome = ok
      ? 'ok'
      : inconclusive
        ? 'inconclusive'
        : finalExpiry.blocked
          ? 'blocked'
          : limited !== null
            ? 'rate_limited'
            : finalExpiry.expired
              ? 'expired'
              : rejected
                ? 'rejected'
                : 'failed'
    return {
      ok,
      outcome,
      origin,
      path: effectivePath,
      status: res.status,
      durationMs: totalDurationMs,
      authHint: redact(hints.join(' · '), secrets),
      signIn: null,
      retryAfterSec: outcome === 'rate_limited' ? (limited?.retryAfterSec ?? null) : null,
    }
  } finally {
    ksBound.release()
    clearTimeout(timeout)
  }
}
