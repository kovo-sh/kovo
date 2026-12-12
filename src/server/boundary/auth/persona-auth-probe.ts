/**
 * Persona sign-in probe (`testPersonaAuth`): replays one persona's custody against an allowlisted origin through the
 * request broker, follows at most one same-origin non-login redirect, and diffs the authenticated response against an
 * anonymous one so identical public shells are reported `inconclusive` instead of a false-green sign-in.
 */
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import type { PersonaAuthTestOutcome } from '../../../domain.ts'
import type { RequestBroker } from '../transport/broker.ts'
import { GlobalKillSwitch, globalKillSwitch, KillSwitchTrippedError } from '../../kill-switch.ts'
import { describeLoginAdapter, detectSessionExpiry, PersonaAuthManager } from './persona-auth.ts'
import { calibrationForRequest, normalizeVerifyPath } from './session-liveness.ts'
import { personaSignInFailureError } from './session-liveness-refusal.ts'
import { personaSecrets, refreshPersonaSession, resolveRunPersonas } from '../custody/vault.ts'
import { redact } from '../../redact.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/** The broker's own kill switch (`BrokerOptions.killSwitch`), read structurally: the broker keeps `options` protected. */
function brokerKillSwitch(broker: RequestBroker): GlobalKillSwitch | undefined {
  const options: unknown = Reflect.get(broker, 'options')
  if (!options || typeof options !== 'object') return undefined
  const ks: unknown = Reflect.get(options, 'killSwitch')
  return ks instanceof GlobalKillSwitch ? ks : undefined
}

function lowercaseHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = v
  }
  return out
}

// Residual Heuristic (Debt): collapse into recipe-declared whoami principal-id capture once 100% of Rung-3/4 personas
// carry whoami.
function normalizeBodyForAuthDiff(body: string): string {
  return body
    .replace(/\bnonce=["'][^"']{4,128}["']/gi, 'nonce="[norm]"')
    .replace(/\bcsrf[-_]?token["']?\s*[:=]\s*["'][^"']{4,128}["']/gi, 'csrf="[norm]"')
    .replace(/\s+/g, ' ')
    .trim()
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

export async function testPersonaAuth(
  storage: Store,
  broker: RequestBroker,
  input: { projectId: string; personaId: string; origin?: string; path?: string },
  personaAuth?: PersonaAuthManager,
): Promise<{
  ok: boolean
  outcome: PersonaAuthTestOutcome
  origin: string
  path: string
  status: number
  durationMs: number
  authHint: string
}> {
  const project = storage.project(input.projectId)
  const tenantId = project.tenantId ?? null
  const ks = brokerKillSwitch(broker) ?? personaAuth?.getKillSwitch() ?? globalKillSwitch
  ks.assertAllowed(tenantId)

  const resolved = resolveRunPersonas(storage, project.id, [input.personaId])
  const persona = [...resolved.values()][0]
  if (!persona) throw new Error('Persona not found.')

  const origin =
    input.origin && persona.originAllowlist.includes(input.origin)
      ? input.origin
      : persona.originAllowlist[0]
  if (!origin) throw new Error('Persona has no allowlisted origin configured.')

  const initialPath = normalizeVerifyPath(input.path)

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

    const firstAuthRes = await broker.executeHttp(
      {
        origin,
        method: 'GET',
        pathAndQuery: initialPath,
        persona: persona.handle,
        followRedirects: false,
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
      loginUrl: persona.loginConfig?.loginUrl,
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
          },
          grant,
          ksBound.signal,
        )
        res = hopped
        totalDurationMs += hopped.durationMs
        headersLower = lowercaseHeaders(res.respHeaders)
      }
    }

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
            loginUrl: persona.loginConfig?.loginUrl,
          })

    const hints: string[] = []
    if (authRedirectPath) {
      hints.push(`redirect -> ${redact(authRedirectPath, secrets).slice(0, 80)}`)
    }
    if (headersLower['x-clerk-auth-status']) {
      hints.push(redact(headersLower['x-clerk-auth-status'], secrets))
    }
    if (headersLower['x-clerk-auth-reason']) {
      hints.push(`reason: ${redact(headersLower['x-clerk-auth-reason'], secrets)}`)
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
    }

    const explicitClerkSignedOut = headersLower['x-clerk-auth-status'] === 'signed-out'
    const successfulStatus = res.status >= 200 && res.status < 300
    let inconclusive = successfulStatus && Boolean(finalExpiry.inconclusive)
    let ok =
      successfulStatus &&
      !explicitClerkSignedOut &&
      !finalExpiry.expired &&
      !finalExpiry.blocked &&
      !inconclusive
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
            normalizeBodyForAuthDiff(res.body) === normalizeBodyForAuthDiff(anonRes.body))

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

    const rejected = explicitClerkSignedOut || res.status === 401 || res.status === 403
    const outcome: PersonaAuthTestOutcome = ok
      ? 'ok'
      : inconclusive
        ? 'inconclusive'
        : finalExpiry.blocked
          ? 'blocked'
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
    }
  } finally {
    ksBound.release()
    clearTimeout(timeout)
  }
}
