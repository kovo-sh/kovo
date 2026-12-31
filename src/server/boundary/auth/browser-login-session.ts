/**
 * The session a completed browser sign-in leaves: its cookies, settled token headers, bearers and storage in one bundle,
 * or a plain bearer when that is all there is (no storage either), and when to sign in again.
 */
import {
  type CanonicalOrigin,
  toCanonicalOrigin,
  whenCanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import type { LabGateway, PersonaLoginConfig } from '../../../domain.ts'
import { isIssuedFor, tokensAt } from '../custody/lab-gateway.ts'
import {
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCookieRecord,
} from '../custody/vault.ts'
import { decodeJwtClaims, decodeJwtPayload } from './auth-credential-codec.ts'
import { type CapturedExchange, exchangeCredentialMints } from './credential-provenance.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import {
  allowlistOrigins,
  buildImportedBundle,
  isExactAllowlistedOrigin,
  isOriginInScope,
} from './persona-auth-cookies.ts'
import type { AuthenticateResult } from './persona-auth-types.ts'
import { refreshIntervalSecOf, resolveRefreshCadence } from './persona-refresh-flight.ts'
import type { SettledSessionHeaders } from './session-header-settlement.ts'
import { bindWireTruthBearers, type selectLoginWireTruthBearers } from './session-liveness.ts'

/** A finished sign-in: its session is stored and its page was used. */
export interface SignedIn {
  readonly kind: 'signed_in'
  readonly result: AuthenticateResult
}

/** The first sign-in completed, but only a second one can tell which of its headers are the session. */
export interface SecondSignInNeeded {
  readonly kind: 'needs_second_sign_in'
  readonly first: SignInGeneration
  /** The session its cookies or bearer are without those headers, not stored yet; null when they are none. */
  readonly standing: {
    readonly session: MintedPersonaSession
    readonly result: AuthenticateResult
  } | null
}

const canonicalOriginsOf = (allowlist: readonly string[]): CanonicalOrigin[] =>
  allowlistOrigins(allowlist).flatMap(origin => toCanonicalOrigin(origin) ?? [])

/**
 * Whether a sign-in's one bearer is for `origin` too, though the page did not send it there yet. A token that names no
 * audience is the account's on every allowlisted origin. One that does (RFC 7519 §4.1.3 `aud`) is only for an origin it
 * names or one whose own answer issued it: another app of the same sign-in never gets it. A gateway of the lab that takes the
 * tokens of one audience gets those and no other, also none that names no audience.
 */
function bearerServesOrigin(
  bearer: string,
  origin: CanonicalOrigin,
  exchanges: readonly CapturedExchange[],
  gateway: LabGateway,
): boolean {
  const tokens = tokensAt(gateway, origin)
  if (tokens.kind === 'audience') return isIssuedFor(bearer, tokens.audience)
  const audience = decodeJwtClaims(bearer)?.aud
  if (audience === undefined) return true
  const names: readonly unknown[] = Array.isArray(audience) ? audience : [audience]
  return (
    names.some(name => typeof name === 'string' && toCanonicalOrigin(name) === origin) ||
    exchanges.some(
      exchange =>
        toCanonicalOrigin(exchange.url) === origin &&
        exchangeCredentialMints(exchange).mints.some(mint => mint.value === bearer),
    )
  )
}

/** The allowlisted origins that a sign-in's one bearer is for ({@link bearerServesOrigin}). */
export const originsOfBearer = (
  bearer: string,
  allowlist: readonly string[],
  exchanges: readonly CapturedExchange[],
  gateway: LabGateway,
): string[] =>
  canonicalOriginsOf(allowlist).filter(origin =>
    bearerServesOrigin(bearer, origin, exchanges, gateway),
  )

export function browserLoginSession(input: {
  readonly settled: SettledSessionHeaders
  readonly cookies: PersonaCookieRecord[]
  readonly bearers: ReturnType<typeof selectLoginWireTruthBearers>
  readonly storageTokens: readonly string[]
  readonly storageByOrigin: Parameters<typeof buildImportedBundle>[0]['storageByOrigin']
  readonly interceptedBearers: ReadonlySet<string>
  /** The tokens the app's own sign-in service in the lab gave: secrets, wherever the app keeps them. */
  readonly serviceTokens: readonly string[]
  /** What the sign-in's pages sent and were answered: which origin issued the bearer. */
  readonly exchanges: readonly CapturedExchange[]
  readonly allowlist: readonly string[]
  readonly gateway: LabGateway
  readonly fallbackOrigin: string
  readonly custodyManifest: NonNullable<MintedPersonaSession['custodyManifest']>
}): MintedPersonaSession {
  const { settled, cookies, bearers, storageByOrigin, allowlist, gateway, fallbackOrigin } = input
  const { primary } = bearers
  const secrets = [
    ...(primary ? [primary, ...input.storageTokens, ...input.interceptedBearers] : []),
    ...settled.scrub,
    ...input.serviceTokens,
  ]
  const custody = {
    custodyManifest: input.custodyManifest,
    ...(settled.custody ? { headerCustody: settled.custody } : {}),
  }
  const expiresAt = primary ? decodeJwtPayload(primary)?.exp : undefined
  const bearerOnly =
    cookies.length === 0 && primary !== null && settled.provenOrigins.size === 0
      ? {
          headerType: 'bearer' as const,
          value: primary,
          ...(expiresAt ? { expiresAt: expiresAt * 1000 } : {}),
        }
      : null
  // Only an allowlisted origin is ever served its storage: with none to keep, a lone bearer needs no bundle.
  const servesStorage = [...storageByOrigin.keys()].some(
    whenCanonicalOrigin(origin => isExactAllowlistedOrigin(origin, allowlist)),
  )
  // A gateway for the tokens of one audience has a bearer of its own or none, and only a bundle tells it from the other origins.
  const gatewayOrigin = canonicalOriginsOf(allowlist).find(
    origin => tokensAt(gateway, origin).kind === 'audience',
  )
  const gatewayBearer =
    gatewayOrigin === undefined ? undefined : bearers.byOrigin.get(gatewayOrigin)
  const isForAll = gatewayOrigin === undefined || gatewayBearer === primary
  if (bearerOnly && !servesStorage && isForAll)
    return { ...bearerOnly, adapterUsed: 'browser_session', scrubTokens: secrets, ...custody }
  // The bundle's per-origin rules must not take the lone bearer from an API origin the sign-in made no call to.
  const byOrigin = new Map(bearers.byOrigin)
  if (bearerOnly)
    for (const origin of originsOfBearer(bearerOnly.value, allowlist, input.exchanges, gateway))
      if (!byOrigin.has(origin)) byOrigin.set(origin, bearerOnly.value)
  // Bound last: it never leads the session of an app that knows its accounts by their cookies.
  if (gatewayOrigin !== undefined) byOrigin.delete(gatewayOrigin)
  const headersByOrigin = bindWireTruthBearers(
    settled.headersByOrigin,
    byOrigin,
    whenCanonicalOrigin(origin => isOriginInScope(origin, allowlist)),
  )
  const { session } = buildImportedBundle({
    ...{ cookies, headersByOrigin, storageByOrigin, allowlist, fallbackOrigin },
  })
  const ofGateway = gatewayBearer === undefined ? [] : [gatewayBearer]
  // Cookies cover every port of their host, so the gateway may already stand here with nothing but those.
  const attachments = [
    ...(session.bundle?.attachments ?? []).filter(({ origin }) => origin !== gatewayOrigin),
    ...ofGateway.map(token => ({
      origin: String(gatewayOrigin),
      headers: { Authorization: `Bearer ${token}` },
    })),
  ]
  const bundle = normalizePersonaBundle({ ...session.bundle, attachments })
  const scrubTokens = new Set([...(session.scrubTokens ?? []), ...secrets, ...ofGateway])
  return {
    ...session,
    ...(bundle === undefined ? {} : { bundle }),
    ...bearerOnly,
    adapterUsed: 'browser_session',
    scrubTokens: [...scrubTokens],
    ...custody,
  }
}

/**
 * Proactive re-login cadence of a password login (the run refresher re-runs this login on the interval): only when a
 * JWT was minted (its own `iat`/`exp` refresh point via `resolveRefreshCadence`) or the operator configured one; a
 * cookie session without either keeps the reactive expiry re-auth (no Chromium relaunch loop).
 */
export function passwordLoginCadence(
  config: PersonaLoginConfig,
  credentials: readonly string[],
): { refreshIntervalSec?: number } {
  const cadence = resolveRefreshCadence('browser_session', {
    credentials,
    configuredSec: config.refreshIntervalSec,
    nowMs: Date.now(),
  })
  // The `exp`-less browser band interval is no JWT evidence: unconfigured, it schedules nothing.
  if (cadence.kind === 'fixed' && config.refreshIntervalSec === undefined) return {}
  const refreshIntervalSec = refreshIntervalSecOf('browser_session', cadence)
  return refreshIntervalSec === undefined ? {} : { refreshIntervalSec }
}
