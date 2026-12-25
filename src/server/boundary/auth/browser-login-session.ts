/**
 * The session a completed browser sign-in leaves: its cookies, settled token headers, bearers and storage in one bundle,
 * or a plain bearer when that is all there is (no storage either), and when to sign in again.
 */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import type { MintedPersonaSession, PersonaCookieRecord } from '../custody/vault.ts'
import { decodeJwtPayload } from './auth-credential-codec.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import {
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

export function browserLoginSession(input: {
  readonly settled: SettledSessionHeaders
  readonly cookies: PersonaCookieRecord[]
  readonly bearers: ReturnType<typeof selectLoginWireTruthBearers>
  readonly storageTokens: readonly string[]
  readonly storageByOrigin: Parameters<typeof buildImportedBundle>[0]['storageByOrigin']
  readonly interceptedBearers: ReadonlySet<string>
  readonly allowlist: readonly string[]
  readonly fallbackOrigin: string
  readonly custodyManifest: NonNullable<MintedPersonaSession['custodyManifest']>
}): MintedPersonaSession {
  const { settled, cookies, bearers, storageByOrigin, allowlist, fallbackOrigin } = input
  const { primary } = bearers
  const secrets = [
    ...(primary ? [primary, ...input.storageTokens, ...input.interceptedBearers] : []),
    ...settled.scrub,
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
  if (bearerOnly && !servesStorage)
    return { ...bearerOnly, adapterUsed: 'browser_session', scrubTokens: secrets, ...custody }
  const headersByOrigin = bindWireTruthBearers(
    settled.headersByOrigin,
    bearers.byOrigin,
    whenCanonicalOrigin(origin => isOriginInScope(origin, allowlist)),
  )
  const { session } = buildImportedBundle({
    ...{ cookies, headersByOrigin, storageByOrigin, allowlist, fallbackOrigin },
  })
  const scrubTokens = new Set([...(session.scrubTokens ?? []), ...secrets])
  return {
    ...session,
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
