/**
 * `imported` persona custody: the operator pastes a credential the app already minted — a `Cookie` header
 * (`name=value; …`), `Bearer <token>`, or a bare JWT — and Kovo holds it in the mode-0600 credential file.
 *
 * The credential's form is read structurally (cookie pairs vs JWT/bearer), never from a vendor or framework
 * table. A JWT's own `iat`/`exp` claims schedule the refresh (`deriveExpRefreshSchedule`, emitting
 * `auth.exp_refresh.scheduled`); each refresh re-reads custody, so an operator re-import is picked up, and an
 * expired credential fails closed instead of being replayed.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import { personaRefreshIntervalSec } from '../../../domain.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import { credentialShape } from './credential-provenance.ts'
import { deriveExpRefreshSchedule } from './observed-custody-manifest.ts'
import { decodeJwtPayloadObject } from './persona-auth-tokens.ts'
import { buildImportedBundle } from './persona-auth-cookies.ts'
import { cookieRecordsFromHeader } from './persona-cookie-jar.ts'

/** The two structural forms an imported credential can take. */
type ImportedCredential =
  | { readonly headerType: 'bearer'; readonly token: string }
  | {
      readonly headerType: 'cookie'
      readonly cookieHeader: string
      readonly values: readonly string[]
    }

const BEARER_PREFIX_RE = /^bearer\s+(\S+)$/i
const COOKIE_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

/** Parse a pasted credential; fails closed on anything that is neither cookie pairs nor a bearer/JWT. */
function parseImportedCredential(raw: string): ImportedCredential {
  const value = raw.trim()
  const bearer = BEARER_PREFIX_RE.exec(value)?.[1]
  if (bearer) return { headerType: 'bearer', token: bearer }
  if (credentialShape(value) === 'jwt') return { headerType: 'bearer', token: value }
  const pairs = value
    .split(';')
    .map(part => part.trim())
    .filter(Boolean)
  const parsed = pairs.map(part => {
    const eq = part.indexOf('=')
    return eq > 0 ? { name: part.slice(0, eq).trim(), value: part.slice(eq + 1).trim() } : null
  })
  if (
    parsed.length > 0 &&
    parsed.every(pair => pair !== null && COOKIE_NAME_RE.test(pair.name) && pair.value.length > 0)
  ) {
    const cookies = parsed.filter(pair => pair !== null)
    return {
      headerType: 'cookie',
      cookieHeader: cookies.map(pair => `${pair.name}=${pair.value}`).join('; '),
      values: cookies.map(pair => pair.value),
    }
  }
  throw new PersonaAuthError(
    'INVALID_CREDENTIALS',
    'Imported credential must be a Cookie header (name=value; …), "Bearer <token>", or a JWT.',
  )
}

/** Earliest `exp` (ms) among JWT-shaped credential values, or `null` when none carries one. */
function earliestJwtExpiryMs(values: readonly string[]): number | null {
  let earliest: number | null = null
  for (const value of values) {
    if (credentialShape(value) !== 'jwt') continue
    const exp = decodeJwtPayloadObject(value)?.exp
    if (typeof exp !== 'number' || !Number.isFinite(exp)) continue
    const ms = Math.floor(exp * 1000)
    if (earliest === null || ms < earliest) earliest = ms
  }
  return earliest
}

export async function importedLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  /** Current custody (re-resolved per mint): the imported secret and the persona's session file. */
  readCustody: () => { readonly secret: string; readonly sessionPath: string | undefined },
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
): Promise<AuthenticateResult> {
  const mint = (mintSignal?: AbortSignal) => {
    deps.killSwitch.assertAllowed(tenantId ?? null)
    if (mintSignal?.aborted) {
      throw mintSignal.reason instanceof Error
        ? mintSignal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Imported credential load aborted.')
    }
    const custody = readCustody()
    const credential = parseImportedCredential(custody.secret)
    const values = credential.headerType === 'bearer' ? [credential.token] : credential.values
    const nowMs = Date.now()
    const expiresAt = earliestJwtExpiryMs(values)
    if (expiresAt !== null && expiresAt <= nowMs) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Imported credential for "${persona.handle}" expired at ${new Date(expiresAt).toISOString()}; re-import a fresh cookie or token.`,
      )
    }
    const schedule = deriveExpRefreshSchedule(values, nowMs)
    let session: MintedPersonaSession
    if (credential.headerType === 'bearer') {
      session = {
        headerType: 'bearer',
        value: credential.token,
        adapterUsed: 'imported',
        ...(expiresAt !== null ? { expiresAt } : {}),
        scrubTokens: [credential.token],
      }
    } else {
      const imported = buildImportedBundle({
        cookies: cookieRecordsFromHeader(credential.cookieHeader, targetOrigin),
        headersByOrigin: new Map(),
        storageByOrigin: new Map(),
        allowlist: persona.originAllowlist,
        fallbackOrigin: targetOrigin,
      })
      session = {
        ...imported.session,
        headerType: 'cookie',
        value: credential.cookieHeader,
        adapterUsed: 'imported',
        ...(expiresAt !== null ? { expiresAt } : {}),
        scrubTokens: [...new Set([...(imported.session.scrubTokens ?? []), ...credential.values])],
      }
    }
    deps.finishSession(custody.sessionPath, session, persist)
    return { session, schedule, expiresAt }
  }

  const initial = mint(signal)
  const refreshIntervalSec = initial.schedule
    ? (config.refreshIntervalSec ??
      Math.max(
        personaRefreshIntervalSec.min,
        Math.min(personaRefreshIntervalSec.max, Math.ceil(initial.schedule.intervalMs / 1000)),
      ))
    : undefined
  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'imported',
    headerType: initial.session.headerType,
    ...(initial.expiresAt !== null ? { expiresAt: initial.expiresAt } : {}),
    ...(refreshIntervalSec !== undefined
      ? {
          refreshIntervalSec,
          // Re-minting the imported credential is this adapter's login: no distinct re-login to fall back to.
          refresh: Object.assign(
            async (refreshSignal?: AbortSignal) => {
              mint(refreshSignal)
            },
            { recovery: 'none' as const },
          ),
        }
      : {}),
    session: initial.session,
  }
}
