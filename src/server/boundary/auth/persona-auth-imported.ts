/**
 * `imported` persona custody: the operator pastes a credential the app already minted — a `Cookie` header
 * (`name=value; …`), `Bearer <token>`, or a bare JWT — and Kovo holds it in the mode-0600 credential file.
 *
 * The credential's form is read structurally (cookie pairs vs JWT/bearer), never from a vendor or framework
 * table. A JWT's own `iat`/`exp` claims schedule the refresh (`resolveRefreshCadence`, emitting
 * `auth.exp_refresh.scheduled`); each refresh re-reads custody, so an operator re-import is picked up, an expired
 * credential fails closed instead of being replayed, and one whose bytes did not change is `unchanged`, never renewed.
 */
import { err, isErr, mapResult, ok, type Result } from '../../core/fx/result.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { FailedAttempt, FailedRenewal } from './sign-in-failure.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import { credentialShape } from './credential-provenance.ts'
import { bearerOf, earliestJwtExpMs } from './auth-credential-codec.ts'
import { namedBySignIn } from '../custody/lab-gateway.ts'
import { isCustodyCookieName } from '../custody/vault-bundle.ts'
import { buildImportedBundle, cookieRecordsInScope } from './persona-auth-cookies.ts'
import { refreshIntervalSecOf, resolveRefreshCadence } from './persona-refresh-flight.ts'

/** The two structural forms an imported credential can take. */
type ImportedCredential =
  | { readonly headerType: 'bearer'; readonly token: string }
  | {
      readonly headerType: 'cookie'
      readonly cookieHeader: string
      readonly pairs: ReadonlyArray<{ readonly name: string; readonly value: string }>
    }

/** Parse a pasted credential; null for anything that is neither cookie pairs nor a bearer/JWT. */
function parseImportedCredential(raw: string): ImportedCredential | null {
  const value = raw.trim()
  const bearer = bearerOf(value)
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
    parsed.every(pair => pair !== null && isCustodyCookieName(pair.name) && pair.value.length > 0)
  ) {
    const cookies = parsed.filter(pair => pair !== null)
    return {
      headerType: 'cookie',
      cookieHeader: cookies.map(pair => `${pair.name}=${pair.value}`).join('; '),
      pairs: cookies,
    }
  }
  return null
}

/** One reading of the credential: its session, the values that may name its end, and that end. */
interface Minted {
  readonly session: MintedPersonaSession
  readonly values: readonly string[]
  readonly expiresAt: number | null
}

const UNUSABLE: FailedRenewal & { kind: 'credentials_refused' } = {
  kind: 'credentials_refused',
  message:
    'Imported credential must be a Cookie header (name=value; …), "Bearer <token>", or a JWT.',
  observation: null,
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
): Promise<Result<AuthenticateResult, FailedAttempt>> {
  /** The credential this strategy last minted (`null` before the login). */
  let served: string | null = null
  const mint = (mintSignal?: AbortSignal): Result<Minted | 'unchanged', typeof UNUSABLE> => {
    deps.killSwitch.assertAllowed(tenantId ?? null)
    if (mintSignal?.aborted) {
      throw mintSignal.reason instanceof Error
        ? mintSignal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Imported credential load aborted.')
    }
    const custody = readCustody()
    const credential = parseImportedCredential(custody.secret)
    if (credential === null) return err(UNUSABLE)
    const values =
      credential.headerType === 'bearer'
        ? [credential.token]
        : credential.pairs.map(({ value }) => value)
    const nowMs = Date.now()
    const expiresAt = earliestJwtExpMs(values)
    if (expiresAt !== null && expiresAt <= nowMs) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Imported credential for "${persona.handle}" expired at ${new Date(expiresAt).toISOString()}; re-import a fresh cookie or token.`,
      )
    }
    const bytes = credential.headerType === 'bearer' ? credential.token : credential.cookieHeader
    if (bytes === served) return ok('unchanged')
    let session: MintedPersonaSession
    if (credential.headerType === 'bearer') {
      session = {
        headerType: 'bearer',
        value: credential.token,
        adapterUsed: 'imported',
        ...(expiresAt !== null ? { expiresAt } : {}),
        scrubTokens: [credential.token],
        // Whoever added the account gave it this token.
        signedInAs: namedBySignIn(persona.labGateway ?? { kind: 'none' }, [credential.token]),
      }
    } else {
      const imported = buildImportedBundle({
        // A pasted header names no origin, so its cookies go to every origin the operator allowlisted.
        cookies: credential.pairs.flatMap(pair =>
          cookieRecordsInScope(
            { ...pair, path: '/' },
            { kind: 'unobserved_request_pair' },
            persona.originAllowlist,
          ),
        ),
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
        scrubTokens: [...new Set([...(imported.session.scrubTokens ?? []), ...values])],
      }
    }
    deps.finishSession(custody.sessionPath, session, persist)
    served = bytes
    return ok({ session, values, expiresAt })
  }

  const first = mint(signal)
  if (isErr(first)) return first
  const initial = first.value
  if (initial === 'unchanged')
    throw new PersonaAuthError('AUTH_FAILED', 'Imported credential login minted no session.')
  const refreshIntervalSec = refreshIntervalSecOf(
    'imported',
    resolveRefreshCadence('imported', {
      credentials: initial.values,
      configuredSec: config.refreshIntervalSec,
      nowMs: Date.now(),
    }),
  )
  return ok({
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'imported',
    headerType: initial.session.headerType,
    ...(initial.expiresAt !== null ? { expiresAt: initial.expiresAt } : {}),
    ...(refreshIntervalSec !== undefined ? { refreshIntervalSec } : {}),
    // Re-reading the imported credential is this adapter's login: no distinct re-login to fall back to.
    refresh: Object.assign(
      async (refreshSignal?: AbortSignal) => {
        return mapResult(mint(refreshSignal), minted =>
          minted === 'unchanged' ? minted : ('renewed' as const),
        )
      },
      { recovery: 'none' as const },
    ),
    ...{ pageGets: [], accountAnswers: [], heldBack: [], unopenedPage: null },
    session: initial.session,
  })
}
