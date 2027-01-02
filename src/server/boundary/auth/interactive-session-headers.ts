/**
 * The session headers of a sign-in by hand. A person types into the page, so Kovo knows no typed value and no moment the
 * sign-in started: every value an app or identity-provider answer issued and a later request carried is a candidate
 * (`issued-session-headers.ts`), and the same replay proof a scripted sign-in needs decides (`settleSessionHeaders`).
 * One sign-in cannot tell a session token from a tenant selector the app returned. Kovo cannot sign in again by itself
 * here, so it saves neither and tells the operator, whose next capture of the same account is the second half of the pair.
 */
import type { PersonaCookieRecord } from '../custody/vault.ts'
import type { SignInHeaderCustody } from '../custody/custody-manifest-schema.ts'
import { isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { isErr } from '../../core/fx/result.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { InteractiveCaptureMetadata } from './browser-session-auth-types.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SignInPass } from './issued-session-custody.ts'
import type { SessionHeaderProofInput, SignInGeneration } from './issued-session-header-proof.ts'
import { issuedSessionHeaders, type SessionHeaderCandidates } from './issued-session-headers.ts'
import type { CredentialPlaintextGrant } from './persona-auth-types.ts'
import {
  candidateHeaders,
  candidateValues,
  settleSessionHeaders,
  unprovenHeadersMessage,
} from './session-header-settlement.ts'

export interface InteractiveSessionHeaders {
  /** Proven headers per app origin. */
  readonly headersByOrigin: ReadonlyMap<string, Readonly<Record<string, string>>>
  readonly custody: SignInHeaderCustody | undefined
  /** This sign-in's values when only a second sign-in of the same account can decide; in memory only. */
  readonly needsSecondSignIn: SignInGeneration | null
  /** What the operator has to know about headers that were not saved; null when there is nothing to say. */
  readonly notice: string | null
}

const NONE: InteractiveSessionHeaders = {
  headersByOrigin: new Map(),
  custody: undefined,
  needsSecondSignIn: null,
  notice: null,
}

/** The names of candidates the static capture vocabulary does not already keep. */
const customNames = (candidates: ReadonlyMap<string, SessionHeaderCandidates>): string[] => [
  ...new Set(
    [...candidates.values()].flatMap(({ headers }) =>
      [...headers.keys()].filter(name => !isSessionCaptureHeader(name)),
    ),
  ),
]

export async function settleInteractiveSessionHeaders(input: {
  readonly deps: SessionHeaderProofInput['deps']
  readonly exchanges: readonly CapturedExchange[]
  readonly origins: Pick<
    InteractiveCaptureMetadata,
    'verifyOrigin' | 'capturedAppOrigins' | 'capturedIdpOrigins'
  >
  readonly cookies: readonly PersonaCookieRecord[]
  readonly plaintext: CredentialPlaintextGrant
  readonly pass: SignInPass
}): Promise<InteractiveSessionHeaders> {
  const { deps, exchanges, origins, cookies, plaintext, pass } = input
  const app = new Set(origins.capturedAppOrigins)
  const candidates = issuedSessionHeaders({
    exchanges,
    signIn: { kind: 'interactive_capture' },
    issuesSessions: origin => app.has(origin) || origins.capturedIdpOrigins.includes(origin),
    receivesCredentials: origin => app.has(origin),
  })
  const names = customNames(candidates)
  if (names.length === 0) return NONE
  const issued = candidateHeaders(candidates)
  const first: SignInGeneration = { byOrigin: issued, usedTotpStep: null, cookies: 'undecided' }
  const pages = exchanges.flatMap(({ method, status, url }) =>
    method.toUpperCase() === 'GET' &&
    isHttp2xxStatus(status ?? null) &&
    app.has(URL.parse(url)?.origin ?? '')
      ? [url]
      : [],
  )
  // The browser session itself is complete: a failed proof only leaves its extra headers out, and says so.
  const notVerified = (why: string): InteractiveSessionHeaders => ({
    headersByOrigin: new Map(),
    custody: { minted: {}, companions: {}, retired: [...new Set(candidateValues(issued))] },
    needsSecondSignIn: null,
    notice: `Request headers (${names.join(', ')}) were not saved, because Kovo could not verify them: ${why}`,
  })
  try {
    const proved = await settleSessionHeaders({
      ...{ deps, candidates, cookies, pass, held: null, declared: {} },
      // The operator typed it in the browser: Kovo never learned the account name.
      ...{ persona: 'interactive_capture', identifier: '', verifyUrl: null },
      pages: [...new Set(pages)],
      scope: { allowlist: origins.capturedAppOrigins, plaintext },
      ...{ signal: undefined, tenantId: null },
    })
    if (isErr(proved)) return notVerified(proved.error.message)
    const settled = proved.value
    const { custody, headersByOrigin } = settled
    if (settled.needsSecondSignIn)
      return {
        ...{ headersByOrigin: new Map(), custody },
        needsSecondSignIn: { ...first, cookies: settled.cookies },
        notice:
          `The app sends request headers (${names.join(', ')}) that may be this account's session. One sign-in cannot ` +
          'tell them from a fixed selector, so they were not saved: sign in once more with the same account.',
      }
    const isUnproven = settled.provenOrigins.size === 0 && settled.cookies === 'contested'
    const notice = isUnproven
      ? unprovenHeadersMessage(origins.verifyOrigin, settled.unproven)
      : null
    return { headersByOrigin, custody, needsSecondSignIn: null, notice }
  } catch (error) {
    if (error instanceof KillSwitchTrippedError) throw error
    return notVerified(error instanceof Error ? error.message : String(error))
  }
}
