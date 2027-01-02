/**
 * The session in the browser of a finished sign-in: its cookies, bearers and storage, read in one way. The end of the sign-in
 * takes its session from here, and a page that stays open is read again like that whenever its session has to be renewed
 * (`signed-in-page.ts`).
 */
import type { LabGateway } from '../../../domain.ts'
import { accountOfSession, gatewayTokenOf, namedBySignIn } from '../custody/lab-gateway.ts'
import type { MintedPersonaSession, PersonaCookieRecord } from '../custody/vault.ts'
import type { TokenHolder } from '../custody/vault-bundle.ts'
import type { ObservedCustodyManifest, PlaywrightStorageState } from '../custody/vault-types.ts'
import { bearerOf, decodeJwtClaims } from './auth-credential-codec.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import { browserLoginSession, originsOfBearer } from './browser-login-session.ts'
import type { UnreadStoragePlane } from './context-storage-state.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SignInCustodyGate } from './form-login-write-guard.ts'
import { attestIssuedSameSite, cookiesIssuedBy } from './issued-same-site.ts'
import {
  captureCustodyManifest,
  deriveExpRefreshSchedule,
  type SettledExchanges,
} from './observed-custody-manifest.ts'
import { OpenPageIssuedCookies } from './open-page-issued-cookies.ts'
import { storageByOriginInScope } from './persona-auth-cookies.ts'
import type { SettledSessionHeaders } from './session-header-settlement.ts'
import { selectLoginWireTruthBearers, type StorageTokenCandidate } from './session-liveness.ts'
import { withCredentialUses } from './session-wire-truth.ts'
import type { SignInHoldings } from './sign-in-holdings.ts'
import type { SignInResponse } from './sign-in-page-activity.ts'

/** The browser of a sign-in, and what of it belongs to the account. */
export interface SignedInBrowser {
  readonly holdings: SignInHoldings
  readonly observer: Pick<AuthWireObserver, 'snapshot'>
  readonly writes: Pick<SignInCustodyGate, 'serviceTokens'>
  readonly targetOrigin: string
  readonly allowlist: readonly string[]
  /** The gateway of the account's lab: it says which tokens go there. */
  readonly gateway: LabGateway
  /** The origin whose credentials lead the session. */
  readonly fallbackOrigin: string
}

type Bearers = ReturnType<typeof selectLoginWireTruthBearers>

/** Whom the lab's own sign-in service named: it signs in the one account that Kovo typed, and its page renews no other session. */
const signedInAs = ({ gateway, writes }: SignedInBrowser): TokenHolder | undefined =>
  namedBySignIn(gateway, writes.serviceTokens())

/**
 * `bearers` with the one that goes to a gateway for the tokens of one user: of all that the pages sent, keep now, or got from
 * the app's own sign-in service. The app may have made cookies of it, and then no page ever sends it.
 */
function withGatewayBearer(
  from: SignedInBrowser,
  bearers: Bearers,
  stored: StoredByPages,
): Bearers {
  const { gateway, allowlist, observer, writes } = from
  const found = gatewayTokenOf(
    gateway,
    allowlist,
    accountOfSession({ signedInAs: signedInAs(from) }),
    [
      ...observer.snapshot().interceptedBearers,
      ...writes.serviceTokens(),
      ...stored.tokens.map(({ value }) => value),
    ],
  )
  if (found.kind === 'none') return bearers
  const byOrigin = new Map(bearers.byOrigin)
  if (found.token === null) byOrigin.delete(found.origin)
  else byOrigin.set(found.origin, found.token)
  return { primary: bearers.primary, byOrigin }
}

interface StoredByPages {
  readonly state: PlaywrightStorageState
  readonly tokens: readonly StorageTokenCandidate[]
  readonly unread: readonly UnreadStoragePlane[]
}

/** What the end of a sign-in finds. */
interface FoundAfterSignIn {
  readonly stored: StoredByPages
  /** Value-flow sign-in custody: the exchange that carried the vault password into a consumed credential. */
  readonly capture: SettledExchanges
  readonly bearers: ReturnType<typeof selectLoginWireTruthBearers>
  /** Every bearer the pages sent. */
  readonly interceptedBearers: ReadonlySet<string>
  /** The page sent a bearer itself; one of `bearers` may only have been found in its storage. */
  readonly sentBearer: boolean
}

/** `provenOrigins`: those whose token headers the wire proved. */
export async function readSignedIn(
  from: SignedInBrowser & {
    readonly observer: Pick<AuthWireObserver, 'settleCustody'>
  },
  provenOrigins: ReadonlySet<string>,
): Promise<FoundAfterSignIn> {
  const { holdings, observer, targetOrigin } = from
  // Every in-scope origin's own storage: its tokens are candidates for that origin only, below what the wire showed.
  const stored = await holdings.storage()
  const capture = await observer.settleCustody()
  // Token headers seen on the wire are that origin's credential: its storage never adds a guessed bearer beside them.
  const { wireBearers, interceptedBearers } = observer.snapshot()
  const bearersWith = (tokens: readonly StorageTokenCandidate[]) =>
    selectLoginWireTruthBearers(targetOrigin, wireBearers, tokens)
  return {
    ...{ stored, capture, interceptedBearers },
    bearers: withGatewayBearer(
      from,
      bearersWith(stored.tokens.filter(({ origin }) => !provenOrigins.has(origin))),
      stored,
    ),
    sentBearer: bearersWith([]).primary !== null,
  }
}

/** What one reading of the browser found, and what the wire says of it. */
export interface HeldSession {
  readonly settled: SettledSessionHeaders
  readonly stored: StoredByPages
  readonly bearers: ReturnType<typeof selectLoginWireTruthBearers>
  /** With the `SameSite` the wire attested. */
  readonly cookies: PersonaCookieRecord[]
  readonly exchanges: readonly CapturedExchange[]
  /** With where the page sent its token: only the sign-in's exchanges tell, so every later reading keeps it. */
  readonly custodyManifest: ObservedCustodyManifest
}

/** The end of a sign-in that left a session. */
export function heldAfter(
  settled: SettledSessionHeaders,
  { stored, bearers, capture, interceptedBearers }: FoundAfterSignIn,
  cookies: readonly PersonaCookieRecord[],
): HeldSession {
  const { exchanges } = capture
  return {
    ...{ settled, stored, bearers, exchanges },
    cookies: attestIssuedSameSite(cookies, cookiesIssuedBy(exchanges), []),
    custodyManifest: withCredentialUses(
      captureCustodyManifest(capture),
      exchanges,
      interceptedBearers,
    ),
  }
}

/** The session that `held` is. */
export function sessionHeld(from: SignedInBrowser, held: HeldSession): MintedPersonaSession {
  const { settled, stored, bearers, cookies, exchanges, custodyManifest } = held
  const { allowlist, gateway, fallbackOrigin } = from
  const session = browserLoginSession({
    // The bearers are bound into the headers, and the next reading starts from the headers without them.
    settled: { ...settled, headersByOrigin: structuredClone(settled.headersByOrigin) },
    ...{ bearers, cookies, exchanges, custodyManifest, allowlist, gateway, fallbackOrigin },
    storageTokens: stored.tokens.map(({ value }) => value),
    storageByOrigin: storageByOriginInScope(stored.state, allowlist),
    interceptedBearers: from.observer.snapshot().interceptedBearers,
    serviceTokens: from.writes.serviceTokens(),
  })
  const as = signedInAs(from)
  return as === undefined ? session : { ...session, signedInAs: as }
}

/** One token the session sends, and where it stands there: the same place holds its successor after a renewal. */
export interface PlacedToken {
  readonly place: string
  readonly value: string
  /** From the token's own claims; null where it has none. */
  readonly endsAtMs: number | null
  readonly issuer: unknown
  readonly subject: unknown
}

export interface SessionReading {
  readonly session: MintedPersonaSession
  readonly tokens: readonly PlacedToken[]
}

/** When `values` have to be renewed and when the first of them ends; null when none has an end of its own. */
export function endOf(values: Iterable<string>, nowMs: number, told: 'log' | 'silent' = 'silent') {
  return told === 'log'
    ? deriveExpRefreshSchedule(values, nowMs)
    : deriveExpRefreshSchedule(values, nowMs, () => undefined)
}

function placed(place: string, value: string): PlacedToken {
  const { iss: issuer, sub: subject } = decodeJwtClaims(value) ?? {}
  // Told also of a token that is over by now.
  return { place, value, endsAtMs: endOf([value], 0)?.expiresAtMs ?? null, issuer, subject }
}

const cookiePlace = ({ name, domain, path }: PersonaCookieRecord): string =>
  JSON.stringify(['cookie', name, domain, path])

/** Reads the browser of ONE finished sign-in again, for as long as it is open. */
export class SignedInSession {
  readonly #from: SignedInBrowser
  /** The last reading. */
  #held: HeldSession
  /** What the answers since the last reading issued. */
  readonly #issued: OpenPageIssuedCookies
  /** The cookie or storage entry that held the token the page sends to an origin, by that origin. */
  readonly #keptAt = new Map<string, string>()
  /** The origins that a sign-in's one bearer is for, although the page did not send it there. */
  readonly #bearerIsFor: readonly string[]
  /** The sign-in left no cookie: its bearer is the session, whatever cookies the open page gets later. */
  readonly #bearerAlone: boolean

  constructor(from: SignedInBrowser, held: HeldSession) {
    this.#from = from
    const { bearers, cookies, exchanges } = held
    const { primary } = bearers
    this.#bearerAlone = cookies.length === 0
    this.#bearerIsFor =
      primary === null ? [] : originsOfBearer(primary, from.allowlist, exchanges, from.gateway)
    this.#issued = new OpenPageIssuedCookies(exchanges)
    // From here on the answers of the sign-in are not needed any more.
    this.#held = { ...held, exchanges: [] }
    this.#noteWhereKept(bearers.byOrigin, this.#places(cookies, held.stored.tokens))
  }

  /** The tokens of the session as it was read last. */
  tokens(): PlacedToken[] {
    const { bearers, cookies } = this.#held
    return [
      ...[...bearers.byOrigin].map(([origin, token]) => placed(`bearer ${origin}`, token)),
      ...cookies.map(cookie => placed(cookiePlace(cookie), cookie.value)),
    ]
  }

  /** The browser got an answer: it may renew a cookie of the session. */
  onResponse(response: SignInResponse): void {
    this.#issued.onResponse(response)
  }

  /** The browser as it is now; null when it did not show all that the sign-in could read, as while its page goes elsewhere. */
  async read(): Promise<SessionReading | null> {
    const { holdings, observer, targetOrigin } = this.#from
    const { settled, custodyManifest, cookies: prior, stored: before } = this.#held
    const mark = this.#issued.mark()
    const jar = await holdings.cookies()
    const stored = await holdings.storage()
    const lost = stored.unread.some(({ plane }) => !before.unread.some(had => had.plane === plane))
    if (lost) return null
    const cookies = attestIssuedSameSite(jar, await this.#issued.take(mark), prior)
    const sent = this.#newestSent(cookies, stored.tokens, observer.snapshot().wireBearers)
    const picked = selectLoginWireTruthBearers(targetOrigin, sent, stored.tokens)
    const { primary } = picked
    const byOrigin = new Map(picked.byOrigin)
    if (primary !== null && (this.#bearerAlone || cookies.length === 0))
      for (const origin of this.#bearerIsFor)
        if (!byOrigin.has(origin)) byOrigin.set(origin, primary)
    const bearers = withGatewayBearer(this.#from, { primary, byOrigin }, stored)
    const ends = endOf(
      [...bearers.byOrigin.values(), ...cookies.map(({ value }) => value)],
      Date.now(),
    )
    const { expRefresh: _over, ...manifest } = custodyManifest
    this.#held = {
      ...{ settled, stored, bearers, cookies, exchanges: [] },
      custodyManifest: {
        ...manifest,
        ...(ends === null
          ? {}
          : {
              expRefresh: {
                ...{ issuedAtMs: ends.issuedAtMs, expiresAtMs: ends.expiresAtMs },
                refreshAtMs: ends.refreshAtMs,
              },
            }),
      },
    }
    return { session: sessionHeld(this.#from, this.#held), tokens: this.tokens() }
  }

  #places(
    cookies: readonly PersonaCookieRecord[],
    tokens: readonly StorageTokenCandidate[],
  ): Map<string, string> {
    return new Map([
      ...tokens.map(
        ({ origin, keyPath, value }) => [JSON.stringify([origin, keyPath]), value] as const,
      ),
      ...cookies.map(cookie => [cookiePlace(cookie), cookie.value] as const),
    ])
  }

  #noteWhereKept(byOrigin: ReadonlyMap<string, string>, places: ReadonlyMap<string, string>): void {
    for (const [origin, token] of byOrigin)
      for (const [place, value] of places) if (value === token) this.#keptAt.set(origin, place)
  }

  /**
   * What the page sends to each origin now. A page renews its token before it sends one again: then the entry that held the
   * token it sent last holds a newer one, and that is what it would send.
   */
  #newestSent(
    cookies: readonly PersonaCookieRecord[],
    tokens: readonly StorageTokenCandidate[],
    wireBearers: ReadonlyMap<string, Readonly<Record<string, string>>>,
  ): Map<string, Record<string, string>> {
    const places = this.#places(cookies, tokens)
    const sent = new Map<string, string>()
    for (const [origin, headers] of wireBearers) {
      const token = bearerOf(headers['Authorization'])
      if (token !== null) sent.set(origin, token)
    }
    this.#noteWhereKept(sent, places)
    return new Map(
      [...sent].map(([origin, token]) => {
        const kept = places.get(this.#keptAt.get(origin) ?? '')
        const endsAt = (value: string) => endOf([value], 0)?.expiresAtMs ?? 0
        const newest = kept !== undefined && endsAt(kept) > endsAt(token) ? kept : token
        return [origin, { Authorization: `Bearer ${newest}` }] as const
      }),
    )
  }
}
