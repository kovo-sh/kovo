/**
 * C92 M1: frozen per-login session generations and the account-custody partition of the session-destructive shield.
 *
 * Generations: every upstream login of one isolated session key is its own FROZEN generation (`G0` = the key's first
 * login, `G1` = the re-login that replaced it after a re-mint, ...). A generation snapshots the credential values that
 * login minted, masked by PROVENANCE only: every value the login itself minted is the generation's own custody, never
 * selected by a header-name wordlist (a minted header is excluded only when the shared wire grammar says it can never
 * carry a credential, `isNonCredentialShapingHeader`). A generation is never mutated: a re-login mints the next one,
 * and the replaced login's values stay host custody the new generation cannot claim as its own.
 *
 * Account custody (whose credential a destructive request would rotate / tear down):
 *  - `shared_immutable`: a vault scan persona's account: its shared session AND every isolated login generation of it
 *    (every login shares the persona's password / factor / principal), or any hop carrying a host-custody value.
 *    Credential rotation, account teardown and principal-addressed revocation stay shielded for the whole run.
 *  - `isolated_generation`: the hop rides EXACTLY one cached round-isolated login generation of a scan persona (its
 *    effective headers are that login's own minted headers). It shares the persona's account, so it is shielded like
 *    `shared_immutable` (teardown / rotation blocked), but its single-session end may also carry a value proven by
 *    that login's own provenance (`RoundLoginProvenance`, `isolated-login-provenance.ts`), never a foreign one.
 *  - `unbound_declared`: admission saw no persona; it holds no host custody, so the exchange stage re-judges every hop.
 *  - `round_owned_rotatable`: granted ON THE WIRE only, per hop: the hop rides no persona and none of its carriers
 *    holds any host-custody credential value by exact value (`session-end-carrier-values.ts`), so whatever it
 *    authenticates was minted on the wire inside the round (never a scan persona's account): it may end, rotate and
 *    tear down freely (`broker.session_guard.round_owned_admitted`), unless its target names a shared persona's
 *    attested own principal id (`SharedPrincipalAddress` `addressed`: refused).
 */
import { credentialBareForms } from '../../core/http/auth-credentials.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { NamedSecret } from '../../redact.ts'
import type { RoundLoginProvenance } from './isolated-login-provenance.ts'

/** Account custody of one persona-shield decision (module doc). */
export type AccountCustody =
  | { readonly kind: 'shared_immutable' }
  | { readonly kind: 'unbound_declared' }
  | { readonly kind: 'round_owned_rotatable'; readonly sharedPrincipal: SharedPrincipalAddress }
  | { readonly kind: 'isolated_generation'; readonly login: RoundLoginProvenance }

/**
 * Whether a round-owned hop's target names a shared scan persona's differentially attested own principal id
 * (`PersonaSelfPrincipalLedger.sharedPrincipalAddressedBy`): `addressed` hops (`DELETE /users/<sharedId>/sessions`)
 * reach that persona's account without carrying its credential, so the shield refuses every destructive effect there.
 */
export type SharedPrincipalAddress =
  | { readonly kind: 'unaddressed' }
  | { readonly kind: 'addressed'; readonly handle: string }

export const UNADDRESSED_SHARED_PRINCIPAL: SharedPrincipalAddress = Object.freeze({
  kind: 'unaddressed',
})

export const SHARED_IMMUTABLE_ACCOUNT: AccountCustody = Object.freeze({ kind: 'shared_immutable' })
export const UNBOUND_DECLARED_ACCOUNT: AccountCustody = Object.freeze({ kind: 'unbound_declared' })

/** The on-wire `round_owned_rotatable` account of a hop holding no host custody (`unboundRequestAccountCustody`). */
export function roundOwnedRotatableAccount(
  sharedPrincipal: SharedPrincipalAddress,
): AccountCustody {
  return Object.freeze({ kind: 'round_owned_rotatable', sharedPrincipal })
}

/** Storage event of a destructive hop admitted because it rides a round-owned (wire-minted) account. */
export const ROUND_OWNED_ADMITTED_EVENT = 'broker.session_guard.round_owned_admitted'

/** Login ordinal of one isolated session key (`G0` first login, `G1` its first re-login, ...). */
export type SessionGenerationLabel = `G${number}`

/** One frozen login generation of an isolated persona session (module doc). */
export interface SessionGeneration {
  readonly label: SessionGenerationLabel
  readonly mintedAt: number
  /** Every credential value this login minted (redaction needles + own-session custody), provenance-masked. */
  readonly ownSecrets: readonly NamedSecret[]
  /**
   * Every other credential value this login's own response produced (refresh token, storage / intercepted tokens:
   * `MintedPersonaSession.scrubTokens`), first observed by THIS login: host custody of the run (a sibling round's
   * carrier holding one is foreign) and login provenance of this generation's own session end.
   */
  readonly loginObserved: readonly NamedSecret[]
}

/** Shortest minted header value / cookie value treated as a credential needle (shorter values over-match). */
const MIN_HEADER_SECRET_CHARS = 6
const MIN_COOKIE_SECRET_CHARS = 8

/**
 * Provenance-masked own credential values of minted session `headers`: every minted header value a credential can ride
 * (`isPrincipalCredentialHeader` with every minted header name host-attested), each bare form under any RFC 9110 auth
 * scheme, and every minted cookie pair value. Placeholders name the persona, the login generation and the carrier.
 */
export function sessionOwnSecrets(tag: string, headers: HeaderBag): NamedSecret[] {
  const out: NamedSecret[] = []
  const seen = new Set<string>()
  const push = (name: string, value: string, min: number): void => {
    const trimmed = value.trim()
    if (trimmed.length < min || seen.has(trimmed)) return
    seen.add(trimmed)
    out.push({ placeholder: `[redacted:${tag}:${name}]`, value: trimmed })
  }
  const minted = new Set(Object.keys(headers ?? {}).map(name => name.trim().toLowerCase()))
  for (const [rawName, value] of Object.entries(headers ?? {})) {
    const name = rawName.trim().toLowerCase()
    if (name === 'cookie') {
      for (const pair of value.split(';')) {
        const at = pair.indexOf('=')
        const cookie = at > 0 ? pair.slice(0, at).trim() : ''
        if (cookie) push(`cookie:${cookie}`, pair.slice(at + 1), MIN_COOKIE_SECRET_CHARS)
      }
    } else if (isPrincipalCredentialHeader(name, minted)) {
      push(name, value, MIN_HEADER_SECRET_CHARS)
      for (const bare of credentialBareForms(value))
        push(`${name}:bare`, bare, MIN_HEADER_SECRET_CHARS)
    }
  }
  return out
}

/**
 * Mint the frozen generation of one isolated login: `ordinal` is the key's login count before this login (0 = `G0`).
 * The isolated login replays a vault persona's login, so the hop it rides is `shared_immutable` (exchange stage).
 */
export function mintSessionGeneration(input: {
  readonly ordinal: number
  readonly personaHandle: string
  readonly mintedAt: number
  readonly headers: HeaderBag
  /** Values the login's own response produced beyond its minted headers (`[]` when the login reports none). */
  readonly loginObserved: readonly string[]
}): SessionGeneration {
  if (!Number.isSafeInteger(input.ordinal) || input.ordinal < 0)
    throw new RangeError(
      `session generation ordinal must be a non-negative integer: ${input.ordinal}`,
    )
  const label: SessionGenerationLabel = `G${input.ordinal}`
  const tag = `isolated:${input.personaHandle}:${label}`
  const ownSecrets = sessionOwnSecrets(tag, input.headers)
  const seen = new Set(ownSecrets.map(secret => secret.value))
  const loginObserved: NamedSecret[] = []
  for (const raw of input.loginObserved) {
    const value = raw.trim()
    if (value.length < MIN_HEADER_SECRET_CHARS || seen.has(value)) continue
    seen.add(value)
    loginObserved.push({ placeholder: `[redacted:${tag}:login]`, value })
  }
  const freeze = (secrets: readonly NamedSecret[]): readonly NamedSecret[] =>
    Object.freeze(secrets.map(secret => Object.freeze({ ...secret })))
  return Object.freeze({
    label,
    mintedAt: input.mintedAt,
    ownSecrets: freeze(ownSecrets),
    loginObserved: freeze(loginObserved),
  })
}
