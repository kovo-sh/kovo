/**
 * C92 M1: frozen per-login session generations (redaction + host custody of every isolated login).
 *
 * Generations: every upstream login of one isolated session key is its own FROZEN generation (`G0` = the key's first
 * login, `G1` = the re-login that replaced it after a re-mint, ...). A generation snapshots the credential values that
 * login minted, masked by PROVENANCE only: every value the login itself minted is the generation's own custody, never
 * selected by a header-name wordlist (a minted header is excluded only when the shared wire grammar says it can never
 * carry a credential, `isNonCredentialShapingHeader`). A generation is never mutated: a re-login mints the next one,
 * and the replaced login's values stay host custody the new generation cannot claim as its own.
 *
 * Shared principal address: whether a hop's target names a shared scan persona's differentially attested own principal
 * id (`SharedPrincipalAddress`), read by the lane-isolation shield (`persona-round-lease.ts`).
 */
import { credentialBareForms } from '../../core/http/auth-credentials.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { NamedSecret } from '../../redact.ts'

/**
 * Whether a hop's target names a persona's differentially attested own principal id
 * (`PersonaSelfPrincipalLedger.sharedPrincipalAddressedBy`): an `addressed` hop (`PATCH /users/<id>`) reaches that
 * persona's account whatever credential it carries.
 */
export type SharedPrincipalAddress =
  | { readonly kind: 'unaddressed' }
  | { readonly kind: 'addressed'; readonly handle: string }

export const UNADDRESSED_SHARED_PRINCIPAL: SharedPrincipalAddress = Object.freeze({
  kind: 'unaddressed',
})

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
   * carrier holding one is foreign).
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
