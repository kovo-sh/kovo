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
 *
 * Session-end tripwire (`SessionEndTripwire`): the first persona response whose wire attests a session end
 * (`core/http/session-end-wire.ts`: an auth-cookie deletion or a `Clear-Site-Data` cookie clear) the caller did not
 * declare kills the jar generation it rode. Until a re-login heals it, every exchange of that persona session rode a dead
 * jar (`dead_jar`: never control evidence, it re-auths and retries); after the heal, an exchange sent before it is
 * `superseded_jar` and kills nothing. The response's route joins the run's wire-attested session-end routes (never a
 * login route, never an expired / refused answer's), which the read-only privileged guard refuses: no path vocabulary
 * decides it. Jars are keyed per upstream login (`personaLoginKey`).
 */
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import { sameSessionRoute } from '../../core/http/session-end-wire.ts'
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

/**
 * Key of ONE upstream login of a persona session. An isolated session logs in per origin (`IsolatedSessionCache`), so
 * its key carries that `isolatedOrigin`: a re-mint, jar death or heal of origin A never touches origin B's login. The
 * shared session (`null`) is one login on every origin. The run-scoped `personaKey` prefix is kept for run disposal.
 */
export function personaLoginKey(personaKey: string, isolatedOrigin: string | null): string {
  return isolatedOrigin === null ? personaKey : `${personaKey}\0${isolatedOrigin}`
}

/** Jar-generation liveness of one persona session after a wire-attested session end. */
type JarGenerationLiveness =
  | { readonly kind: 'dead'; readonly since: number }
  | { readonly kind: 'healed'; readonly healedAt: number }

/** How {@link SessionEndTripwire.classify} reads one persona exchange (module doc). */
export type JarGenerationStanding =
  | { readonly kind: 'live' }
  | { readonly kind: 'dead_jar' }
  | { readonly kind: 'superseded_jar' }

/** One persona exchange through the tripwire: its jar generation's verdict, or `tripped` when its response ended it. */
export type SessionEndObservation = JarGenerationStanding | { readonly kind: 'tripped' }

export const SESSION_END_TRIPPED: SessionEndObservation = Object.freeze({ kind: 'tripped' })

const LIVE_JAR: JarGenerationStanding = Object.freeze({ kind: 'live' })
const DEAD_JAR: JarGenerationStanding = Object.freeze({ kind: 'dead_jar' })
export const SUPERSEDED_JAR: JarGenerationStanding = Object.freeze({ kind: 'superseded_jar' })

interface RunSessionEnds {
  readonly routes: AuthCustodyRoute[]
  /** `personaLoginKey` -> liveness of the jar generation a session end killed. */
  readonly jars: Map<string, JarGenerationLiveness>
}

/** Run-scoped session-end tripwire of the broker (module doc); `disposeRun` drops a run's state. */
export class SessionEndTripwire {
  private readonly runs = new Map<string, RunSessionEnds>()

  private run(runKey: string): RunSessionEnds {
    let run = this.runs.get(runKey)
    if (!run) this.runs.set(runKey, (run = { routes: [], jars: new Map() }))
    return run
  }

  /** A persona exchange's response attested a session end at `at`: the jar generation of `loginKey` is dead. */
  trip(runKey: string, loginKey: string, at: number): void {
    this.run(runKey).jars.set(loginKey, { kind: 'dead', since: at })
  }

  /**
   * `route` ended a live session: it joins the run's session-end routes unless it is one of `loginRoutes` (a sign-in
   * page clearing a cookie is login).
   */
  recordRoute(
    runKey: string,
    route: AuthCustodyRoute,
    loginRoutes: readonly AuthCustodyRoute[],
  ): void {
    const run = this.run(runKey)
    const known = [...run.routes, ...loginRoutes].some(other => sameSessionRoute(other, route))
    if (!known) run.routes.push(Object.freeze({ ...route }))
  }

  /** The jar generation a persona exchange sent at `startedAt` rode. */
  classify(runKey: string, loginKey: string, startedAt: number): JarGenerationStanding {
    const jar = this.runs.get(runKey)?.jars.get(loginKey)
    if (jar === undefined) return LIVE_JAR
    if (jar.kind === 'dead') return DEAD_JAR
    return startedAt < jar.healedAt ? SUPERSEDED_JAR : LIVE_JAR
  }

  /** When the persona session's jar generation died (`null` = not dead: never tripped, or healed). */
  deadSince(runKey: string, loginKey: string): number | null {
    const jar = this.runs.get(runKey)?.jars.get(loginKey)
    return jar?.kind === 'dead' ? jar.since : null
  }

  /** A re-login minted the persona session's next generation at `healedAt`: a dead generation is healed. */
  heal(runKey: string, loginKey: string, healedAt: number): void {
    const jars = this.runs.get(runKey)?.jars
    if (jars?.get(loginKey)?.kind === 'dead') jars.set(loginKey, { kind: 'healed', healedAt })
  }

  /** The run's session-end routes the tripwire recorded (first-seen order). */
  routes(runKey: string): readonly AuthCustodyRoute[] {
    return this.runs.get(runKey)?.routes ?? []
  }

  disposeRun(runKey: string): void {
    this.runs.delete(runKey)
  }
}
