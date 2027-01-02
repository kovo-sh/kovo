/**
 * Host custody of the JSON bearer a `kovo.jar({ bearer: '/access_token' })` login mints (`layer: verify`).
 *
 * The script names the one response leaf that holds its token; the host never scans for or guesses one. On each answered
 * jar hop the host reads that leaf, masks it as `[redacted:kovo.jar:<id>:bearer]` before the round records the
 * response, and holds it only when all of these are true:
 *  - the response is a whole `2xx` (never a `206` / `207` / `208`, and never a cut body);
 *  - the request that minted it did not already carry it (an echoed value is no credential);
 *  - no exchange sent before the mint landed carried it, on any request or response: a static key served by `/config.js`,
 *    a token a sibling jar was handed, or one that rode another request is not fresh. Only a sibling fork may have carried
 *    it, from its own mint on ({@link prefixBeforeMint}). A later exchange (a readback listing the token) says nothing;
 *  - none of the exchanges that would refuse it by carrying it had its response cut: the token may stand past the cut
 *    (a login the jar sends itself only, see below);
 *  - the run broker registers it for exactly this `(run, round, fork, origin)`, which refuses every vault value.
 *
 * A held bearer rides later hops of its own jar, on its own origin and its own copy of the target only, as
 * `Authorization: Bearer <token>`, or in the header and under the scheme the script names ({@link JarBearerHeaderSpec}). The recorded request
 * carries the label.
 *
 * `kovo.jar({ bearer, from })` reads the same leaf off a response the round already recorded instead
 * ({@link JarBearerCustody.adopt}), under the same rules but the one on cut responses: an unrelated earlier cut response (an
 * event stream the host stopped reading) does not refuse it. No jar transition is ever sealed from such a token, so
 * its freshness confirms nothing by itself; a readable earlier carrier still refuses it. Such a jar is bound to that one
 * mint: its later answers are masked and never replace the token.
 */
import { createHash } from 'node:crypto'
import {
  type RedeemedForkScope,
  type RedeemedTokenRegistration,
  redeemedForkScopeOf,
} from '../../boundary/transport/broker-redeemed-tokens.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import {
  isNonCredentialShapingHeader,
  RFC_CREDENTIAL_HEADERS,
} from '../../core/http/credential-headers.ts'
import { isHttpToken } from '../../core/http/field-syntax.ts'
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import { holdsPlaceholder } from '../../core/redact/redact-export.ts'
import { buildSecretEncodingVariants } from '../../core/redact/redact-variants.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { readPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { isWholeOkStatus } from '../../protocol/wire-outcome.ts'
import type { NamedSecret } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { forkDialWireOf } from './prove-fork-universe.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import { maskHopResponse, type HopResponseCarriers } from './prove-hop-vault-secrets.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  type DispatchUniverses,
  type OriginDispatchLedger,
  originDispatchLedgerOf,
} from './prove-origin-dispatch-ledger.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Why a token the jar's `bearer` leaf served is not held (closed; a subset of `AuthJarTransitionGapReason`). */
export type JarBearerGap =
  | 'mint_not_whole_2xx'
  | 'minted_bearer_unreadable'
  | 'minted_bearer_request_echo'
  | 'minted_bearer_not_fresh'
  | 'minted_bearer_prefix_unread'
  | 'minted_bearer_custody_refused'

/** Why the host may not hold a served token (closed): each counts on its own. */
export type BearerCustodyCause =
  /** The leaf holds a placeholder: the host already masked a secret of the run in it. */
  | 'leaf_masked'
  | 'leaf_length_out_of_bounds'
  /** No single value the jar's scheme can send. */
  | 'leaf_off_grammar'
  /** The transport owns no run broker. */
  | 'broker_unavailable'
  /** The run's retired-credential custody overflowed, so no value is provably fresh. */
  | 'custody_saturated'
  | 'registration_scope_invalid'
  /** The run's registered-token ceiling was reached. */
  | 'token_ceiling_reached'
  /** The value is a credential the run holds for a persona. */
  | 'run_credential'
  /** The value registered, but the broker binds no atom for it: a `key:secret` pair whose secret the run holds. */
  | 'bind_refused'

/** A token that is not held: why, and for a custody refusal which cause. */
export type JarBearerRefusal =
  | {
      readonly kind: 'refused'
      readonly reason: Exclude<JarBearerGap, 'minted_bearer_custody_refused'>
    }
  | {
      readonly kind: 'refused'
      readonly reason: 'minted_bearer_custody_refused'
      readonly cause: BearerCustodyCause
    }

const custodyRefusal = (cause: BearerCustodyCause): JarBearerRefusal => ({
  kind: 'refused',
  reason: 'minted_bearer_custody_refused',
  cause,
})

/** Why the broker bound no atom for a token it was just asked to register. */
function unboundCauseOf(registration: RedeemedTokenRegistration): BearerCustodyCause {
  switch (registration.kind) {
    case 'custody_saturated':
      return 'custody_saturated'
    case 'invalid_scope':
      return 'registration_scope_invalid'
    case 'registered':
      if (registration.clipped > 0) return 'token_ceiling_reached'
      return registration.refused > 0 ? 'run_credential' : 'bind_refused'
    default:
      return assertNever(registration)
  }
}

/** The request header a jar's token rides in. */
export interface JarBearerHeaderSpec {
  /** Its name; absent: `authorization`. */
  readonly header?: string
  /** The auth-scheme before the token; absent: `Bearer`; `null`: the header holds the token alone. */
  readonly scheme?: string | null
}

/** The {@link JarBearerHeaderSpec} a script declared; anything that is no credential header throws `fail(problem)`. */
export function jarBearerHeaderSpecOf(
  header: unknown,
  scheme: unknown,
  fail: (problem: string) => Error,
): JarBearerHeaderSpec {
  const name = typeof header === 'string' ? header.toLowerCase() : 'authorization'
  const carriesCredential =
    name === 'authorization' ||
    (isHttpToken(name) && !RFC_CREDENTIAL_HEADERS.has(name) && !isNonCredentialShapingHeader(name))
  if ((header !== undefined && typeof header !== 'string') || !carriesCredential)
    throw fail("header must name a request header that carries a credential ('x-api-key')")
  if (scheme === undefined) return { header: name }
  if (scheme !== null && (typeof scheme !== 'string' || !isHttpToken(scheme)))
    throw fail("scheme must be an auth-scheme such as 'Token', or null to send the token alone")
  if (scheme === null && name === 'authorization')
    throw fail('an Authorization header needs a scheme; scheme: null is for another header')
  return { header: name, scheme }
}

/** What one jar hop's `bearer` leaf settled as; a hop that served no token has no outcome. */
export type JarBearerOutcome =
  | { readonly kind: 'minted'; readonly valueHmac: WireBindingHmac }
  | JarBearerRefusal

/**
 * Where the bearer a jar rides was minted. `minted_bearer`: a `kovo.jar({ bearer, from })` token, by the recorded
 * exchange that minted it, or in a capsule the token its own probe minted (`prove-host-gap.ts`). `none`: any other account
 * (a login the jar itself sent is that jar's own sign-in).
 */
export type MintedBearerProvenance =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'minted_bearer'
      readonly mintExchangeId: string
      /** Who sent the minting request (`null`: an anonymous token exchange). */
      readonly mintActorPersona: string | null
      readonly tokenHmac: WireBindingHmac
      /**
       * The JWT payload without `sub`, `email`, `name` and `jti`; `null` for an opaque token, or one the capsule's own probe
       * minted. Unverified, so context only.
       */
      readonly sanitizedJwtClaims: Readonly<Record<string, unknown>> | null
    }

export const NO_MINTED_BEARER: MintedBearerProvenance = Object.freeze({ kind: 'none' })

/** The payload of a JWT without the claims naming its subject or itself (RFC 7519 §4.1, OpenID Connect Core §5.1). */
function nonIdentityClaimsOf(token: string): Readonly<Record<string, unknown>> | null {
  const payload = decodeJwtClaims(token)
  if (payload === null) return null
  const { sub: _sub, email: _email, name: _name, jti: _jti, ...claims } = payload
  return Object.freeze(claims)
}

/** The bearer a jar holds, and the one place it may ride. */
interface HeldBearer {
  readonly token: string
  readonly valueHmac: WireBindingHmac
  /** The atoms another request may have carried it as: {@link valueHmac}, `Bearer <token>`, and the token alone. */
  readonly atomHmacs: readonly WireBindingHmac[]
  readonly origin: string
  readonly forkScope: RedeemedForkScope
}

/** One answered hop's `bearer` leaf, read before the round masks and records the response. */
type LeafReading =
  | { readonly kind: 'none' }
  | { readonly kind: 'token'; readonly token: string }
  | JarBearerRefusal

const NO_LEAF: LeafReading = Object.freeze({ kind: 'none' })

/** Where a hop goes: its origin and the copy of the target it dials. */
interface HopPlace {
  readonly resolvedUrl: URL
  readonly dial: HopDial
}

/** One copy of one origin: where a token was minted. */
interface MintPlace {
  readonly origin: string
  readonly forkScope: RedeemedForkScope
}

const forkScopeOf = ({ resolvedUrl, dial }: HopPlace): RedeemedForkScope =>
  redeemedForkScopeOf(forkDialWireOf(dial).forkDial, requireCanonicalOrigin(resolvedUrl.origin))

export const sameCopy = (a: RedeemedForkScope, b: RedeemedForkScope): boolean =>
  a.kind === 'fork' ? b.kind === 'fork' && a.forkId === b.forkId : b.kind === 'canonical'

export const forms = (token: string): readonly string[] => [
  token,
  ...buildSecretEncodingVariants(token),
]

const requestTexts = (f: HostExchangeFact): readonly string[] => [
  f.url,
  ...Object.values(f.requestHeaders ?? {}),
  f.rawRequestBody ?? '',
]

const carriesAny = (texts: readonly string[], needles: readonly string[]): boolean =>
  texts.some(text => needles.some(needle => text.includes(needle)))

/** Whether the request of `f` carried the token: its text, or its credential atoms (`hmacs` empty: its text alone). */
const requestCarriesAs = (
  f: HostExchangeFact,
  needles: readonly string[],
  hmacs: readonly WireBindingHmac[],
): boolean =>
  carriesAny(requestTexts(f), needles) ||
  f.wireAuthCustody?.wireCredentialAtoms.some(a => hmacs.includes(a.valueHmac)) === true

/** {@link requestCarriesAs} for a token bound as one atom (`null`: its text alone). */
export const requestCarries = (
  f: HostExchangeFact,
  needles: readonly string[],
  hmac: WireBindingHmac | null,
): boolean => requestCarriesAs(f, needles, hmac === null ? [] : [hmac])

export const responseCarries = (f: HostExchangeFact, needles: readonly string[]): boolean =>
  carriesAny([...Object.values(f.responseHeaders), f.rawResponseBody ?? ''], needles)

/** Whether `f` carried the token on any plane. */
const factCarries = (
  f: HostExchangeFact,
  needles: readonly string[],
  hmacs: readonly WireBindingHmac[],
): boolean => requestCarriesAs(f, needles, hmacs) || responseCarries(f, needles)

const LIVE_TARGET: DispatchUniverses = Object.freeze({
  kind: 'only',
  ids: new Set([CANONICAL_UNIVERSE]),
})

/**
 * What the exchanges `prior`, all sent before the mint on `mintedOn` landed, say of its token: one `carried` it, one was
 * cut so it may have (`unread`), or it was `absent`. One that may have reached the mint's own copy or the live target
 * counts at once. Forks start from one state, so a sibling fork may mint the same token: there a state-changing request
 * that did not carry it must have been answered with it before any other carrier or cut exchange was sent, else the
 * fork may serve a standing key. No `hmacs` (the token is not registered yet) reads no credential atoms, so that
 * answer may miss a carrier but never invents one.
 */
function prefixBeforeMint(
  dispatches: OriginDispatchLedger,
  prior: readonly HostExchangeFact[],
  mintedOn: DispatchUniverses,
  needles: readonly string[],
  hmacs: readonly WireBindingHmac[],
): 'carried' | 'unread' | 'absent' {
  const carriers = prior.filter(f => factCarries(f, needles, hmacs))
  const mints = carriers.filter(
    f =>
      !isSafeMethod(f.method) &&
      isWholeOkStatus(f.status) &&
      f.status !== 206 &&
      responseCarries(f, needles) &&
      !requestCarriesAs(f, needles, hmacs),
  )
  const mayShowStandingKey = (f: HostExchangeFact): boolean => {
    if (dispatches.mayReach(f, mintedOn) || dispatches.mayReach(f, LIVE_TARGET)) return true
    // `f` is attested to one sibling fork: an uncovered one may reach any universe, so it counted above.
    if (mints.includes(f)) return false
    const fork = dispatches.universesOf([f])
    const sentAfter = dispatches.dispatchedAfterSeq(f)
    return !mints.some(m => dispatches.mayReach(m, fork) && m.seq <= sentAfter)
  }
  if (carriers.some(mayShowStandingKey)) return 'carried'
  const cut = prior.filter(f => carriesBrokerCutMark(f.responseHeaders))
  return cut.some(mayShowStandingKey) ? 'unread' : 'absent'
}

/** Visible ASCII alone (RFC 9110 §5.5 VCHAR), so the whole text can be sent as one field value. */
const isVisibleAscii = (text: string): boolean => [...text].every(c => c > ' ' && c < '\x7f')

/** The token68 of a credentials value under `scheme`; `null` for any other scheme or form. */
function token68Under(scheme: string, value: string): string | null {
  const credentials = parseAuthCredentials(value)
  return credentials?.scheme === scheme.toLowerCase() && 'token68' in credentials
    ? credentials.token68
    : null
}

/**
 * The token a leaf holds, or why the broker would never admit it. Under a scheme it is a token68, and some logins
 * serve the whole header value (`Bearer x`). With no scheme it is the whole leaf (`key:secret`), unless the host masked a
 * part of it.
 */
function sendableTokenOf(
  leaf: string,
  scheme: string | null,
): { readonly kind: 'token'; readonly token: string } | JarBearerRefusal {
  const bare = isVisibleAscii(leaf) && !holdsPlaceholder(leaf) ? leaf : null
  const token =
    scheme === null
      ? bare
      : (token68Under(scheme, leaf) ?? token68Under(scheme, `${scheme} ${leaf}`))
  const { minLeafChars, maxLeafChars } = EPHEMERAL_TOKEN_SCAN_BUDGETS
  if (token === null)
    return custodyRefusal(holdsPlaceholder(leaf) ? 'leaf_masked' : 'leaf_off_grammar')
  return token.length < minLeafChars || token.length > maxLeafChars
    ? custodyRefusal('leaf_length_out_of_bounds')
    : { kind: 'token', token }
}

/** Why `from` names no exchange that mints a token this jar may hold (closed). */
export type MintSourceGap =
  | 'from_not_round_response'
  | 'from_safe_method'
  | 'from_carried_vault_secret'
  | 'from_persona_signed_in_jar'
  | 'minted_bearer_universe_split'

/** A refusal of `kovo.jar({ bearer, from })` itself, before any token was read (`prove-auth-jar-mint-source.ts`). */
export interface MintSourceRefusal {
  readonly kind: 'refused'
  readonly reason: MintSourceGap
}

/** Live counters: a jar's token was held, or refused for `reason` (a custody refusal: for its cause). */
export function countBearerOutcome(
  core: Pick<ProveHostCore, 'onCounter'>,
  outcome: { readonly kind: 'minted' } | JarBearerRefusal | MintSourceRefusal,
): void {
  if (outcome.kind === 'minted') return core.onCounter?.('coding_prove.auth_jar.bearer_minted')
  const why =
    outcome.reason === 'minted_bearer_custody_refused'
      ? `${outcome.reason}.${outcome.cause}`
      : outcome.reason
  core.onCounter?.(`coding_prove.auth_jar.bearer_refused.${why}`)
}

/** One jar's minted-bearer custody (module doc). It is dropped with its jar at round end. */
export class JarBearerCustody {
  readonly credentialPath: readonly string[]
  /** The lowercased name of the header the token rides in. */
  readonly headerName: string
  readonly scheme: string | null
  readonly #label: string
  readonly #outcomes = new Map<string, JarBearerOutcome>()
  /** Every token the leaf served on this jar, masked out of each later response too. */
  readonly #masks: NamedSecret[] = []
  #held: HeldBearer | null = null
  #reading: LeafReading = NO_LEAF
  #provenance: MintedBearerProvenance = NO_MINTED_BEARER

  constructor(
    jarId: string,
    credentialPath: readonly string[],
    { header = 'authorization', scheme = 'Bearer' }: JarBearerHeaderSpec = {},
  ) {
    this.credentialPath = credentialPath
    this.headerName = header.toLowerCase()
    this.scheme = scheme
    this.#label = `[redacted:kovo.jar:${jarId}:bearer]`
  }

  /** A custody that holds nothing yet, for jar `jarId` reading and sending its token where this one does. */
  freshFor(jarId: string): JarBearerCustody {
    const { credentialPath, headerName: header, scheme } = this
    return new JarBearerCustody(jarId, credentialPath, { header, scheme })
  }

  /** What hop `exchangeId`'s leaf settled as (`undefined`: it served no token). */
  outcomeOf(exchangeId: string): JarBearerOutcome | undefined {
    return this.#outcomes.get(exchangeId)
  }

  /**
   * How the held bearer treats a hop to `place`: `ride` it, stay `home` (none held, or another origin), or `split`: the
   * hop dials another copy of the target than the one that minted it.
   */
  rideTo(place: HopPlace): 'ride' | 'home' | 'split' {
    const held = this.#held
    if (held === null || held.origin !== place.resolvedUrl.origin) return 'home'
    return sameCopy(held.forkScope, forkScopeOf(place)) ? 'ride' : 'split'
  }

  /** `headers` with the held bearer as sent (`wire`) or as recorded (`label`). */
  withBearer(headers: NonNullable<HeaderBag>, form: 'wire' | 'label'): NonNullable<HeaderBag> {
    const held = this.#held
    if (held === null) throw new TypeError('kovo.jar: a hop rides a bearer its jar does not hold')
    const own = Object.entries(headers).filter(([name]) => name.toLowerCase() !== this.headerName)
    return {
      ...Object.fromEntries(own),
      [this.headerName]: this.#valueOf(form === 'wire' ? held.token : this.#label),
    }
  }

  /** The header value that carries `token`. */
  #valueOf(token: string): string {
    return this.scheme === null ? token : `${this.scheme} ${token}`
  }

  /** The held bearer as the header a host replay of the jar's account sends (empty: none held). */
  heldHeaders(): ReadonlyMap<string, string> {
    const held = this.#held
    return new Map(held === null ? [] : [[this.headerName, this.#valueOf(held.token)]])
  }

  /**
   * Whether any of `others` (exchanges outside this jar) shows the held token, whenever it was sent: a value the target
   * also serves elsewhere is a shared key. `true` once the jar no longer holds the token bound as `valueHmac`.
   */
  isSeenOn(others: readonly HostExchangeFact[], valueHmac: WireBindingHmac): boolean {
    const held = this.#held
    if (held === null || held.valueHmac !== valueHmac) return true
    const needles = forms(held.token)
    return others.some(f => factCarries(f, needles, held.atomHmacs))
  }

  /** The mint a `from` jar is bound to (`none`: no {@link adopt} held a token). */
  get provenance(): MintedBearerProvenance {
    return this.#provenance
  }

  /** Whether `value` is the token this jar holds. */
  holds(value: string): boolean {
    return this.#held?.token === value
  }

  /** Read the leaf of one answered hop, and mask every token this jar was served out of its response. */
  readAnswer(status: number, res: HopResponseCarriers): HopResponseCarriers {
    const reading = this.#readLeaf(status, res)
    // A jar bound to one mint still masks what a later answer serves there, but never holds it.
    this.#reading = this.#provenance.kind === 'none' ? reading : NO_LEAF
    return this.masked(res)
  }

  /** `res` with every token this jar was served replaced by its label. */
  masked(res: HopResponseCarriers): HopResponseCarriers {
    return this.#masks.length === 0 ? res : maskHopResponse(this.#masks, res)
  }

  /** Hold the token the recorded exchange `mint` served at this jar's leaf, from the copy of the target it ran on. */
  adopt(
    core: ProveHostCore,
    session: string,
    mint: RecordedProveExchange,
    forkScope: RedeemedForkScope,
  ): JarBearerOutcome {
    const { exchangeId, origin, actorPersona } = mint
    const reading = this.#readLeaf(mint.status, {
      headers: mint.responseHeaders,
      body: mint.responseBody,
    })
    if (reading.kind === 'none') return { kind: 'refused', reason: 'minted_bearer_unreadable' }
    if (reading.kind === 'refused') return reading
    const { token } = reading
    const outcome = this.#hold(core, session, exchangeId, { origin, forkScope }, token, true)
    if (outcome.kind === 'minted')
      this.#provenance = Object.freeze({
        kind: 'minted_bearer',
        mintExchangeId: exchangeId,
        mintActorPersona: isUnauthenticatedPersonaId(actorPersona) ? null : actorPersona,
        tokenHmac: outcome.valueHmac,
        sanitizedJwtClaims: nonIdentityClaimsOf(token),
      })
    return outcome
  }

  #readLeaf(status: number, res: HopResponseCarriers): LeafReading {
    const wire = parseWireJsonText(res.body)
    if (wire.kind === 'invalid_or_truncated') {
      // A cut token response names no leaf; any other text (HTML, empty) simply is not JSON.
      return wire.reason === 'malformed' || !isWholeOkStatus(status)
        ? NO_LEAF
        : { kind: 'refused', reason: 'mint_not_whole_2xx' }
    }
    if (wire.kind === 'duplicate_key') {
      const served = [wire.firstWins, wire.lastWins].map(v => this.#tokenAt(v))
      for (const token of served) if (token !== null) this.#mask(token)
      return served.every(token => token === null)
        ? NO_LEAF
        : { kind: 'refused', reason: 'minted_bearer_unreadable' }
    }
    const leaf = this.#tokenAt(creditReading(wire)?.value)
    if (leaf === null) return NO_LEAF
    this.#mask(leaf)
    if (!isWholeOkStatus(status) || status === 206 || carriesBrokerCutMark(res.headers))
      return { kind: 'refused', reason: 'mint_not_whole_2xx' }
    return sendableTokenOf(leaf, this.scheme)
  }

  #tokenAt(json: unknown): string | null {
    const leaf = readPath(json, this.credentialPath)
    return leaf.found && typeof leaf.value === 'string' && leaf.value.trim() !== ''
      ? leaf.value.trim()
      : null
  }

  #mask(leaf: string): void {
    const value = (this.scheme === null ? null : token68Under(this.scheme, leaf)) ?? leaf
    // A shorter value is never held, and masking it would rewrite unrelated text.
    if (value.length < EPHEMERAL_TOKEN_SCAN_BUDGETS.minLeafChars) return
    if (!this.#masks.some(m => m.value === value))
      this.#masks.push({ placeholder: this.#label, value })
  }

  /** Settle the leaf {@link readAnswer} read, once the round recorded its hop as `exchangeId`. */
  settle(core: ProveHostCore, session: string, exchangeId: string, place: HopPlace): void {
    const reading = this.#reading
    this.#reading = NO_LEAF
    // The jar's own bearer served again (a login status read) is neither a new mint nor a refusal.
    if (reading.kind === 'none') return
    if (reading.kind === 'token' && reading.token === this.#held?.token) return
    const outcome: JarBearerOutcome =
      reading.kind === 'refused'
        ? reading
        : this.#hold(
            core,
            session,
            exchangeId,
            { origin: place.resolvedUrl.origin, forkScope: forkScopeOf(place) },
            reading.token,
            false,
          )
    this.#outcomes.set(exchangeId, outcome)
    countBearerOutcome(core, outcome)
  }

  /**
   * Hold `token`, or say why not. `allowUnreadPrefix`: whether an earlier cut response, which may have carried it, is
   * let pass. Every other doubt refuses, and a token refused on recorded text is never registered with the broker.
   */
  #hold(
    core: ProveHostCore,
    session: string,
    exchangeId: string,
    { origin, forkScope }: MintPlace,
    token: string,
    allowUnreadPrefix: boolean,
  ): JarBearerOutcome {
    type PrefixGap = Exclude<JarBearerGap, 'minted_bearer_custody_refused'>
    const refused = (reason: PrefixGap): JarBearerOutcome => ({ kind: 'refused', reason })
    const factLog = evidenceFactLog(core.evidence)
    const facts = factLog?.orderedExchanges() ?? []
    const mint = facts.find(f => f.exchangeId === exchangeId)
    if (!factLog || mint === undefined) return refused('minted_bearer_prefix_unread')
    const dispatches = originDispatchLedgerOf(factLog)
    const mintedOn = dispatches.universesOf([mint])
    // No dispatch attests which copy minted it, so no prefix of the run is known to be its own.
    if (mintedOn.kind === 'any') return refused('minted_bearer_prefix_unread')
    const needles = forms(token)
    if (carriesAny(requestTexts(mint), needles)) return refused('minted_bearer_request_echo')
    const port = core.wire.redeemedTokens
    if (port.kind === 'unavailable') return custodyRefusal('broker_unavailable')
    const prior = facts.filter(
      f => f.exchangeId !== exchangeId && dispatches.dispatchedAfterSeq(f) < mint.seq,
    )
    const prefixGapOf = (hmacs: readonly WireBindingHmac[]): PrefixGap | null => {
      const prefix = prefixBeforeMint(dispatches, prior, mintedOn, needles, hmacs)
      if (prefix === 'carried') return 'minted_bearer_not_fresh'
      return prefix === 'unread' && !allowUnreadPrefix ? 'minted_bearer_prefix_unread' : null
    }
    const textGap = prefixGapOf([])
    if (textGap !== null) return refused(textGap)
    const digest = createHash('sha256').update(token, 'utf8').digest('hex')
    const registration = port.register(session, origin, [digest], forkScope)
    const boundAs = (scheme: string | null): WireBindingHmac | null =>
      port.bindBearer(session, origin, token, forkScope, scheme)
    // `null` whenever the registration was refused: a vault value, a clipped digest or saturated custody.
    const valueHmac = boundAs(this.scheme)
    if (valueHmac === null) return custodyRefusal(unboundCauseOf(registration))
    // The bindings also find a request that carried the token only as a credential the host masked. An HMAC covers the
    // whole header value, so the token is looked for as a bearer and alone too, not only as this jar sends it.
    const atomHmacs = [valueHmac, boundAs('Bearer'), boundAs(null)].filter(h => h !== null)
    const atomGap = prefixGapOf(atomHmacs)
    if (atomGap !== null) return refused(atomGap)
    this.#held = { token, valueHmac, atomHmacs, origin, forkScope }
    return { kind: 'minted', valueHmac }
  }
}

/** A prepared hop's jar bearer custody: `none` on every hop but one of a `kovo.jar({ bearer })`. */
export type HopJarBearer =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'jar'
      readonly custody: JarBearerCustody
      /** Whether the held bearer rides this hop. */
      readonly rides: boolean
    }

export const NO_JAR_BEARER: HopJarBearer = Object.freeze({ kind: 'none' })

/** `headers` of a hop as sent (`wire`) or as recorded (`label`): its jar's bearer added when it rides. */
export const jarBearerHeaders = (
  bearer: HopJarBearer,
  headers: NonNullable<HeaderBag>,
  form: 'wire' | 'label',
): NonNullable<HeaderBag> =>
  bearer.kind === 'jar' && bearer.rides ? bearer.custody.withBearer(headers, form) : headers

/** The answered hop's response carriers with its jar's bearer read and masked. */
export const readJarBearerAnswer = (
  bearer: HopJarBearer,
  status: number,
  res: HopResponseCarriers,
): HopResponseCarriers => (bearer.kind === 'jar' ? bearer.custody.readAnswer(status, res) : res)
