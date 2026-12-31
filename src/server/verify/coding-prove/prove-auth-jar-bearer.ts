/**
 * Host custody of the JSON bearer a `kovo.jar({ bearer: '/access_token' })` login mints (`layer: verify`).
 *
 * The script names the one response leaf that holds its token; the host never scans for or guesses one. On each answered
 * jar hop the host reads that leaf, masks it as `[redacted:kovo.jar:<id>:bearer]` before the round records the
 * response, and holds it only when all of these are true:
 *  - the response is a whole `2xx` (never a `206` / `207` / `208`, and never a cut body);
 *  - the request that minted it did not already carry it (an echoed value is no credential);
 *  - no other exchange of the run carried it, on any request or response: a static key served by `/config.js`, a token
 *    a sibling jar was handed, or one that rode another request is not fresh. A cut response cannot show that the token
 *    was absent, so it refuses too;
 *  - the run broker registers it for exactly this `(run, round, fork, origin)`, which refuses every vault value.
 *
 * A held bearer rides later hops of its own jar, on its own origin and its own copy of the target only, as
 * `Authorization: Bearer <token>`. The recorded request carries the label.
 */
import { createHash } from 'node:crypto'
import {
  type RedeemedForkScope,
  redeemedForkScopeOf,
} from '../../boundary/transport/broker-redeemed-tokens.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import { buildSecretEncodingVariants } from '../../core/redact/redact-variants.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { readPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { isWholeOkStatus } from '../../protocol/wire-outcome.ts'
import type { NamedSecret } from '../../redact.ts'
import { forkDialWireOf } from './prove-fork-universe.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import { maskHopResponse, type HopResponseCarriers } from './prove-hop-vault-secrets.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'

/** Why a token the jar's `bearer` leaf served is not held (closed; a subset of `AuthJarTransitionGapReason`). */
export type JarBearerGap =
  | 'mint_not_whole_2xx'
  | 'minted_bearer_unreadable'
  | 'minted_bearer_request_echo'
  | 'minted_bearer_not_fresh'
  | 'minted_bearer_prefix_unread'
  | 'minted_bearer_custody_refused'

/** What one jar hop's `bearer` leaf settled as; a hop that served no token has no outcome. */
export type JarBearerOutcome =
  | { readonly kind: 'minted'; readonly valueHmac: WireBindingHmac }
  | { readonly kind: 'refused'; readonly reason: JarBearerGap }

/** The bearer a jar holds, and the one place it may ride. */
interface HeldBearer {
  readonly token: string
  readonly valueHmac: WireBindingHmac
  readonly origin: string
  readonly forkScope: RedeemedForkScope
}

/** One answered hop's `bearer` leaf, read before the round masks and records the response. */
type LeafReading =
  | { readonly kind: 'none' }
  | { readonly kind: 'token'; readonly token: string }
  | { readonly kind: 'refused'; readonly reason: JarBearerGap }

const NO_LEAF: LeafReading = Object.freeze({ kind: 'none' })

/** Where a hop goes: its origin and the copy of the target it dials. */
interface HopPlace {
  readonly resolvedUrl: URL
  readonly dial: HopDial
}

const forkScopeOf = ({ resolvedUrl, dial }: HopPlace): RedeemedForkScope =>
  redeemedForkScopeOf(forkDialWireOf(dial).forkDial, requireCanonicalOrigin(resolvedUrl.origin))

const sameCopy = (a: RedeemedForkScope, b: RedeemedForkScope): boolean =>
  a.kind === 'fork' ? b.kind === 'fork' && a.forkId === b.forkId : b.kind === 'canonical'

const forms = (token: string): readonly string[] => [token, ...buildSecretEncodingVariants(token)]

const requestTexts = (f: HostExchangeFact): readonly string[] => [
  f.url,
  ...Object.values(f.requestHeaders ?? {}),
  f.rawRequestBody ?? '',
]

const carriesAny = (texts: readonly string[], needles: readonly string[]): boolean =>
  texts.some(text => needles.some(needle => text.includes(needle)))

/** Whether `f` carried the token on any plane: its text, or the credential atoms of its request. */
const factCarries = (
  f: HostExchangeFact,
  needles: readonly string[],
  hmac: WireBindingHmac,
): boolean =>
  carriesAny(
    [...requestTexts(f), ...Object.values(f.responseHeaders), f.rawResponseBody ?? ''],
    needles,
  ) || f.wireAuthCustody?.wireCredentialAtoms.some(a => a.valueHmac === hmac) === true

/**
 * The token68 a leaf holds, or `null` when the broker would never admit it as a bearer. Some logins serve the whole
 * header value (`Bearer x`): the credential is its token68.
 */
function sendableTokenOf(leaf: string): string | null {
  const token = bearerToken68(leaf) ?? bearerToken68(`Bearer ${leaf}`)
  const { minLeafChars, maxLeafChars } = EPHEMERAL_TOKEN_SCAN_BUDGETS
  return token === null || token.length < minLeafChars || token.length > maxLeafChars ? null : token
}

/** One jar's minted-bearer custody (module doc). It is dropped with its jar at round end. */
export class JarBearerCustody {
  readonly credentialPath: readonly string[]
  readonly #label: string
  readonly #outcomes = new Map<string, JarBearerOutcome>()
  /** Every token the leaf served on this jar, masked out of each later response too. */
  readonly #masks: NamedSecret[] = []
  #held: HeldBearer | null = null
  #reading: LeafReading = NO_LEAF

  constructor(jarId: string, credentialPath: readonly string[]) {
    this.credentialPath = credentialPath
    this.#label = `[redacted:kovo.jar:${jarId}:bearer]`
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
    return {
      ...headers,
      authorization: `Bearer ${form === 'wire' ? held.token : this.#label}`,
    }
  }

  /** The held bearer as the header a host replay of the jar's account sends (empty: none held). */
  heldHeaders(): ReadonlyMap<string, string> {
    const held = this.#held
    return new Map(held === null ? [] : [['authorization', `Bearer ${held.token}`]])
  }

  /**
   * Whether any of `others` (exchanges outside this jar) shows the held token, whenever it was sent: a value the target
   * also serves elsewhere is a shared key. `true` once the jar no longer holds the token bound as `valueHmac`.
   */
  isSeenOn(others: readonly HostExchangeFact[], valueHmac: WireBindingHmac): boolean {
    const held = this.#held
    if (held === null || held.valueHmac !== valueHmac) return true
    const needles = forms(held.token)
    return others.some(f => factCarries(f, needles, valueHmac))
  }

  /** Read the leaf of one answered hop, and mask every token this jar was served out of its response. */
  readAnswer(status: number, res: HopResponseCarriers): HopResponseCarriers {
    this.#reading = this.#readLeaf(status, res)
    return this.#masks.length === 0 ? res : maskHopResponse(this.#masks, res)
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
    const token = sendableTokenOf(leaf)
    return token === null
      ? { kind: 'refused', reason: 'minted_bearer_custody_refused' }
      : { kind: 'token', token }
  }

  #tokenAt(json: unknown): string | null {
    const leaf = readPath(json, this.credentialPath)
    return leaf.found && typeof leaf.value === 'string' && leaf.value.trim() !== ''
      ? leaf.value.trim()
      : null
  }

  #mask(leaf: string): void {
    const value = bearerToken68(leaf) ?? leaf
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
        ? { kind: 'refused', reason: reading.reason }
        : this.#hold(core, session, exchangeId, place, reading.token)
    this.#outcomes.set(exchangeId, outcome)
    core.onCounter?.(
      outcome.kind === 'minted'
        ? 'coding_prove.auth_jar.bearer_minted'
        : `coding_prove.auth_jar.bearer_refused.${outcome.reason}`,
    )
  }

  #hold(
    core: ProveHostCore,
    session: string,
    exchangeId: string,
    place: HopPlace,
    token: string,
  ): JarBearerOutcome {
    const refused = (reason: JarBearerGap): JarBearerOutcome => ({ kind: 'refused', reason })
    const facts = evidenceFactLog(core.evidence)?.orderedExchanges() ?? []
    const mint = facts.find(f => f.exchangeId === exchangeId)
    if (mint === undefined) return refused('minted_bearer_prefix_unread')
    const needles = forms(token)
    if (carriesAny(requestTexts(mint), needles)) return refused('minted_bearer_request_echo')
    const port = core.wire.redeemedTokens
    if (port.kind === 'unavailable') return refused('minted_bearer_custody_refused')
    const { origin } = place.resolvedUrl
    const forkScope = forkScopeOf(place)
    const digest = createHash('sha256').update(token, 'utf8').digest('hex')
    port.register(session, origin, [digest], forkScope)
    // `null` whenever the registration was refused: a vault value, a clipped digest or saturated custody.
    const valueHmac = port.bindBearer(session, origin, token, forkScope)
    if (valueHmac === null) return refused('minted_bearer_custody_refused')
    const others = facts.filter(f => f.exchangeId !== exchangeId)
    if (others.some(f => factCarries(f, needles, valueHmac)))
      return refused('minted_bearer_not_fresh')
    if (others.some(f => carriesBrokerCutMark(f.responseHeaders)))
      return refused('minted_bearer_prefix_unread')
    this.#held = { token, valueHmac, origin, forkScope }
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
