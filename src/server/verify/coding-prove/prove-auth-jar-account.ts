/**
 * The account a `kovo.jar()` signed in as (`layer: verify`). A jar starts signed out, and its hops are recorded as
 * `anonymous`. A login response that sets a cookie proves nothing by itself: a failed login, a cart and a theme switch set
 * one too, and no cookie name tells them apart. The target's own answers do. The jar is signed in once one of its reads
 *  - is served whole (`2xx`) carrying a credential a response minted on this jar (a cookie, or the jar's JSON bearer), and
 *  - was answered `401` in this round, same request and same copy of the target, when sent without that credential.
 * That proving read is itself recorded as the account: it rode the same credentials as every later hop.
 *
 * A `kovo.jar({ bearer, from })` jar is signed in from the start: the host saw its token minted ({@link JarAccountCustody.adopt}).
 *
 * The host then registers a round persona of its own ({@link jarAccountPersonaOf}, no tenant or role) beside the
 * `user.loginAs` sign-ins, and the jar's later hops are recorded as it. Only the record changes: on the wire a jar hop
 * stays an anonymous-plane request on the jar's own session, so the broker's admission and vault guards still apply.
 *
 * Fails closed to `anonymous`:
 *  - a hop that did not present exactly credentials of the proving read, the minted ones included;
 *  - for good, once a response clears or replaces a credential of the proving read (a logout, a second login, a session
 *    that rolls on every response) or mints another bearer. The persona is tombstoned then: no host replay rides a jar
 *    that may hold someone else's session;
 *  - after a `401`, from the first request that is no replay of a read the account already sent. A `401` of the account's
 *    own credentials (the read after a logout the target enforces) is still the account's answer, and so are such replays.
 *    A session ends for good after that new request: it may sign somebody else in on the same session value. The account of
 *    a minted token ({@link JarAccountCustody.adopt}) is suspended before it is recorded: its persona is tombstoned until
 *    the jar proves the very same token again, as above;
 *  - for good, on a jar that ever sent a persona's vault value or factor code: that is the persona's account, no fresh one;
 *  - a credential any exchange outside this jar carried (a shared or static value names no one account).
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
import type { RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import { isWholeOkStatus } from '../../protocol/wire-outcome.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { assertNever } from '../../run-status.ts'
import { wireAtomsFingerprint } from './prove-auth-jar-atom-algebra.ts'
import {
  NO_MINTED_BEARER,
  type JarBearerHeaderSpec,
  type JarBearerOutcome,
  type MintedBearerProvenance,
} from './prove-auth-jar-bearer.ts'
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import { UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import { forkFreshStateOf, forkScopesOf } from './prove-fork-universe.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { attributeHostPersonaHop, factHostPersonaOf } from './prove-host-persona-attribution.ts'
import {
  reoccupiedIncarnationOf,
  slotAfterRelease,
  type HostPersonaIncarnation,
} from './prove-host-persona-sessions.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { ANONYMOUS_PERSONA, jarAccountPersonaOf } from './persona-aliases.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { attestedBare } from './prove-prior-run-custody.ts'
import { universeStampOf } from './prove-prior-run-grants.ts'
import type { RoundState } from './prove-round-state.ts'
import { carriesPersonaSecret, roundSecretCustodyOf } from './prove-secret-placeholders.ts'
import { headerOf } from './prove-wire-diff.ts'

// The id's grammar lives in the import leaf `persona-aliases.ts`: the sealed round facts read it, and the route registry
// this module loads is compiled from rows that import those facts.
export { isJarAccountPersona, jarAccountPersonaOf } from './persona-aliases.ts'

/** Live counters: a jar proved its account; a hop was recorded as it; the account ended before its round did. */
export const JAR_ACCOUNT_ATTESTED_COUNTER = 'coding_prove.auth_jar.account_attested'
export const JAR_ACCOUNT_HOP_COUNTER = 'coding_prove.auth_jar.account_hop'
export const JAR_ACCOUNT_ENDED_COUNTER = 'coding_prove.auth_jar.account_ended'
/** A `401` suspended the account; the jar proved it again. */
const JAR_ACCOUNT_SUSPENDED_COUNTER = 'coding_prove.auth_jar.account_suspended'
const JAR_ACCOUNT_RESUMED_COUNTER = 'coding_prove.auth_jar.account_resumed'

interface JarAccount {
  readonly persona: string
  readonly incarnation: HostPersonaIncarnation
  /** Every credential the proving read presented, by {@link atomKey}. */
  readonly presented: ReadonlySet<string>
  /** Those of them minted on this jar that the refused read lacked. */
  readonly proven: ReadonlySet<string>
  /** The cookie names among `presented`. */
  readonly cookies: ReadonlyMap<string, ReadonlySet<string>>
}

/** One sent hop of the jar, before the round records it. */
type JarSentHop = Pick<
  PreparedExchange,
  'method' | 'resolvedHref' | 'rawHeaders' | 'rawBody' | 'resolvedHeaders' | 'resolvedBody' | 'dial'
> &
  Pick<RecordedProveExchange, 'origin' | 'pathAndQuery'>

type JarStanding =
  | { readonly kind: 'signed_out' }
  /** `isRefused`: the target answered the account's own credentials `401`. */
  | { readonly kind: 'active'; readonly account: JarAccount; readonly isRefused: boolean }
  /** A minted token's account after a `401`: nothing is recorded as it until that token is proven again. */
  | { readonly kind: 'suspended'; readonly account: JarAccount }
  /** Never attested again: the jar held an account, or a persona's own secret. */
  | { readonly kind: 'closed' }

/** One answered hop of the jar. */
export interface JarAccountHop {
  readonly exchange: RecordedProveExchange
  /** Whether the request carried a persona's vault value or factor code. */
  readonly personaSecret: boolean
  /** What the jar's `bearer` leaf settled as on this hop. */
  readonly bearer: JarBearerOutcome | undefined
}

const SIGNED_OUT: JarStanding = Object.freeze({ kind: 'signed_out' })
const CLOSED: JarStanding = Object.freeze({ kind: 'closed' })

const atomKey = (a: WireCredentialAtom): string => `${a.carrier}\0${a.name}\0${a.valueHmac}`
const sameKeys = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  a.size === b.size && [...a].every(key => b.has(key))
const atomsOf = (fact: HostExchangeFact | undefined): readonly WireCredentialAtom[] | null =>
  fact?.wireAuthCustody?.wireCredentialAtoms ?? null

/** The script's own headers of a request, as one comparable text (the jar's bearer is host-added, so never in it). */
const scriptHeadersText = (headers: HeaderBag): string =>
  JSON.stringify(
    Object.entries(headers ?? {})
      .map(([name, value]) => [name.toLowerCase(), String(value)] as const)
      .filter(([name]) => !CREDENTIAL_HEADERS.has(name))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  )

type ReadRequest = Pick<
  RecordedProveExchange,
  'method' | 'origin' | 'pathAndQuery' | 'rawRequestBody' | 'rawRequestHeaders'
>

const readOf = (sent: JarSentHop): ReadRequest => ({
  ...sent,
  rawRequestBody: sent.rawBody,
  rawRequestHeaders: sent.rawHeaders,
})

/** Whether the host saw the account's token minted, so its value names one account for good. */
const isMintedToken = ({ incarnation }: JarAccount): boolean =>
  incarnation.mintedBearer.kind === 'minted_bearer'

/** Whether the hop's headers or body carry a persona's vault value or factor code, by the custody of the jar's round. */
export const hopCarriesPersonaSecret = (
  owner: RoundState,
  { resolvedHeaders, resolvedBody }: Pick<PreparedExchange, 'resolvedHeaders' | 'resolvedBody'>,
): boolean =>
  carriesPersonaSecret(roundSecretCustodyOf(owner), [
    ...Object.values(resolvedHeaders).map(String),
    resolvedBody ?? '',
  ])

const sameRead = (a: ReadRequest, b: ReadRequest): boolean =>
  a.method === b.method &&
  a.origin === b.origin &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.rawRequestBody ?? '') === (b.rawRequestBody ?? '') &&
  scriptHeadersText(a.rawRequestHeaders) === scriptHeadersText(b.rawRequestHeaders)

/**
 * Whether `log` shows the target needs its caller's credentials to answer the mint `mintExchangeId`: the same request,
 * sent to the same copy of the target with no credential at all, was answered `401`, and never anything else. No other
 * status counts, as for a jar's own account (module doc): a `403` may be about a missing anti-forgery cookie.
 */
export const mintRefusedAnonymouslyIn =
  (log: HostFactLog) =>
  (mintExchangeId: string): boolean => {
    const mint = log.getExchange(mintExchangeId)
    const copy = mint && copyOf(log, mint)
    if (mint === undefined || copy === null) return false
    const bare = log
      .orderedExchanges()
      .filter(
        f =>
          f.actor === null &&
          factHostPersonaOf(f) === null &&
          attestedBare(f.wireAuthCustody) &&
          sameRequest(f, mint) &&
          copyOf(log, f) === copy,
      )
    return bare.length > 0 && bare.every(f => f.status === 401)
  }

/** The one copy of the target `f` reached, or `null` when the host cannot tell. */
function copyOf(log: HostFactLog, f: HostExchangeFact): string | null {
  const { stateUniverse } = universeStampOf(log, f)
  switch (stateUniverse.kind) {
    case 'canonical':
      return 'canonical'
    case 'fork':
      return `fork:${stateUniverse.forkId}`
    case 'unattested':
      return null
    default:
      return assertNever(stateUniverse, 'SightingUniverse')
  }
}

const sameRequest = (a: HostExchangeFact, b: HostExchangeFact): boolean =>
  a.method === b.method &&
  a.origin === b.origin &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.rawRequestBody ?? '') === (b.rawRequestBody ?? '') &&
  a.requestHeaders !== null &&
  b.requestHeaders !== null &&
  scriptHeadersText(a.requestHeaders) === scriptHeadersText(b.requestHeaders)

/** One jar's account custody (module doc); {@link JarAccountCustody.close} releases it with its jar at round end. */
export class JarAccountCustody {
  readonly #core: ProveHostCore
  readonly #state: RoundState
  readonly #sessionKey: string
  /** The jar's bearer as a request header, once one is held. */
  readonly #bearerHeaders: () => ReadonlyMap<string, string>
  /** The lowercased name of the header that bearer rides in. */
  readonly #bearerHeaderName: string
  /** Every credential a response minted on this jar, by {@link atomKey}. */
  readonly #minted = new Set<string>()
  readonly #hopIds = new Set<string>()
  #standing: JarStanding = SIGNED_OUT

  constructor(
    core: ProveHostCore,
    state: RoundState,
    sessionKey: string,
    bearerHeaders: () => ReadonlyMap<string, string>,
    { header = 'authorization' }: Pick<JarBearerHeaderSpec, 'header'> = {},
  ) {
    this.#core = core
    this.#state = state
    this.#sessionKey = sessionKey
    this.#bearerHeaders = bearerHeaders
    this.#bearerHeaderName = header.toLowerCase()
  }

  /** Whom the jar's next hop is prepared as: its account, or `anonymous`. */
  persona(): string {
    return this.#live()?.persona ?? ANONYMOUS_PERSONA
  }

  /**
   * Whom the answered hop `res` is recorded as, by the credentials its request carried on the wire. The read that proves
   * the jar signed in signs it in here, so it is recorded as the account too. `on` is the round the hop is recorded on: a
   * cleanup hop, on a round of its own, proves nothing.
   */
  recordedAs(on: RoundState, sent: JarSentHop, res: RuntimeHttpResponse): string {
    const id = headerOf(res.headers ?? {}, EXCHANGE_ID_HEADER)
    const fact = id === undefined ? undefined : this.#factLog()?.getExchange(id)
    const atoms = atomsOf(fact)
    if (fact === undefined || atoms === null) return ANONYMOUS_PERSONA
    this.#suspendBefore(sent)
    if (on === this.#state) this.#proveBy(sent, fact, res.status)
    const account = this.#live()
    if (account === undefined) return ANONYMOUS_PERSONA
    const carried = new Set(atoms.map(atomKey))
    const isAccount =
      [...account.proven].every(key => carried.has(key)) &&
      [...carried].every(key => account.presented.has(key))
    if (!isAccount) return ANONYMOUS_PERSONA
    const { persona, incarnation } = account
    const request = { method: sent.method, url: sent.resolvedHref }
    if (!attributeHostPersonaHop(this.#core.evidence, request, res, { persona, incarnation }))
      return ANONYMOUS_PERSONA
    this.#core.onCounter?.(JAR_ACCOUNT_HOP_COUNTER)
    return persona
  }

  /** Sign the jar in, before its first hop, as the account of the token `origin` minted (`provenance`). */
  adopt(
    origin: string,
    provenance: Extract<MintedBearerProvenance, { readonly kind: 'minted_bearer' }>,
  ): void {
    const { tokenHmac: valueHmac } = provenance
    // Only the token's HMAC reaches this seam, so its shape is unread; the atom is compared by value, never sealed.
    const bearer: WireCredentialAtom = {
      ...{ carrier: 'header', name: this.#bearerHeaderName, valueHmac },
      jwsCustody: 'non_jws',
    }
    this.#minted.add(atomKey(bearer))
    const after = this.#factLog()?.orderedExchanges().at(-1)?.seq ?? 0
    this.#signIn(origin, [bearer], [bearer], provenance, after)
  }

  /** Read one recorded hop: what it minted, and whether the jar's account is suspended or ends with it. */
  settle({ exchange, personaSecret, bearer }: JarAccountHop): void {
    this.#hopIds.add(exchange.exchangeId)
    if (this.#standing.kind === 'closed') return
    if (personaSecret) return this.#end()
    const fact = this.#factLog()?.getExchange(exchange.exchangeId)
    const minted = this.#noteMints(fact, bearer)
    if (this.#standing.kind === 'suspended') {
      if (!minted.keeps(this.#standing.account)) this.#end()
      return
    }
    const account = this.#live()
    if (account === undefined || this.#standing.kind !== 'active') return
    if (!minted.keeps(account)) return this.#end()
    if (this.#standing.isRefused && !this.#isReplay(account, exchange, exchange.seq))
      return isMintedToken(account) ? this.#suspend(account) : this.#end()
    if (exchange.status === 401 && exchange.actorPersona === account.persona)
      this.#standing = { kind: 'active', account, isRefused: true }
  }

  /** Whether `read` repeats a read the account sent before `beforeSeq`. */
  #isReplay({ persona }: JarAccount, read: ReadRequest, beforeSeq: number): boolean {
    return (
      isReplaySafeReadMethod(read.method) &&
      this.#state.exchanges.some(
        e => e.seq < beforeSeq && e.actorPersona === persona && sameRead(e, read),
      )
    )
  }

  /** Suspend a refused token's account when the answered hop `sent` is a new request, so it is not recorded as it. */
  #suspendBefore(sent: JarSentHop): void {
    const account = this.#live()
    if (account === undefined || this.#standing.kind !== 'active') return
    if (!this.#standing.isRefused || !isMintedToken(account)) return
    if (!this.#isReplay(account, readOf(sent), Infinity)) this.#suspend(account)
  }

  /**
   * Sign the jar in when the answered hop `sent` is its proving read. A suspended account resumes on its own proven
   * credentials alone, and keeps the provenance of its mint.
   */
  #proveBy(sent: JarSentHop, fact: HostExchangeFact, status: number): void {
    if (this.#standing.kind === 'closed' || this.#live() !== undefined) return
    if (hopCarriesPersonaSecret(this.#state, sent)) return
    this.#hopIds.add(fact.exchangeId)
    const proof = this.#provenBy(sent, fact, status)
    if (proof === null) return
    const { presented, fresh } = proof
    const after = fact.seq - 1
    if (this.#standing.kind !== 'suspended')
      return this.#signIn(sent.origin, presented, fresh, NO_MINTED_BEARER, after)
    const { proven, incarnation } = this.#standing.account
    if (!sameKeys(proven, new Set(fresh.map(atomKey)))) return
    this.#signIn(sent.origin, presented, fresh, incarnation.mintedBearer, after)
    if (this.#live() !== undefined) this.#core.onCounter?.(JAR_ACCOUNT_RESUMED_COUNTER)
  }

  /** Round end, or a jar whose account ended: its persona becomes a tombstone, as an ended `user.loginAs` does. */
  close(): void {
    this.#end()
  }

  #factLog(): HostFactLog | undefined {
    return evidenceFactLog(this.#core.evidence)
  }

  /** The standing account, while its persona is registered (a race twin's re-run drops the sign-ins before it). */
  #live(): JarAccount | undefined {
    if (this.#standing.kind !== 'active') return undefined
    const { account } = this.#standing
    const slot = this.#core.hostPersonaSessions.get(account.persona)
    return slot?.kind === 'registered' && slot.incarnation === account.incarnation
      ? account
      : undefined
  }

  /** The credentials that make `sent` the jar's proving read (module doc), or `null`. */
  #provenBy(
    sent: JarSentHop,
    fact: HostExchangeFact,
    status: number,
  ): {
    readonly presented: readonly WireCredentialAtom[]
    readonly fresh: readonly WireCredentialAtom[]
  } | null {
    const presented = atomsOf(fact)
    if (presented === null || fact.wireAuthCustody?.hostPersonaBinding.kind !== 'unbound')
      return null
    if (!isWholeOkStatus(status) || !isReplaySafeReadMethod(sent.method)) return null
    const mintedHere = presented.filter(a => this.#minted.has(atomKey(a)))
    if (mintedHere.length === 0) return null
    const factLog = this.#factLog()
    const read = readOf(sent)
    const scopes = [
      ...this.#state.fork.scopes,
      ...forkScopesOf(fact.exchangeId, sent.dial, UNREAD_FORK_SESSION),
    ]
    for (const refused of this.#state.exchanges) {
      if (refused.status !== 401 || refused.actorPersona !== ANONYMOUS_PERSONA) continue
      if (!sameRead(refused, read)) continue
      if (forkFreshStateOf(scopes, [refused, fact]).kind === 'split') continue
      const without = atomsOf(factLog?.getExchange(refused.exchangeId))
      if (without === null) continue
      const had = new Set(without.map(atomKey))
      const fresh = mintedHere.filter(a => !had.has(atomKey(a)))
      if (fresh.length > 0 && !this.#carriedElsewhere(fresh)) return { presented, fresh }
    }
    return null
  }

  /** Whether an exchange outside this jar sent any of `atoms`, on any carrier. */
  #carriedElsewhere(atoms: readonly WireCredentialAtom[]): boolean {
    const values = new Set(atoms.map(a => a.valueHmac))
    return (this.#factLog()?.orderedExchanges() ?? []).some(
      f =>
        !this.#hopIds.has(f.exchangeId) &&
        f.wireAuthCustody?.wireCredentialAtoms.some(a => values.has(a.valueHmac)) === true,
    )
  }

  /** Note what `fact`'s response minted, and answer whether an account's credentials all still stand after it. */
  #noteMints(
    fact: HostExchangeFact | undefined,
    bearer: JarBearerOutcome | undefined,
  ): { readonly keeps: (account: JarAccount) => boolean } {
    const transitions = fact?.wireAuthCustody?.setCookieTransitions
    for (const t of transitions ?? [])
      if (t.kind === 'minted')
        this.#minted.add(atomKey({ carrier: 'cookie', name: t.name, valueHmac: t.valueHmac }))
    if (bearer?.kind === 'minted')
      this.#minted.add(
        atomKey({
          ...{ carrier: 'header', name: this.#bearerHeaderName, valueHmac: bearer.valueHmac },
        }),
      )
    return {
      keeps: ({ cookies }) =>
        bearer === undefined &&
        transitions !== undefined &&
        fact?.responseSetCookieHeaderTruncated !== true &&
        transitions.every(t => {
          const held = cookies.get(t.name)
          return held === undefined || (t.kind === 'minted' && held.has(t.valueHmac))
        }),
    }
  }

  /** `creationSeq`: the last fact before the account's first hop. */
  #signIn(
    headerOrigin: string,
    presented: readonly WireCredentialAtom[],
    fresh: readonly WireCredentialAtom[],
    mintedBearer: MintedBearerProvenance,
    creationSeq: number,
  ): void {
    const { hostPersonaSessions: sessions, personaMap } = this.#core
    const persona = jarAccountPersonaOf(this.#sessionKey)
    // Fail closed: a registry closed to host personas, or an id already taken, attests no account.
    if (!(personaMap instanceof Map) || personaMap.has(persona)) return
    const registry: Map<string, CodingProvePersonaInfo> = personaMap
    const fingerprint = wireAtomsFingerprint(presented)
    const incarnation: HostPersonaIncarnation = Object.freeze({
      tenant: null,
      role: null,
      fingerprint,
      creationSeq,
      previous: reoccupiedIncarnationOf(sessions, persona),
      mintedBearer,
    })
    const headers = this.#bearerHeaders()
    registry.set(persona, {
      ...{ id: persona, tenant: null, role: null, authenticated: true, label: null },
      ...{ credentialFingerprint: fingerprint, routingHeaders: {} },
    })
    // A host replay as this persona rides the jar itself, as an external `user.loginAs` persona rides its flow jar.
    sessions.set(persona, {
      ...{ kind: 'registered', incarnation, rides: { kind: 'anonymous_jar' } },
      ...{ jarKey: this.#sessionKey, headerOrigin, headers, owner: this.#state },
      secrets: new Set([...headers.values()].flatMap(v => [v, v.split(' ').at(-1) ?? v])),
    })
    const cookies = new Map<string, Set<string>>()
    for (const a of presented) {
      if (a.carrier !== 'cookie') continue
      const held = cookies.get(a.name)
      if (held === undefined) cookies.set(a.name, new Set([a.valueHmac]))
      else held.add(a.valueHmac)
    }
    const keys = (atoms: readonly WireCredentialAtom[]) => new Set(atoms.map(atomKey))
    this.#standing = {
      kind: 'active',
      isRefused: false,
      account: {
        ...{ persona, incarnation, cookies },
        ...{ presented: keys(presented), proven: keys(fresh) },
      },
    }
    this.#core.onCounter?.(JAR_ACCOUNT_ATTESTED_COUNTER)
  }

  #end(): void {
    const account = this.#live()
    this.#standing = CLOSED
    if (account === undefined) return
    this.#release(account)
    this.#core.onCounter?.(JAR_ACCOUNT_ENDED_COUNTER)
  }

  /** A `401` speaks of this moment alone (a lapsed or rotated token), so what was proven is kept for a new proof. */
  #suspend(account: JarAccount): void {
    this.#release(account)
    this.#standing = { kind: 'suspended', account }
    this.#core.onCounter?.(JAR_ACCOUNT_SUSPENDED_COUNTER)
  }

  /** Nothing is sent or recorded as the account's persona from here on. */
  #release(account: JarAccount): void {
    const { hostPersonaSessions: sessions, personaMap } = this.#core
    const slot = sessions.get(account.persona)
    const after = slot && slotAfterRelease(slot)
    if (after === undefined) sessions.delete(account.persona)
    else sessions.set(account.persona, after)
    if (personaMap instanceof Map) personaMap.delete(account.persona)
  }
}

/** Who a prepared hop travels and is recorded as: its own persona, or a jar's (`anonymous` on the wire, always). */
export type HopRide =
  | { readonly kind: 'persona' }
  | { readonly kind: 'jar'; readonly account: JarAccountCustody }

export const PERSONA_RIDE: HopRide = Object.freeze({ kind: 'persona' })
