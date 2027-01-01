/**
 * Host-attested lineage of renewed (rolling / sliding) persona session cookies, one ledger per run.
 *
 * A server that re-issues the session cookie on every response moves a persona off its vault value after one request.
 * A value counts as that persona's own renewed session cookie only when the server minted it on a `2xx` answer outside
 * any redirect, in the exact slot (name, `Path`, `Domain`) of the vault cookie it replaces, on a request that already
 * carried the persona's attested value of that slot (the vault value or an earlier renewal), in the same session jar and
 * at the same origin. A cookie at another scope is a second cookie beside the vault's, so it never joins the lineage.
 *
 * A session that ends ends the lineage of its vault values for the rest of the run: a cleared cookie the persona ever
 * held, a `401` / `407` (unless the account's check page served that session after it; a `401` that replaced the cookie is
 * below), an unreadable `Set-Cookie` line, or a session cookie re-issued on a redirect or an error (either may hand a signed-out caller a fresh visitor
 * cookie). Clearing a name the persona never held (a spare chunk of a chunked session) changes nothing. A write that
 * succeeded may itself have been the sign-out, so it ends the lineage too, re-issued cookie or not, unless the host can
 * tell it was not one: its body carried a value the host minted for this round to store ({@link PersonaRequest}), or it
 * answered `201`. {@link sessionEffectOf} is the one place that decides.
 * Only a new vault credential starts another lineage.
 *
 * A safe read refused with a `403` / `404` may renew the session or hand out a visitor cookie, and the wire looks the
 * same. Its cookie is held apart ({@link UnprovenRenewal}): neither attested nor ended, and every earlier renewal of that
 * jar is dropped. The broker then asks the app who the cookie is (`broker-renewal-proof.ts`) and either proves it
 * ({@link RenewedCookieLedger.prove}) or ends the lineage ({@link RenewedCookieLedger.refute}). A safe read refused with a
 * `401` that hands out a new value is held apart the same way. Unless the check page served the session after it, it also
 * puts the vault value in doubt: until an identity read proves a cookie of that session, nothing that value renews is
 * attested in any jar of the persona. A jar the host clones from
 * another one of the same persona starts with the renewals attested there ({@link RenewedCookieLedger.inheritCloned}); no
 * other jar shares them. A value ever seen on a
 * request of another persona, of no persona, or from outside host custody is never attested, whichever came first.
 *
 * The host's identity baseline (`broker-identity-baseline.ts`) also asks each persona the pages other personas are checked
 * on, and its jar takes no cookie from a refusal. So a refusal there ends no lineage, except on the persona's own check
 * page, and the cookies it handed out are neither held nor proven. A clear still ends the session on any page.
 *
 * Vault cookies that never change may ride beside renewed ones. Which of them the app signs the persona in by is
 * asked once per persona and set of vault values ({@link RenewedCookieLedger.settleCompanion}): the steady ones alone, all
 * but one of several renewed ones, then the renewed ones alone. An answer there that does not name the persona changes nothing here: the request left out cookies
 * the session may need, and the jar takes nothing of it.
 * Values are run-scoped broker HMACs; nothing here reads a cookie value or a cookie name's meaning.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { cookieSlotDomain } from '../../core/http/cookie-scope.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import type {
  NecessityProof,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'
import type { CookieSlotScope } from './broker-hop-cookies.ts'

/** The persona session jar one hop rode, as the broker's own hop state names it. */
export interface PersonaStoreHop {
  readonly personaHandle: string
  /** The jar's broker key (run, persona and session scoped). */
  readonly jarId: string
  readonly origin: string
  /** The persona vault's own cookies for this hop, by name (HMACs), superseded ones included. */
  readonly vaultCookies: ReadonlyMap<string, WireBindingHmac>
  /** Scope of each vault cookie whose scope custody knows; a flat credential names none and serves `Path=/`. */
  readonly vaultCookieScopes: ReadonlyMap<string, CookieSlotScope>
  /** Cookie names whose value the hop's jar supplied. */
  readonly jarCookieNames: ReadonlySet<string>
  /** Every cookie name the persona's vault or this jar held when the hop was sent, whatever its path. */
  readonly heldCookieNames: ReadonlySet<string>
  /** The host changed, withheld or added a credential: the hop neither carries nor extends a lineage. */
  readonly altered: boolean
}

/** One cookie a response minted and the slot it is stored in (`null`: none the vault cookie could share). */
export interface ScopedCookieMint {
  readonly name: string
  readonly valueHmac: WireBindingHmac
  readonly scope: { readonly path: string; readonly domain: string } | null
}

/**
 * What the host knows of the request one hop sent. `planted_write`: a state-changing request whose body carried a value
 * the host minted for the sending round, so it stored the round's own data. `opaque_write`: any other state-changing
 * request; it may have been a sign-out. `identity_baseline`: the host's own `GET` of a page some persona's sign-in is
 * checked on; `isOwnPage`: this persona's. `companion_proof`: the host's own `GET` with the persona's `steady` vault cookies
 * alone, with those and all but one of its renewed session cookies (`partial`), or with its `renewed` session cookies
 * alone; `isNamed`: a `2xx` that named the persona (never read of the first two).
 */
export type PersonaRequest =
  | { readonly kind: 'read' }
  | { readonly kind: 'identity_baseline'; readonly isOwnPage: boolean }
  | { readonly kind: 'companion_proof'; readonly rides: 'steady' | 'partial' }
  | { readonly kind: 'companion_proof'; readonly rides: 'renewed'; readonly isNamed: boolean }
  | { readonly kind: 'planted_write' }
  | { readonly kind: 'opaque_write' }

/** Classify the bytes a hop sent. An encoded or absent mint reads `opaque_write`; the URL and headers never count. */
export function personaRequestOf(
  method: string,
  body: string | Buffer | null,
  roundMints: readonly string[],
): PersonaRequest {
  if (!isStateChangingMethod(method)) return { kind: 'read' }
  const planted = body !== null && roundMints.some(mint => mint !== '' && body.includes(mint))
  return { kind: planted ? 'planted_write' : 'opaque_write' }
}

/** What one hop's request was and what its response did to the session. */
export interface PersonaStoreResponse {
  readonly request: PersonaRequest
  readonly status: number
  /** The account's check page said the session was over before this hop was answered. */
  readonly sessionEnded: boolean
  /** The account's check page served the session after this hop was sent: a refusal is the address's own. */
  readonly sessionVerifiedAlive: boolean
  /** The hop answered, or was reached by, a followed redirect. */
  readonly inRedirectChain: boolean
  /** At least one raw `Set-Cookie` line names no cookie, so a clear may be hidden. */
  readonly setCookieUnparseable: boolean
  /** Names of the cookies the response cleared. */
  readonly clearedNames: readonly string[]
  readonly mints: readonly ScopedCookieMint[]
}

/** The vault value a cookie descends from and the slot every link of its chain was minted in. */
export interface RenewalLink {
  readonly root: WireBindingHmac
  readonly scope: { readonly path: string; readonly domain: string }
  /** The identity read that proved this cookie its session; `null`: a plain renewal. */
  readonly proof: RenewalProof | null
}

/** The value a refused read minted and the stored identity read that proved it (`null`: the run stores no exchange). */
export interface RenewalProof {
  readonly mintedHmac: WireBindingHmac
  readonly exchangeId: string | null
}

interface Renewal extends RenewalLink {
  readonly name: string
}

/** A cookie minted in a vault cookie's slot, before anything proves whose session it is. */
interface UnprovenLink extends Pick<RenewalLink, 'root' | 'scope'> {
  readonly name: string
  readonly valueHmac: WireBindingHmac
}

/** The cookies one jar holds since a refused read replaced its session cookie. */
export interface UnprovenRenewal {
  readonly links: readonly UnprovenLink[]
  /** What the last `2xx` hop carried when it renewed or kept `links`; `null`: `links` never rode one. */
  readonly rode: readonly UnprovenLink[] | null
}

export type CookieAtom = Pick<WireCredentialAtom, 'carrier' | 'name' | 'valueHmac'>

/** One persona session jar at one origin. */
export type StoreId = Pick<PersonaStoreHop, 'personaHandle' | 'jarId' | 'origin'>

/** A persona's steady vault cookies and the vault values its renewed ones descend from. */
export interface CompanionCookies extends Pick<StoreId, 'personaHandle' | 'origin'> {
  readonly steady: readonly WireBindingHmac[]
  readonly roots: readonly WireBindingHmac[]
}
/** `proven`: the renewed cookies alone sign the persona in, each of them is needed, and the steady ones alone do not. */
export type CompanionStanding = 'proven' | 'refuted'
const companionKey = ({ personaHandle, origin, steady, roots }: CompanionCookies): string =>
  JSON.stringify([personaHandle, origin, [...new Set(steady)].sort(), [...new Set(roots)].sort()])

/** One session cookie a hop carried; `scope: null` for the vault value itself. */
interface CarriedLink {
  readonly valueHmac: WireBindingHmac
  readonly root: WireBindingHmac
  readonly scope: RenewalLink['scope'] | null
}
/** By cookie name. */
type CarriedLinks = ReadonlyMap<string, CarriedLink>

/** The cookies of one hop that may renew a session. */
interface RenewingHop {
  readonly from: CarriedLinks
  /** The unproven ones among `from`. */
  readonly rode: readonly UnprovenLink[]
  readonly mints: readonly ScopedCookieMint[]
  /** The `mints` the vault names. */
  readonly reissued: readonly ScopedCookieMint[]
}

const isLink = (link: UnprovenLink, atom: CookieAtom): boolean =>
  atom.carrier === 'cookie' && atom.name === link.name && atom.valueHmac === link.valueHmac
/** Whether `sent` is exactly the cookies `rode`: beside another credential, an answer may speak for that one. */
const rodeAlone = (rode: readonly UnprovenLink[], sent: readonly CookieAtom[]): boolean =>
  sent.length === rode.length && rode.every(l => sent.some(a => isLink(l, a)))

const storeKey = (hop: StoreId): string =>
  JSON.stringify([hop.personaHandle, hop.jarId, hop.origin])
const storeOfKey = (key: string): StoreId => {
  const [personaHandle = '', jarId = '', origin = ''] = JSON.parse(key) as readonly string[]
  return { personaHandle, jarId, origin }
}
const personaParty = (handle: string): string => JSON.stringify(['persona', handle])
const VISITOR_PARTY = JSON.stringify(['visitor'])
const CALLER_PARTY = JSON.stringify(['caller'])

/** A flat cookie credential: it serves every path, and its `Domain` was never observed. */
const FLAT_SCOPE: CookieSlotScope = { path: '/', domain: null }
/** Whether a cookie minted at `minted` replaces the one `held` holds; an unobserved `Domain` takes the first link's. */
const sharesSlot = (held: CookieSlotScope, minted: RenewalLink['scope']): boolean =>
  held.path === minted.path &&
  (held.domain === null || cookieSlotDomain(held.domain) === cookieSlotDomain(minted.domain))

/** RFC 9110 §15.3.2: the request created a resource. */
const HTTP_CREATED = 201
/**
 * Whether the request may have signed the persona out with nothing on the wire to say so. The cookie it re-issues, or the
 * one the next read is handed, may then be a visitor's. Not seen here: a sign-out answered with `201`, a planted write
 * that itself moved the caller to another session (a sign-up), or a session that lapsed on its own before the request.
 */
function mayHaveSignedOut({ request, status }: PersonaStoreResponse): boolean {
  switch (request.kind) {
    case 'read':
    case 'identity_baseline':
    case 'companion_proof':
    case 'planted_write':
      return false
    case 'opaque_write':
      return status >= 200 && status < 400 && status !== HTTP_CREATED
    default:
      return assertNever(request)
  }
}

/** Whether a companion proof was answered as to somebody else, or was never asked who the persona is. */
export const isUnnamedProof = (request: PersonaRequest): boolean =>
  request.kind === 'companion_proof' && (request.rides !== 'renewed' || !request.isNamed)

/** Whether the jar took none of the response's cookies (`captureExchangeJar`). */
const isUnkept = ({ request, status }: PersonaStoreResponse): boolean =>
  isUnnamedProof(request) || (request.kind === 'identity_baseline' && !isHttp2xxStatus(status))

/**
 * Whether a refused baseline read may speak for the session: only the persona's own check page does, and a `403` / `404`
 * there leaves it open. A page that checks another persona may refuse this one while its session lives on.
 */
const endsOnRefusal = ({ request, status }: PersonaStoreResponse): boolean =>
  request.kind === 'identity_baseline' && request.isOwnPage && status !== 403 && status !== 404

/** A refusal of a safe read that leaves open whether the caller is still signed in. */
const isOpenRefusal = ({ request, status, inRedirectChain }: PersonaStoreResponse): boolean =>
  request.kind === 'read' && (status === 403 || status === 404) && !inRedirectChain

/**
 * What one hop did to the persona's session. `signed_out`: the request or a clear may have ended it. `refused`: the
 * server turned the session away, or replaced its cookie on a redirect or an error. `unproven`: a refused read, whose
 * new cookie may be the session's or a visitor's. `renews`: a cookie minted here continues it. `unchanged`: it says
 * nothing.
 */
type SessionEffect = 'signed_out' | 'refused' | 'unproven' | 'renews' | 'unchanged'

/** What the response did to the cookies this jar holds. */
interface HeldCookieEffect {
  readonly clearsHeld: boolean
  /** It minted a cookie the vault names. */
  readonly reissued: boolean
  /** Every such cookie is the one new value of the cookie the hop carried, in its exact slot. */
  readonly inSlot: boolean
  /** None of them is the very value the hop carried, sent again. */
  readonly isNew: boolean
}

/**
 * Whether a `401` that replaced the session cookie leaves open whose the new one is: a safe read, outside any redirect, of
 * a session nobody found over. The same value again is no renewal: the app refused that very cookie.
 */
const isOpenUnauthorized = (response: PersonaStoreResponse, held: HeldCookieEffect): boolean =>
  response.status === 401 &&
  response.request.kind === 'read' &&
  !response.sessionEnded &&
  !response.inRedirectChain &&
  held.reissued &&
  held.inSlot &&
  held.isNew

function sessionEffectOf(response: PersonaStoreResponse, held: HeldCookieEffect): SessionEffect {
  const { status } = response
  if (isUnnamedProof(response.request)) return 'unchanged'
  if (response.setCookieUnparseable || held.clearsHeld || mayHaveSignedOut(response))
    return 'signed_out'
  if (isUnkept(response) && !endsOnRefusal(response)) return 'unchanged'
  if (isOpenUnauthorized(response, held)) return 'unproven'
  if (status === 401 || status === 407)
    return response.sessionVerifiedAlive && !held.reissued ? 'unchanged' : 'refused'
  if (isHttp2xxStatus(status) && !response.inRedirectChain) return 'renews'
  if (isOpenRefusal(response) && held.inSlot) return 'unproven'
  return held.reissued ? 'refused' : 'unchanged'
}

export class RenewedCookieLedger {
  /** Value -> store -> its attested lineage there: a round jar and the jar it was cloned from may hold one value. */
  readonly #renewals = new Map<WireBindingHmac, Map<string, Renewal>>()
  /** Value -> every party whose requests carried it or whose responses minted it. */
  readonly #parties = new Map<WireBindingHmac, Set<string>>()
  /** `[persona, vault value]` whose session ended. */
  readonly #ended = new Set<string>()
  /** Store -> every cookie name it carried or was minted. */
  readonly #everHeld = new Map<string, Set<string>>()
  readonly #unproven = new Map<string, UnprovenRenewal>()
  /** `[persona, vault value]` whose session a `401` refused while it replaced the cookie, and no read showed alive since. */
  readonly #doubted = new Set<string>()
  readonly #companions = new Map<
    string,
    { readonly standing: CompanionStanding; readonly necessity: readonly NecessityProof[] }
  >()
  /** `[persona, origin, vault value]` of the cookies the app named nobody by. */
  readonly #nonAuthSteady = new Set<string>()

  /**
   * The renewals among `atoms` on `hop`. All or none: a hop that also carries a vault cookie name under a value neither
   * the vault's nor an attested renewal may be signed out (a fresh visitor `sid` beside a renewed anti-forgery cookie).
   */
  renewedOn<A extends CookieAtom>(
    hop: PersonaStoreHop,
    atoms: readonly A[],
  ): ReadonlyMap<A, RenewalLink> {
    const links = new Map<A, RenewalLink>()
    if (hop.altered) return links
    for (const atom of atoms) {
      if (atom.carrier !== 'cookie' || !hop.vaultCookies.has(atom.name)) continue
      if (hop.vaultCookies.get(atom.name) === atom.valueHmac) continue
      const link = hop.jarCookieNames.has(atom.name) ? this.#attested(hop, atom) : null
      if (link === null) return new Map()
      links.set(atom, link)
    }
    return links
  }

  /** Record one persona hop: what it carried, then what its response minted or ended. */
  notePersonaHop(
    hop: PersonaStoreHop,
    atoms: readonly CookieAtom[],
    response: PersonaStoreResponse,
  ): void {
    const party = personaParty(hop.personaHandle)
    const store = storeKey(hop)
    const unproven = this.#unproven.get(store)
    /** By name: the attested value the hop carried. */
    const carried = new Map<string, CarriedLink>()
    const rode: UnprovenLink[] = []
    for (const atom of atoms) {
      if (atom.carrier !== 'cookie') continue
      const isVault = hop.vaultCookies.get(atom.name) === atom.valueHmac
      const isHeld = isVault || hop.jarCookieNames.has(atom.name)
      this.#see(atom.valueHmac, isHeld && !hop.altered ? party : CALLER_PARTY, hop.altered)
      const link = isVault ? { root: atom.valueHmac, scope: null } : this.#attested(hop, atom)
      if (link !== null) carried.set(atom.name, { ...link, valueHmac: atom.valueHmac })
      else if (hop.jarCookieNames.has(atom.name))
        rode.push(...(unproven?.links.filter(l => isLink(l, atom)) ?? []))
    }
    const { mints } = response
    for (const { valueHmac } of mints)
      this.#see(valueHmac, hop.altered ? CALLER_PARTY : party, hop.altered)
    const reissued = mints.filter(m => hop.vaultCookies.has(m.name))
    const from: CarriedLinks = new Map([...carried, ...rode.map(l => [l.name, l] as const)])
    const effect = sessionEffectOf(response, {
      clearsHeld: this.#clearsHeld(hop, atoms, response),
      reissued: reissued.length > 0,
      inSlot: reissued.every(m => this.#renews(hop, mints, m, from.get(m.name))),
      isNew: reissued.every(m => from.get(m.name)?.valueHmac !== m.valueHmac),
    })
    switch (effect) {
      case 'signed_out':
        // An altered hop still ends the session it carried.
        if (!hop.altered || from.size > 0) this.#endCarried(hop, from)
        return
      case 'refused':
        // An altered hop's refusal says nothing about the session.
        if (!hop.altered) this.#endCarried(hop, from)
        return
      case 'unchanged':
        return
      case 'unproven':
      case 'renews':
        if (hop.altered) return
        this.#renew(hop, { from, rode, mints, reissued }, effect)
        if (effect === 'unproven' && response.status === 401 && !response.sessionVerifiedAlive)
          for (const { root } of from.values()) this.#doubted.add(this.#endedKey(hop, root))
        return
      default:
        return assertNever(effect)
    }
  }

  #endCarried(hop: PersonaStoreHop, from: CarriedLinks): void {
    this.#end(hop, [...[...from.values()].map(({ root }) => root), ...hop.vaultCookies.values()])
  }

  /** File the cookies a hop minted in the slots of the ones it carried: attested, or held apart until proven. */
  #renew(
    hop: PersonaStoreHop,
    { from, rode, mints, reissued }: RenewingHop,
    effect: 'renews' | 'unproven',
  ): void {
    const store = storeKey(hop)
    const links = reissued.flatMap(mint => {
      const parent = from.get(mint.name)
      if (parent === undefined || !this.#renews(hop, mints, mint, parent)) return []
      const { name, valueHmac, scope } = mint
      // The same value again is the same cookie, however long it now lives.
      if (scope === null || parent.valueHmac === valueHmac) return []
      return [{ name, valueHmac, root: parent.root, scope }]
    })
    if (rode.length > 0) {
      // Nothing an unproven cookie renews is attested, but its newest value is the one an identity read has to prove.
      const kept = rode.filter(l => !links.some(n => n.name === l.name))
      this.#unproven.set(store, {
        links: [...kept, ...links],
        rode: effect === 'renews' ? rode : null,
      })
      return
    }
    if (links.length === 0) return
    // A vault value a `401` refused may be dead: what it renews is no more the persona's than what that `401` handed out.
    const isDoubted = links.some(l => this.#doubted.has(this.#endedKey(hop, l.root)))
    if (effect === 'unproven' || isDoubted) {
      for (const held of this.#renewals.values())
        if (links.some(l => l.root === held.get(store)?.root)) held.delete(store)
      this.#unproven.set(store, { links, rode: null })
      return
    }
    this.#unproven.delete(store)
    for (const link of links) this.#attest(store, link, null)
  }

  /** The jar's cookies no identity read has proven yet; `null`: none, or their session ended. */
  unprovenOn(store: StoreId): UnprovenRenewal | null {
    const unproven = this.#unproven.get(storeKey(store))
    return unproven?.links.every(l => !this.#isEnded(store, l.root)) ? unproven : null
  }

  /**
   * An identity read that carried `sent`, and no other credential, was answered as the persona: the cookies it rode and
   * the ones it renewed them into are the persona's own. `false`: the jar's cookies are not the ones it carried.
   * `exchangeId`: the read as the run stored it.
   */
  prove(store: StoreId, sent: readonly CookieAtom[], exchangeId: string | null): boolean {
    const { links, rode } = this.unprovenOn(store) ?? { links: [], rode: null }
    if (rode === null || !rodeAlone(rode, sent)) return false
    for (const { root } of rode) this.#doubted.delete(this.#endedKey(store, root))
    for (const link of rode)
      this.#attest(storeKey(store), link, { mintedHmac: link.valueHmac, exchangeId })
    for (const link of links) {
      const parent = rode.find(l => l.name === link.name)
      const mintedHmac = parent?.valueHmac
      this.#attest(storeKey(store), link, mintedHmac ? { mintedHmac, exchangeId } : null)
    }
    this.#unproven.delete(storeKey(store))
    return true
  }

  /**
   * The host copied the cookies `hmacs` of the persona's jar `fromJarId` into its new jar `toJarId`: those already
   * attested there are its own here too. An ended session, an unproven cookie and any value another party was seen with
   * stay unattested, and no other jar of the persona inherits anything.
   */
  inheritCloned(
    personaHandle: string,
    fromJarId: string,
    toJarId: string,
    hmacs: readonly WireBindingHmac[],
  ): void {
    if (fromJarId === toJarId) return
    for (const valueHmac of hmacs) {
      const held = this.#renewals.get(valueHmac)
      for (const [key, { name, root, scope }] of [...(held ?? [])]) {
        const from = storeOfKey(key)
        if (from.personaHandle !== personaHandle || from.jarId !== fromJarId) continue
        const atom = { carrier: 'cookie', name, valueHmac } as const
        if (this.#unproven.get(key)?.links.some(l => isLink(l, atom))) continue
        if (this.#attested(from, atom) === null) continue
        this.#attest(storeKey({ ...from, jarId: toJarId }), { name, valueHmac, root, scope }, null)
      }
    }
    // A clone may be told to clear a cookie only the source jar ever held.
    for (const [key, names] of [...this.#everHeld]) {
      const from = storeOfKey(key)
      if (from.personaHandle !== personaHandle || from.jarId !== fromJarId) continue
      const to = storeKey({ ...from, jarId: toJarId })
      this.#everHeld.set(to, new Set([...(this.#everHeld.get(to) ?? []), ...names]))
    }
  }

  /** The app did not know `unproven` as the persona: its session is over. */
  refute(store: StoreId, { links }: UnprovenRenewal): void {
    this.#end(
      store,
      links.map(l => l.root),
    )
  }

  /** What the app said of these cookies; `null`: it was not asked yet. */
  companionStanding(cookies: CompanionCookies): CompanionStanding | null {
    return this.#companions.get(companionKey(cookies))?.standing ?? null
  }

  /** The reads that showed each of several renewed cookies is needed (none for a single one). */
  necessityOf(cookies: CompanionCookies): readonly NecessityProof[] {
    return this.#companions.get(companionKey(cookies))?.necessity ?? []
  }

  settleCompanion(
    cookies: CompanionCookies,
    standing: CompanionStanding,
    necessity: readonly NecessityProof[],
  ): void {
    this.#companions.set(companionKey(cookies), { standing, necessity })
  }

  /** The app was asked with these steady vault cookies alone and named nobody: they sign nobody in. */
  noteNonAuthSteady(store: StoreId, hmacs: readonly WireBindingHmac[]): void {
    for (const hmac of hmacs) this.#nonAuthSteady.add(this.#steadyKey(store, hmac))
  }

  isNonAuthSteady(store: StoreId, valueHmac: WireBindingHmac): boolean {
    return this.#nonAuthSteady.has(this.#steadyKey(store, valueHmac))
  }

  /** The identity read `exchangeId` carried `sent` alone, named the persona and renewed them into `minted`. */
  citeIdentityRead(
    store: StoreId,
    sent: readonly CookieAtom[],
    minted: ReadonlyMap<string, WireBindingHmac>,
    exchangeId: string | null,
  ): void {
    for (const { name, valueHmac: mintedHmac } of sent) {
      const valueHmac = minted.get(name)
      if (valueHmac === undefined || valueHmac === mintedHmac) continue
      const held = this.#renewals.get(valueHmac)
      const link = held?.get(storeKey(store))
      if (link?.name === name)
        held?.set(storeKey(store), { ...link, proof: { mintedHmac, exchangeId } })
    }
  }

  /** Record the values a request without a persona carried or was minted: never a persona's renewal. */
  noteVisitorHop(hmacs: readonly WireBindingHmac[]): void {
    for (const hmac of hmacs) this.#see(hmac, VISITOR_PARTY, false)
  }

  /** The lineage of `atom` on `hop`; `null`: not an attested renewal. */
  #attested(hop: StoreId, atom: CookieAtom): RenewalLink | null {
    const renewal = this.#renewals.get(atom.valueHmac)?.get(storeKey(hop))
    if (renewal === undefined || renewal.name !== atom.name) return null
    if (this.#isEnded(hop, renewal.root)) return null
    if (this.#doubted.has(this.#endedKey(hop, renewal.root))) return null
    const isOwn = (hmac: WireBindingHmac) =>
      [...(this.#parties.get(hmac) ?? [])].every(p => p === personaParty(hop.personaHandle))
    return isOwn(atom.valueHmac) && isOwn(renewal.root) ? renewal : null
  }

  /** Whether the response cleared a cookie the persona holds, or ever held, in this jar. */
  #clearsHeld(
    hop: PersonaStoreHop,
    atoms: readonly CookieAtom[],
    response: PersonaStoreResponse,
  ): boolean {
    const { clearedNames, mints } = response
    const store = storeKey(hop)
    const ever = this.#everHeld.get(store) ?? new Set<string>()
    this.#everHeld.set(store, ever)
    for (const atom of atoms) if (atom.carrier === 'cookie') ever.add(atom.name)
    if (!isUnkept(response)) for (const { name } of mints) ever.add(name)
    return clearedNames.some(
      name => ever.has(name) || hop.heldCookieNames.has(name) || hop.vaultCookies.has(name),
    )
  }

  /** Whether `mint` is the one new value of the cookie `from` names, in its exact slot. */
  #renews(
    hop: PersonaStoreHop,
    mints: readonly ScopedCookieMint[],
    { name, valueHmac, scope }: ScopedCookieMint,
    from: CarriedLink | undefined,
  ): boolean {
    if (from === undefined || scope === null) return false
    if (mints.filter(m => m.name === name).length !== 1 || this.#isEnded(hop, from.root))
      return false
    // Back to the vault value: that cookie needs no lineage.
    if (hop.vaultCookies.get(name) === valueHmac && from.valueHmac !== valueHmac) return false
    if (!sharesSlot(hop.vaultCookieScopes.get(name) ?? FLAT_SCOPE, scope)) return false
    return from.scope === null || sharesSlot(from.scope, scope)
  }

  #attest(store: string, link: UnprovenLink, proof: RenewalProof | null): void {
    const { name, valueHmac, root, scope } = link
    const held = this.#renewals.get(valueHmac) ?? new Map<string, Renewal>()
    this.#renewals.set(valueHmac, held)
    if (!held.has(store)) held.set(store, { name, root, scope, proof })
  }

  #end(store: StoreId, roots: readonly WireBindingHmac[]): void {
    for (const root of roots) this.#ended.add(this.#endedKey(store, root))
    this.#unproven.delete(storeKey(store))
  }

  #steadyKey({ personaHandle, origin }: StoreId, hmac: WireBindingHmac): string {
    return JSON.stringify([personaHandle, origin, hmac])
  }

  #endedKey(hop: StoreId, root: WireBindingHmac): string {
    return JSON.stringify([hop.personaHandle, root])
  }

  #isEnded(hop: StoreId, root: WireBindingHmac): boolean {
    return this.#ended.has(this.#endedKey(hop, root))
  }

  /** `onlyNew`: an altered hop re-sends values host custody already attributed; it only claims unknown ones. */
  #see(hmac: WireBindingHmac, party: string, onlyNew: boolean): void {
    const seen = this.#parties.get(hmac)
    if (seen === undefined) this.#parties.set(hmac, new Set([party]))
    else if (!onlyNew) seen.add(party)
  }
}
