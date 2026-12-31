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
 * held, a `401` / `407`, an unreadable `Set-Cookie` line, or a session cookie re-issued on a redirect or an error (either
 * may hand a signed-out caller a fresh visitor cookie). Clearing a name the persona never held (a spare chunk of a
 * chunked session) changes nothing. A state-changing request that succeeded may itself have been the
 * sign-out ({@link mayHaveSignedOut}), so it ends the lineage too, re-issued cookie or not. Only a new vault credential
 * starts another.
 *
 * A safe read refused with a `403` / `404` may renew the session or hand out a visitor cookie, and the wire looks the
 * same. Its cookie is held apart ({@link UnprovenRenewal}): neither attested nor ended, and every earlier renewal of that
 * jar is dropped. The broker then asks the app who the cookie is (`broker-renewal-proof.ts`) and either proves it
 * ({@link RenewedCookieLedger.prove}) or ends the lineage ({@link RenewedCookieLedger.refute}). A value ever seen on a request of another persona, of no persona, or from outside host custody is never
 * attested, whichever came first.
 * Values are run-scoped broker HMACs; nothing here reads a cookie value or a cookie name's meaning.
 */
import { cookieSlotDomain } from '../../core/http/cookie-scope.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import type { WireBindingHmac, WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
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

/** What one hop's response did to the session. */
export interface PersonaStoreResponse {
  /** The method of the request this hop sent. */
  readonly method: string
  readonly status: number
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
  /** The value a refused read minted, when an identity read proved this cookie its session; `null`: a plain renewal. */
  readonly provenFrom: WireBindingHmac | null
}

interface Renewal extends RenewalLink {
  readonly store: string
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

type CookieAtom = Pick<WireCredentialAtom, 'carrier' | 'name' | 'valueHmac'>

/** One persona session jar at one origin. */
export type StoreId = Pick<PersonaStoreHop, 'personaHandle' | 'jarId' | 'origin'>

/** One session cookie a hop carried; `scope: null` for the vault value itself. */
interface CarriedLink {
  readonly valueHmac: WireBindingHmac
  readonly root: WireBindingHmac
  readonly scope: RenewalLink['scope'] | null
}

const isLink = (link: UnprovenLink, atom: CookieAtom): boolean =>
  atom.carrier === 'cookie' && atom.name === link.name && atom.valueHmac === link.valueHmac
/** Whether `sent` is exactly the cookies `rode`: beside another credential, an answer may speak for that one. */
const rodeAlone = (rode: readonly UnprovenLink[], sent: readonly CookieAtom[]): boolean =>
  sent.length === rode.length && rode.every(l => sent.some(a => isLink(l, a)))

const storeKey = (hop: StoreId): string =>
  JSON.stringify([hop.personaHandle, hop.jarId, hop.origin])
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
 * Whether the request may have signed the persona out with nothing on the wire to say so: a state-changing method that
 * succeeded or redirected. The cookie it re-issues, or the one the next read is handed, may then be a visitor's. A
 * `201` reports a creation instead, and a refusal changed nothing. Not seen here: an app that answers a sign-out with
 * `201`, or one whose session lapsed on its own before a safe read; a readable `2xx` renewal looks the same on the wire.
 */
const mayHaveSignedOut = ({ method, status }: PersonaStoreResponse): boolean =>
  isStateChangingMethod(method) && status >= 200 && status < 400 && status !== HTTP_CREATED

/** A refusal of a safe read that leaves open whether the caller is still signed in. */
const isOpenRefusal = ({ method, status, inRedirectChain }: PersonaStoreResponse): boolean =>
  (method.toUpperCase() === 'GET' || method.toUpperCase() === 'HEAD') &&
  (status === 403 || status === 404) &&
  !inRedirectChain

export class RenewedCookieLedger {
  readonly #renewals = new Map<WireBindingHmac, Renewal>()
  /** Value -> every party whose requests carried it or whose responses minted it. */
  readonly #parties = new Map<WireBindingHmac, Set<string>>()
  /** `[persona, vault value]` whose session ended. */
  readonly #ended = new Set<string>()
  /** Store -> every cookie name it carried or was minted. */
  readonly #everHeld = new Map<string, Set<string>>()
  readonly #unproven = new Map<string, UnprovenRenewal>()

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
    /** By name: the attested value the hop carried; `scope: null` for the vault value itself. */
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
    const { mints, status } = response
    for (const { valueHmac } of mints)
      this.#see(valueHmac, hop.altered ? CALLER_PARTY : party, hop.altered)
    const signedOut =
      response.setCookieUnparseable ||
      this.#clearsHeld(hop, atoms, response) ||
      mayHaveSignedOut(response)
    const continues = isHttp2xxStatus(status) && !response.inRedirectChain
    const reissued = mints.filter(m => hop.vaultCookies.has(m.name))
    const from = new Map([...carried, ...rode.map(l => [l.name, l] as const)])
    /** The refused read re-issued session cookies, each in the slot of the one it carried. */
    const refusedOpen =
      isOpenRefusal(response) && reissued.every(m => this.#renews(hop, mints, m, from.get(m.name)))
    const ended =
      signedOut ||
      status === 401 ||
      status === 407 ||
      (reissued.length > 0 && !continues && !refusedOpen)
    // An altered hop's refusal says nothing about the session; a clear or a sign-out still ends the one it carried.
    if (hop.altered ? signedOut && carried.size + rode.length > 0 : ended) {
      const roots = [...from.values()].map(({ root }) => root)
      this.#end(hop, [...roots, ...hop.vaultCookies.values()])
      return
    }
    if (hop.altered || !(continues || refusedOpen)) return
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
      this.#unproven.set(store, { links: [...kept, ...links], rode: continues ? rode : null })
      return
    }
    if (links.length === 0) return
    if (!continues) {
      for (const [hmac, renewal] of this.#renewals)
        if (renewal.store === store && links.some(l => l.root === renewal.root))
          this.#renewals.delete(hmac)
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
   */
  prove(store: StoreId, sent: readonly CookieAtom[]): boolean {
    const { links, rode } = this.unprovenOn(store) ?? { links: [], rode: null }
    if (rode === null || !rodeAlone(rode, sent)) return false
    for (const link of rode) this.#attest(storeKey(store), link, link.valueHmac)
    for (const link of links) {
      const parent = rode.find(l => l.name === link.name)
      this.#attest(storeKey(store), link, parent?.valueHmac ?? null)
    }
    this.#unproven.delete(storeKey(store))
    return true
  }

  /** The app did not know `unproven` as the persona: its session is over. */
  refute(store: StoreId, { links }: UnprovenRenewal): void {
    this.#end(
      store,
      links.map(l => l.root),
    )
  }

  /** Record the values a request without a persona carried or was minted: never a persona's renewal. */
  noteVisitorHop(hmacs: readonly WireBindingHmac[]): void {
    for (const hmac of hmacs) this.#see(hmac, VISITOR_PARTY, false)
  }

  /** The lineage of `atom` on `hop`; `null`: not an attested renewal. */
  #attested(hop: PersonaStoreHop, atom: CookieAtom): RenewalLink | null {
    const renewal = this.#renewals.get(atom.valueHmac)
    if (renewal === undefined || renewal.name !== atom.name) return null
    if (renewal.store !== storeKey(hop) || this.#isEnded(hop, renewal.root)) return null
    const isOwn = (hmac: WireBindingHmac) =>
      [...(this.#parties.get(hmac) ?? [])].every(p => p === personaParty(hop.personaHandle))
    return isOwn(atom.valueHmac) && isOwn(renewal.root) ? renewal : null
  }

  /** Whether the response cleared a cookie the persona holds, or ever held, in this jar. */
  #clearsHeld(
    hop: PersonaStoreHop,
    atoms: readonly CookieAtom[],
    { clearedNames, mints }: PersonaStoreResponse,
  ): boolean {
    const store = storeKey(hop)
    const ever = this.#everHeld.get(store) ?? new Set<string>()
    this.#everHeld.set(store, ever)
    for (const atom of atoms) if (atom.carrier === 'cookie') ever.add(atom.name)
    for (const { name } of mints) ever.add(name)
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

  #attest(store: string, link: UnprovenLink, provenFrom: WireBindingHmac | null): void {
    const { name, valueHmac, root, scope } = link
    if (!this.#renewals.has(valueHmac))
      this.#renewals.set(valueHmac, { store, name, root, scope, provenFrom })
  }

  #end(store: StoreId, roots: readonly WireBindingHmac[]): void {
    for (const root of roots) this.#ended.add(this.#endedKey(store, root))
    this.#unproven.delete(storeKey(store))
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
