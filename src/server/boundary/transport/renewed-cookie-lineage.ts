/**
 * Host-attested lineage of renewed (rolling / sliding) persona session cookies, one ledger per run.
 *
 * A server that re-issues the session cookie on every response moves a persona off its vault value after one request.
 * A value counts as that persona's own renewed session cookie only when the server minted it on a `2xx` answer outside
 * any redirect, in the exact slot (name, `Path`, `Domain`) of the vault cookie it replaces, on a request that already
 * carried the persona's attested value of that slot (the vault value or an earlier renewal), in the same session jar and
 * at the same origin. A cookie at another scope is a second cookie beside the vault's, so it never joins the lineage.
 *
 * A session that ends ends the lineage of its vault values for the rest of the run: any cleared cookie, a `401` / `407`,
 * an unreadable `Set-Cookie` plane, or a session cookie re-issued on anything but such a `2xx` (a redirect or an error may
 * hand a signed-out caller a fresh visitor cookie). A write that succeeded may itself have been the sign-out, so it ends
 * the lineage too, re-issued cookie or not, unless the host can tell it was not one: its body carried a value the host
 * minted for this round to store ({@link PersonaRequest}), or it answered `201`. {@link sessionEffectOf} is the one place
 * that decides. Only a new vault credential starts another lineage. A value ever seen on a request of another persona, of
 * no persona, or from outside host custody is never attested, whichever came first.
 * Values are run-scoped broker HMACs; nothing here reads a cookie value or a cookie name's meaning.
 */
import { assertNever } from '../../../shared/run-status.ts'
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
 * request; it may have been a sign-out.
 */
export type PersonaRequest =
  | { readonly kind: 'read' }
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
  /** The hop answered, or was reached by, a followed redirect. */
  readonly inRedirectChain: boolean
  /** At least one raw `Set-Cookie` line was cut, so a clear may be hidden. */
  readonly setCookieTruncated: boolean
  /** The response cleared at least one cookie. */
  readonly cleared: boolean
  readonly mints: readonly ScopedCookieMint[]
}

/** The vault value a cookie descends from and the slot every link of its chain was minted in. */
export interface RenewalLink {
  readonly root: WireBindingHmac
  readonly scope: { readonly path: string; readonly domain: string }
}

interface Renewal extends RenewalLink {
  readonly store: string
  readonly name: string
}

/** An attested value a hop carried; `scope: null` for the vault value itself. */
interface CarriedValue {
  readonly root: WireBindingHmac
  readonly scope: RenewalLink['scope'] | null
}
/** By cookie name. */
type CarriedValues = ReadonlyMap<string, CarriedValue>

type CookieAtom = Pick<WireCredentialAtom, 'carrier' | 'name' | 'valueHmac'>

const storeKey = (hop: PersonaStoreHop): string =>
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
 * Whether the request may have signed the persona out with nothing on the wire to say so. The cookie it re-issues, or the
 * one the next read is handed, may then be a visitor's. Not seen here: a sign-out answered with `201`, a planted write
 * that itself moved the caller to another session (a sign-up), or a session that lapsed on its own before the request.
 */
function mayHaveSignedOut({ request, status }: PersonaStoreResponse): boolean {
  switch (request.kind) {
    case 'read':
    case 'planted_write':
      return false
    case 'opaque_write':
      return status >= 200 && status < 400 && status !== HTTP_CREATED
    default:
      return assertNever(request)
  }
}

/**
 * What one hop did to the persona's session. `signed_out`: the request or a clear may have ended it. `refused`: the
 * server turned the session away, or replaced its cookie on a redirect or an error. `renews`: a cookie minted here
 * continues it. `unchanged`: it says nothing.
 */
type SessionEffect = 'signed_out' | 'refused' | 'renews' | 'unchanged'

function sessionEffectOf(response: PersonaStoreResponse, reissued: boolean): SessionEffect {
  const { status } = response
  if (response.setCookieTruncated || response.cleared || mayHaveSignedOut(response))
    return 'signed_out'
  if (status === 401 || status === 407) return 'refused'
  if (isHttp2xxStatus(status) && !response.inRedirectChain) return 'renews'
  return reissued ? 'refused' : 'unchanged'
}

export class RenewedCookieLedger {
  readonly #renewals = new Map<WireBindingHmac, Renewal>()
  /** Value -> every party whose requests carried it or whose responses minted it. */
  readonly #parties = new Map<WireBindingHmac, Set<string>>()
  /** `[persona, vault value]` whose session ended. */
  readonly #ended = new Set<string>()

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
    const carried = new Map<string, CarriedValue>()
    for (const atom of atoms) {
      if (atom.carrier !== 'cookie') continue
      const isVault = hop.vaultCookies.get(atom.name) === atom.valueHmac
      const isHeld = isVault || hop.jarCookieNames.has(atom.name)
      this.#see(atom.valueHmac, isHeld && !hop.altered ? party : CALLER_PARTY, hop.altered)
      const link = isVault ? { root: atom.valueHmac, scope: null } : this.#attested(hop, atom)
      if (link !== null) carried.set(atom.name, link)
    }
    const { mints } = response
    for (const { valueHmac } of mints)
      this.#see(valueHmac, hop.altered ? CALLER_PARTY : party, hop.altered)
    const reissued = mints.some(m => hop.vaultCookies.has(m.name))
    const effect = sessionEffectOf(response, reissued)
    switch (effect) {
      case 'signed_out':
        // An altered hop still ends the session it carried.
        if (!hop.altered || carried.size > 0) this.#end(hop, carried)
        return
      case 'refused':
        // An altered hop's refusal says nothing about the session.
        if (!hop.altered) this.#end(hop, carried)
        return
      case 'unchanged':
        return
      case 'renews':
        if (!hop.altered) this.#renew(hop, carried, mints)
        return
      default:
        return assertNever(effect)
    }
  }

  #end(hop: PersonaStoreHop, carried: CarriedValues): void {
    for (const root of [...[...carried.values()].map(c => c.root), ...hop.vaultCookies.values()])
      this.#ended.add(this.#endedKey(hop, root))
  }

  #renew(hop: PersonaStoreHop, carried: CarriedValues, mints: readonly ScopedCookieMint[]): void {
    for (const { name, valueHmac, scope } of mints) {
      const from = carried.get(name)
      const isSole = mints.filter(m => m.name === name).length === 1
      if (from === undefined || scope === null || !isSole || !hop.vaultCookies.has(name)) continue
      if (hop.vaultCookies.get(name) === valueHmac || this.#isEnded(hop, from.root)) continue
      if (!sharesSlot(hop.vaultCookieScopes.get(name) ?? FLAT_SCOPE, scope)) continue
      if (from.scope !== null && !sharesSlot(from.scope, scope)) continue
      if (!this.#renewals.has(valueHmac))
        this.#renewals.set(valueHmac, { store: storeKey(hop), name, root: from.root, scope })
    }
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

  #endedKey(hop: PersonaStoreHop, root: WireBindingHmac): string {
    return JSON.stringify([hop.personaHandle, root])
  }

  #isEnded(hop: PersonaStoreHop, root: WireBindingHmac): boolean {
    return this.#ended.has(this.#endedKey(hop, root))
  }

  /** `onlyNew`: an altered hop re-sends values host custody already attributed; it only claims unknown ones. */
  #see(hmac: WireBindingHmac, party: string, onlyNew: boolean): void {
    const seen = this.#parties.get(hmac)
    if (seen === undefined) this.#parties.set(hmac, new Set([party]))
    else if (!onlyNew) seen.add(party)
  }
}
