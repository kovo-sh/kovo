/**
 * Host-attested lineage of renewed (rolling / sliding) persona session cookies, one ledger per run.
 *
 * A server that re-issues the session cookie on every response moves a persona off its vault value after one request.
 * A value counts as that persona's own renewed session cookie only when the server minted it, under a cookie name the
 * vault credential holds, on the answer to a request that already carried the persona's attested value of that name (the
 * vault value or an earlier renewal), in the same session jar and at the same origin.
 *
 * A session that ends (any cleared cookie, a `401` / `407`, or an unreadable `Set-Cookie` plane) ends the lineage of its
 * vault value for the rest of the run: only a new vault credential starts another. A value ever seen on a request of
 * another persona, of no persona, or from outside host custody is never attested, whichever sighting came first.
 * Values are run-scoped broker HMACs; nothing here reads a cookie value or a cookie name's meaning.
 */
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'

/** The persona session jar one hop rode, as the broker's own hop state names it. */
export interface PersonaStoreHop {
  readonly personaHandle: string
  /** The jar's broker key (run, persona and session scoped). */
  readonly jarId: string
  readonly origin: string
  /** The persona vault's own cookies for this hop, by name (HMACs), superseded ones included. */
  readonly vaultCookies: ReadonlyMap<string, WireBindingHmac>
  /** Cookie names whose value the hop's jar supplied. */
  readonly jarCookieNames: ReadonlySet<string>
  /** The host changed, withheld or added a credential: the hop neither carries nor extends a lineage. */
  readonly altered: boolean
}

/** What one hop's response did to the session. */
export interface PersonaStoreResponse {
  readonly status: number
  /** At least one raw `Set-Cookie` line was cut, so a clear may be hidden. */
  readonly setCookieTruncated: boolean
  readonly transitions: readonly SetCookieTransition[]
}

interface Renewal {
  readonly store: string
  readonly name: string
  /** The vault value the chain started from. */
  readonly root: WireBindingHmac
}

type CookieAtom = Pick<WireCredentialAtom, 'carrier' | 'name' | 'valueHmac'>

const storeKey = (hop: PersonaStoreHop): string =>
  JSON.stringify([hop.personaHandle, hop.jarId, hop.origin])
const personaParty = (handle: string): string => JSON.stringify(['persona', handle])
const VISITOR_PARTY = JSON.stringify(['visitor'])
const CALLER_PARTY = JSON.stringify(['caller'])

export class RenewedCookieLedger {
  readonly #renewals = new Map<WireBindingHmac, Renewal>()
  /** Value -> every party whose requests carried it or whose responses minted it. */
  readonly #parties = new Map<WireBindingHmac, Set<string>>()
  /** `[persona, vault value]` whose session ended. */
  readonly #ended = new Set<string>()

  /** The vault value `atom` descends from on `hop`; `null`: not an attested renewal. */
  rootOf(hop: PersonaStoreHop, atom: CookieAtom): WireBindingHmac | null {
    if (hop.altered || atom.carrier !== 'cookie') return null
    if (!hop.jarCookieNames.has(atom.name) || !hop.vaultCookies.has(atom.name)) return null
    return this.#attestedRoot(hop, atom)
  }

  /** Record one persona hop: what it carried, then what its response minted or ended. */
  notePersonaHop(
    hop: PersonaStoreHop,
    atoms: readonly CookieAtom[],
    response: PersonaStoreResponse,
  ): void {
    const party = personaParty(hop.personaHandle)
    const roots = new Map<string, WireBindingHmac>()
    for (const atom of atoms) {
      if (atom.carrier !== 'cookie') continue
      const isVault = hop.vaultCookies.get(atom.name) === atom.valueHmac
      const isHeld = isVault || hop.jarCookieNames.has(atom.name)
      this.#see(atom.valueHmac, isHeld && !hop.altered ? party : CALLER_PARTY, hop.altered)
      const root = isVault ? atom.valueHmac : this.#attestedRoot(hop, atom)
      if (root !== null) roots.set(atom.name, root)
    }
    const { transitions } = response
    const cleared = response.setCookieTruncated || transitions.some(t => t.kind === 'cleared')
    const refused = response.status === 401 || response.status === 407
    // An altered hop's refusal says nothing about the session; a clear still ends the one it carried.
    if (hop.altered ? cleared && roots.size > 0 : cleared || refused) {
      for (const root of [...roots.values(), ...hop.vaultCookies.values()])
        this.#ended.add(this.#endedKey(hop, root))
      return
    }
    const minted = transitions.flatMap(t => (t.kind === 'minted' ? [t] : []))
    for (const { name, valueHmac } of minted) {
      this.#see(valueHmac, hop.altered ? CALLER_PARTY : party, hop.altered)
      const root = roots.get(name)
      const isSole = minted.filter(m => m.name === name).length === 1
      if (hop.altered || root === undefined || !isSole || !hop.vaultCookies.has(name)) continue
      if (hop.vaultCookies.get(name) === valueHmac || this.#isEnded(hop, root)) continue
      if (!this.#renewals.has(valueHmac))
        this.#renewals.set(valueHmac, { store: storeKey(hop), name, root })
    }
  }

  /** Record the values a request without a persona carried or was minted: never a persona's renewal. */
  noteVisitorHop(hmacs: readonly WireBindingHmac[]): void {
    for (const hmac of hmacs) this.#see(hmac, VISITOR_PARTY, false)
  }

  #attestedRoot(hop: PersonaStoreHop, atom: CookieAtom): WireBindingHmac | null {
    const renewal = this.#renewals.get(atom.valueHmac)
    if (renewal === undefined || renewal.name !== atom.name) return null
    if (renewal.store !== storeKey(hop) || this.#isEnded(hop, renewal.root)) return null
    const isOwn = (hmac: WireBindingHmac) =>
      [...(this.#parties.get(hmac) ?? [])].every(p => p === personaParty(hop.personaHandle))
    return isOwn(atom.valueHmac) && isOwn(renewal.root) ? renewal.root : null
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
