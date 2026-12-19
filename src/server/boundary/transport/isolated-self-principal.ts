/**
 * Round-isolated self-principal ledger: the caller-relative own principal ids that persona isolated login generations'
 * OWN responses attest (a `/me`-style identity read answered differently to two personas riding the same round's
 * isolated generations), scoped strictly to `(runKey, isolatedKey, handle)`. The same differential attestation as the
 * shared ledger (`persona-self-principal.ts`), but a separate store, so an isolated generation's principal id never
 * joins the shared personas' attested ids (`attestedPrincipalIds`) a round-isolated session end must never carry.
 *
 * Readers: the round's login provenance (`isolated-login-provenance.ts`) admits an unverified JWS naming one of these
 * ids (minus every shared persona id and foreign `sub`), and the own-principal mutation veto still covers every session
 * of the account (an isolated login deactivating its own account kills the shared persona too).
 */
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'
import {
  type SharedPrincipalAddress,
  UNADDRESSED_SHARED_PRINCIPAL,
} from './broker-session-generations.ts'
import type { CustodyHost } from './persona-custody-host.ts'
import { PersonaSelfPrincipalLedger, type SelfPrincipalExchange } from './persona-self-principal.ts'

/** Ledger run key of one isolated round: every persona's isolated generation of that round shares it. */
const roundScope = (runKey: string, isolatedKey: string): string => `${runKey}\0${isolatedKey}`

/**
 * The isolated session key an isolated persona key (`personaSessionKeeperKey`) was built from, verified by round trip;
 * `null` for a shared key or one that does not re-encode (nothing is learned from it).
 */
function isolatedKeyOf(
  x: Pick<SelfPrincipalExchange, 'runKey' | 'handle'>,
  personaKey: string,
): string | null {
  const probe = personaSessionKeeperKey(x.runKey, x.handle, '_')
  const candidate = personaKey.slice(probe.length - 1)
  if (candidate.length === 0 || !personaKey.startsWith(probe.slice(0, -1))) return null
  return personaSessionKeeperKey(x.runKey, x.handle, candidate) === personaKey ? candidate : null
}

export class IsolatedSelfPrincipalLedger {
  private readonly ledger = new PersonaSelfPrincipalLedger()
  /** `runKey` -> isolated round keys with at least one observed isolated exchange (disposed with the run). */
  private readonly rounds = new Map<string, Set<string>>()

  /** Record one isolated-generation exchange (`personaKey` names its isolated round) in its round's scope. */
  observe(
    x: SelfPrincipalExchange & { readonly personaKey: string },
    response: { readonly body: string; readonly mediaType: string },
    host: Pick<CustodyHost, 'event'>,
  ): void {
    const isolatedKey = isolatedKeyOf(x, x.personaKey)
    if (isolatedKey === null) return
    const rounds = this.rounds.get(x.runKey) ?? new Set<string>()
    rounds.add(isolatedKey)
    this.rounds.set(x.runKey, rounds)
    this.ledger.observe({ ...x, runKey: roundScope(x.runKey, isolatedKey) }, response, host)
  }

  /** Every persona's attested own principal id on round `isolatedKey`'s isolated generations of run `runKey`. */
  roundPrincipalIds(runKey: string, isolatedKey: string): ReadonlySet<string> {
    return this.ledger.attestedPrincipalIds(roundScope(runKey, isolatedKey))
  }

  /** The own-principal mutation veto over ids `handle`'s isolated generations attested in any round of the run. */
  ownPrincipalMutationDenial(
    runKey: string,
    handle: string,
    method: string,
    pathname: string,
  ): string | null {
    for (const isolatedKey of this.rounds.get(runKey) ?? []) {
      const scope = roundScope(runKey, isolatedKey)
      const denial = this.ledger.ownPrincipalMutationDenial(scope, handle, method, pathname)
      if (denial !== null) return denial
    }
    return null
  }

  /** Whether `pathname` names any persona's isolated-attested own principal id of run `runKey` (any round). */
  principalAddressedBy(runKey: string, pathname: string): SharedPrincipalAddress {
    for (const isolatedKey of this.rounds.get(runKey) ?? []) {
      const address = this.ledger.sharedPrincipalAddressedBy(
        roundScope(runKey, isolatedKey),
        pathname,
      )
      if (address.kind === 'addressed') return address
    }
    return UNADDRESSED_SHARED_PRINCIPAL
  }

  disposeRun(runKey: string): void {
    this.ledger.disposeRun(runKey)
    this.rounds.delete(runKey)
  }
}
