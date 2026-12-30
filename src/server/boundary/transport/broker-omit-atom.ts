/**
 * A hop sent without some of its own credentials (`BrokerHttpRequest.hostOmitCredentialAtoms`, host-only). The hop is
 * built whole, its anti-forgery binding included, and the named credentials are taken off last, so it differs from the
 * whole request in those credentials alone. The answer then says whether the target needs them. Pure: the exchange
 * layer (`broker-exchange-h1.ts`) writes the result onto the hop.
 */
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { RuntimeHostOmitCredentialAtom } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { HopCookieBinding } from './broker-hop-cookie-merge.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { VaultStampedAtom } from './wire-auth-atoms.ts'

/** One credential a hop leaves out, by its wire slot (header names match in any case). */
export type HostOmitCredentialAtom = RuntimeHostOmitCredentialAtom

const slotOf = ({ carrier, name }: HostOmitCredentialAtom): string =>
  `${carrier}\0${carrier === 'header' ? name.toLowerCase() : name}`

const namesOf = (
  omit: readonly HostOmitCredentialAtom[],
  carrier: HostOmitCredentialAtom['carrier'],
): ReadonlySet<string> =>
  new Set(
    omit
      .filter(a => a.carrier === carrier)
      .map(a => (carrier === 'header' ? a.name.toLowerCase() : a.name)),
  )

/** Why `req` may not leave out the credentials it names (`null`: it may, or it names none). */
export function atomOmissionRefusal(
  req: Pick<
    BrokerHttpRequest,
    | 'authMutation'
    | 'disableAutoReauth'
    | 'hostCookieSlotSwap'
    | 'hostOmitCredentialAtoms'
    | 'hostOnlyVaultAtom'
    | 'session'
  >,
  /** The caller prepared the exchange itself (a batch or a race burst): its whole request is already admitted. */
  preAdmitted: boolean,
): string | null {
  const omit = req.hostOmitCredentialAtoms
  if (omit === undefined) return null
  if (omit.length === 0) return 'it names no credential'
  if (new Set(omit.map(slotOf)).size !== omit.length) return 'it names one credential twice'
  if (req.hostOnlyVaultAtom || req.hostCookieSlotSwap || req.authMutation)
    return 'the hop changes another credential'
  if (sessionScopeOf(req.session)?.kind !== 'frozen_jar')
    return 'the hop does not ride a frozen_jar session'
  if (req.disableAutoReauth !== true) return 'the hop may sign in again'
  return preAdmitted ? 'the hop was admitted whole' : null
}

/**
 * `req` without the query credentials it leaves out, every other byte of its target kept. Admission then judges the
 * target that is sent. A name the query lacks stays for {@link withheldAtomsOf} to refuse.
 */
export function withoutOmittedQuery(req: BrokerHttpRequest): BrokerHttpRequest {
  const names = namesOf(req.hostOmitCredentialAtoms ?? [], 'query')
  const at = req.pathAndQuery.indexOf('?')
  if (names.size === 0 || at < 0) return req
  const kept = req.pathAndQuery
    .slice(at + 1)
    .split('&')
    .filter(pair => ![...new URLSearchParams(`&${pair}`).keys()].some(name => names.has(name)))
  const path = req.pathAndQuery.slice(0, at)
  return { ...req, pathAndQuery: kept.length === 0 ? path : `${path}?${kept.join('&')}` }
}

/** What is left of a hop's credentials, or why the hop cannot be sent. */
export type AtomOmission =
  | {
      readonly kind: 'withheld'
      readonly cookies: HopCookieBinding
      /** The `Cookie` header left (`null`: none). */
      readonly cookieHeader: string | null
      /** Lowercased names of the headers to take off. */
      readonly headerNames: ReadonlySet<string>
      /** The one credential left out; `null` when several were. */
      readonly livenessAblatedAtomHmac: WireBindingHmac | null
    }
  | { readonly kind: 'refused'; readonly why: string }

/** Take `omit` off a whole hop. Each must be exactly one of the credentials (`atoms`) the hop would have sent. */
export function withheldAtomsOf(
  omit: readonly HostOmitCredentialAtom[],
  hop: {
    readonly atoms: readonly VaultStampedAtom[]
    readonly cookies: HopCookieBinding
    readonly cookieHeader: string
  },
): AtomOmission {
  const withheld: VaultStampedAtom[] = []
  for (const slot of omit) {
    const [atom, ...others] = hop.atoms.filter(a => slotOf(a) === slotOf(slot))
    if (atom === undefined || others.length > 0) {
      const why = atom === undefined ? 'does not carry it' : 'carries it more than once'
      return { kind: 'refused', why: `the hop ${why} (${slot.carrier} "${slot.name}")` }
    }
    withheld.push(atom)
  }
  const cookieNames = namesOf(omit, 'cookie')
  const rides = (name: string): boolean => !cookieNames.has(name)
  const pairs = hop.cookieHeader
    .split(';')
    .map(pair => pair.trim())
    .filter(pair => pair !== '' && rides(pair.split('=', 1)[0]!.trim()))
  return {
    kind: 'withheld',
    cookies: {
      mergedCookies: new Map([...hop.cookies.mergedCookies].filter(([name]) => rides(name))),
      jarCookieNames: hop.cookies.jarCookieNames.filter(rides),
      vaultCookieNames: hop.cookies.vaultCookieNames.filter(rides),
    },
    cookieHeader: pairs.length === 0 ? null : pairs.join('; '),
    headerNames: namesOf(omit, 'header'),
    livenessAblatedAtomHmac: withheld.length === 1 ? withheld[0]!.valueHmac : null,
  }
}
