/**
 * A persona read that presents ONE of its vault credentials alone (`BrokerHttpRequest.hostOnlyVaultAtom`, host-only;
 * recall-a86a57f88a). A login that sets several cookies sends them all on every read, so a denied anonymous replay does
 * not say which of them the target checks. Sent alone, one credential's answer is its own. Pure: the exchange layers
 * (`broker-exchange-h1.ts`, `broker-exchange-hop-custody.ts`) write the result onto the hop.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../run-status.ts'
import type { HopCookieBinding } from './broker-hop-cookie-merge.ts'
import type { BrokerHttpRequest, HostOnlyVaultAtom } from './broker-types.ts'

/**
 * The persona headers a lone-atom hop stages: the atom's own header, or none. The `Cookie` header is always kept, for
 * the session-sharing check compares it whole; {@link vaultAtomBindingOf} then decides which cookie is sent.
 */
export function vaultAtomPersonaHeaders(
  headers: Readonly<Record<string, string>> | undefined,
  atom: HostOnlyVaultAtom,
): Record<string, string> {
  const kept = (name: string): boolean =>
    name === 'cookie' || (atom.carrier === 'header' && name === atom.name.toLowerCase())
  return Object.fromEntries(
    Object.entries(headers ?? {}).filter(([name]) => kept(name.toLowerCase())),
  )
}

/** The cookies a lone-atom hop sends (at most the atom), or why the hop cannot be sent. */
export type VaultAtomBinding =
  | { readonly kind: 'bound'; readonly binding: HopCookieBinding }
  | { readonly kind: 'refused'; readonly why: string }

const bound = (cookies: readonly (readonly [string, string])[]): VaultAtomBinding => ({
  kind: 'bound',
  binding: {
    mergedCookies: new Map(cookies),
    jarCookieNames: [],
    vaultCookieNames: cookies.map(([name]) => name),
  },
})

/** Resolve `atom` in the hop's own vault credential. Jar cookies never ride, not even a rotation of the atom. */
export function vaultAtomBindingOf(
  req: Pick<
    BrokerHttpRequest,
    'hostCookieSlotSwap' | 'pinnedJarSnapshot' | 'authMutation' | 'csrfBind'
  >,
  atom: HostOnlyVaultAtom,
  hop: {
    readonly method: string
    readonly vaultCookies: ReadonlyMap<string, string>
    /** The persona's credential headers (`undefined`: the hop carries no persona). */
    readonly personaHeaders: Readonly<Record<string, string>> | undefined
  },
): VaultAtomBinding {
  const refused = (why: string): VaultAtomBinding => ({ kind: 'refused', why })
  if (!isReplaySafeReadMethod(hop.method)) return refused('the hop is not a replay-safe read')
  if (req.hostCookieSlotSwap || req.pinnedJarSnapshot || req.authMutation || req.csrfBind)
    return refused('the hop binds another credential')
  const missing = 'the persona vault does not hold it on this hop'
  switch (atom.carrier) {
    case 'cookie': {
      const value = hop.vaultCookies.get(atom.name)
      return value ? bound([[atom.name, value]]) : refused(missing)
    }
    case 'header':
      return atom.name.toLowerCase() !== 'cookie' && headerCI(hop.personaHeaders, atom.name)
        ? bound([])
        : refused(missing)
    default:
      return assertNever(atom.carrier, 'HostOnlyVaultAtom carrier')
  }
}
