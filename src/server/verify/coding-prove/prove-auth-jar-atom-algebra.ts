/**
 * Pure wire-set algebra over one `kovo.jar()` instance's broker-projected credential atoms (`layer: verify`).
 *
 * A pre-login bootstrap hop (e.g. a CSRF cookie endpoint) may mint a cookie inside the jar that later rides the
 * unauthenticated `before` read and the login `probe`. Such pre-probe atoms are tolerated with zero cookie-name
 * wordlists iff each was minted inside this jar by a hop that carried no vault value (never a login replay) and rode
 * the unauthenticated `before` read; the `after` read must then carry >= 1 strictly new atom, and every atom it
 * carries beyond the pre-probe set must be minted by `probe`. Any other atom fails closed.
 */
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'

/** One recorded hop on the jar: atoms it presented, Set-Cookie transitions it received, and vault custody. */
export interface JarWireHop {
  readonly presented: readonly WireCredentialAtom[]
  readonly transitions: readonly SetCookieTransition[]
  /** True iff the hop carried a host-substituted vault value or a vault persona binding (a login replay). */
  readonly vaultReplay: boolean
}

/** Closed set of atom-algebra gaps (a subset of `AuthJarTransitionGapReason`). */
export type JarAtomAlgebraGap =
  | 'blocked_read_has_session'
  | 'pre_probe_jar_not_credential_free'
  | 'probe_minted_no_credential'
  | 'after_missing_probe_credential'
  | 'after_carries_non_probe_credential'

export type JarAtomAlgebraSeal =
  | { readonly kind: 'attested'; readonly carriedMinted: readonly WireCredentialAtom[] }
  | { readonly kind: 'unattested'; readonly reason: JarAtomAlgebraGap; readonly detail: string }

const atomKey = (carrier: string, name: string, valueHmac: string): string =>
  `${carrier}\0${name}\0${valueHmac}`

/** Final minted cookies of a response: a cookie minted then cleared in the same response is not minted. */
export function finalMintedCookiesOf(
  transitions: readonly SetCookieTransition[],
): Map<string, WireBindingHmac> {
  const byName = new Map<string, WireBindingHmac>()
  for (const t of transitions) {
    if (t.kind === 'cleared') byName.delete(t.name)
    else if (t.valueHmac.length > 0) byName.set(t.name, t.valueHmac)
  }
  return byName
}

/**
 * The first atom of `atoms` that is NOT a bootstrap atom of the jar after replaying `priorHops` (in jar order): a
 * bootstrap atom is a cookie whose current jar value was minted by a hop with no vault replay. `null` = all bootstrap.
 */
export function firstNonBootstrapAtom(
  priorHops: readonly JarWireHop[],
  atoms: readonly WireCredentialAtom[],
): WireCredentialAtom | null {
  const jar = new Map<string, { readonly valueHmac: WireBindingHmac; readonly vault: boolean }>()
  for (const hop of priorHops) {
    for (const t of hop.transitions) {
      if (t.kind === 'cleared') jar.delete(t.name)
      else if (t.valueHmac.length > 0)
        jar.set(t.name, { valueHmac: t.valueHmac, vault: hop.vaultReplay })
    }
  }
  for (const a of atoms) {
    const held = jar.get(a.name)
    if (a.carrier !== 'cookie' || !held || held.valueHmac !== a.valueHmac || held.vault) return a
  }
  return null
}

/** Seal the `before -> probe -> after` atom algebra on one jar; `priorHops` are the jar hops strictly before `before`. */
export function sealJarAtomAlgebra(input: {
  readonly priorHops: readonly JarWireHop[]
  readonly before: readonly WireCredentialAtom[]
  readonly probe: Pick<JarWireHop, 'presented' | 'transitions'>
  readonly after: readonly WireCredentialAtom[]
}): JarAtomAlgebraSeal {
  const { priorHops, before, probe, after } = input
  const gap = (reason: JarAtomAlgebraGap, detail: string): JarAtomAlgebraSeal => ({
    kind: 'unattested',
    reason,
    detail,
  })
  const stray = firstNonBootstrapAtom(priorHops, before)
  if (stray) {
    return gap(
      'blocked_read_has_session',
      `beforeRead carried ${stray.carrier} "${stray.name}" not minted by a vault-free hop earlier on this jar`,
    )
  }
  const preProbe = new Set(before.map(a => atomKey(a.carrier, a.name, a.valueHmac)))
  const unridden = probe.presented.find(a => !preProbe.has(atomKey(a.carrier, a.name, a.valueHmac)))
  if (unridden) {
    return gap(
      'pre_probe_jar_not_credential_free',
      `probe carried ${unridden.carrier} "${unridden.name}" that did not ride beforeRead`,
    )
  }
  const minted = finalMintedCookiesOf(probe.transitions)
  for (const [name, hmac] of minted) {
    if (preProbe.has(atomKey('cookie', name, hmac))) minted.delete(name)
  }
  if (minted.size === 0) {
    return gap('probe_minted_no_credential', 'probe minted no strictly new Set-Cookie credential')
  }
  const fresh = after.filter(a => !preProbe.has(atomKey(a.carrier, a.name, a.valueHmac)))
  if (fresh.some(a => a.carrier !== 'cookie')) {
    return gap('after_carries_non_probe_credential', 'afterRead carried a non-cookie credential')
  }
  const carriedMinted = fresh.filter(a => minted.get(a.name) === a.valueHmac)
  if (carriedMinted.length === 0) {
    return gap(
      'after_missing_probe_credential',
      'afterRead did not carry any credential minted by probe',
    )
  }
  if (carriedMinted.length !== fresh.length) {
    return gap(
      'after_carries_non_probe_credential',
      'afterRead carried a cookie neither pre-probe nor minted by probe',
    )
  }
  return { kind: 'attested', carriedMinted }
}
