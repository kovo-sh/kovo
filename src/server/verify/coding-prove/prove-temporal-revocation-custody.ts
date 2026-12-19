/**
 * C104a W1: broker wire-auth custody for a vault-scrubbed `temporal_revocation` round (`layer: verify`). The fact log
 * records a persona's vault credential as a placeholder, so two distinct credentials of one persona (the revoked grant
 * G0 and a re-minted session) can share one scrubbed `cookie` / `authorization` text, and the kernel's binding
 * comparison over those planes would read them as the same grant. The broker's run-scoped HMAC atoms
 * (`HostWireAuthCustody.wireCredentialAtoms`) still tell them apart: a scrubbed round settles only when every arm
 * carries projected custody and every arm of one persona (except the sibling-grant arm, a different grant by design)
 * rode the identical `cookie` / `authorization` atom set, so equal scrubbed planes mean equal credentials. The
 * `fresh_login_denied` login pair is its own binding group: the kernel compares the granted and the denied login only
 * with each other (one identical login request) and binds the granted login's mint to the baseline through its own
 * HMAC custody, so a login sent before its session existed never splits the persona's session arms, while the pair
 * itself must still ride one atom set and carry custody. Anything else fails closed as a host gap (never a refutation).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'

/** The kernel's binding planes: the `authorization` header and every cookie (`temporal-revocation.ts`). */
const bindingAtom = (a: WireCredentialAtom): boolean =>
  a.carrier === 'cookie' || (a.carrier === 'header' && a.name === 'authorization')

/** Canonical (sorted) binding atom set one wire carried. */
const bindingKey = (atoms: readonly WireCredentialAtom[]): string =>
  JSON.stringify(
    atoms
      .filter(bindingAtom)
      .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac]))
      .sort(),
  )

export interface TemporalCustodyGap {
  readonly code:
    | 'temporal_revocation_credential_plane_scrubbed'
    | 'temporal_revocation_credential_binding_diverged'
  readonly hint: string
}

interface CustodyArmRef {
  readonly exchangeId: string
  readonly actorPersona: string | null
}

/** Which arms custody compares with which (module doc). */
interface TemporalCustodyPartition<R extends string> {
  /** A different grant by design (the post-revocation re-login): never compared. */
  readonly sibling: R
  /** The `fresh_login_denied` pair: compared only with each other, never with the persona's session arms. */
  readonly loginPair: readonly R[]
}

type BindingGroup =
  | { readonly kind: 'persona'; readonly persona: string }
  | { readonly kind: 'login_pair' }

const groupKey = (g: BindingGroup): string =>
  JSON.stringify(g.kind === 'persona' ? [g.kind, g.persona] : [g.kind])
const groupLabel = (g: BindingGroup): string =>
  g.kind === 'login_pair'
    ? "the role:'freshLoginGranted' / role:'freshLoginDenied' login pair"
    : g.persona || 'anonymous'

/**
 * `null` when no arm's plane is vault-scrubbed, or when broker custody proves every binding group (each persona's
 * session arms, and the fresh-login pair) rode one binding atom set; else the host gap (module doc).
 */
export function scrubbedPlaneCustodyGap<R extends string>(
  arms: ReadonlyMap<R, CustodyArmRef>,
  partition: TemporalCustodyPartition<R>,
  factOf: (exchangeId: string) => Readonly<HostExchangeFact> | undefined,
): TemporalCustodyGap | null {
  const facts = [...arms].map(([role, arm]) => ({ role, arm, fact: factOf(arm.exchangeId) }))
  if (!facts.some(f => f.fact?.requestPlaneVaultScrubbed === true)) return null
  const unattested = facts.filter(f => f.fact?.wireAuthCustody === undefined)
  if (unattested.length > 0)
    return {
      code: 'temporal_revocation_credential_plane_scrubbed',
      hint:
        `the wire record of ${unattested.map(f => f.arm.exchangeId).join(', ')} carries no broker credential ` +
        'custody beside a vault-scrubbed request plane, so the replayed binding cannot be compared with the revoked one.',
    }
  const groups = new Map<string, { readonly group: BindingGroup; readonly keys: Set<string> }>()
  for (const { role, arm, fact } of facts) {
    if (role === partition.sibling) continue
    const group: BindingGroup = partition.loginPair.includes(role)
      ? { kind: 'login_pair' }
      : { kind: 'persona', persona: arm.actorPersona ?? '' }
    const entry = groups.get(groupKey(group)) ?? { group, keys: new Set<string>() }
    entry.keys.add(bindingKey(fact!.wireAuthCustody!.wireCredentialAtoms))
    groups.set(groupKey(group), entry)
  }
  const diverged = [...groups.values()].filter(g => g.keys.size > 1).map(g => groupLabel(g.group))
  if (diverged.length === 0) return null
  return {
    code: 'temporal_revocation_credential_binding_diverged',
    hint:
      `broker custody shows ${diverged.join(', ')} riding different credentials across the revocation arms behind ` +
      'one vault-scrubbed plane (a re-minted session is not the revoked grant): send every session arm but ' +
      "role:'loginRepeat' on the same session, and both fresh logins as one identical login request.",
  }
}
