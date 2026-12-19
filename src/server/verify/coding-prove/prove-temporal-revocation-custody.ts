/**
 * C104a W1: broker wire-auth custody for a vault-scrubbed `temporal_revocation` round (`layer: verify`). The fact log
 * records a persona's vault credential as a placeholder, so two distinct credentials of one persona (the revoked grant
 * G0 and a re-minted session) can share one scrubbed `cookie` / `authorization` text, and the kernel's binding
 * comparison over those planes would read them as the same grant. The broker's run-scoped HMAC atoms
 * (`HostWireAuthCustody.wireCredentialAtoms`) still tell them apart: a scrubbed round settles only when every arm
 * carries projected custody and every arm of one persona (except the sibling-grant arm, a different grant by design)
 * rode the identical `cookie` / `authorization` atom set, so equal scrubbed planes mean equal credentials. Anything
 * else fails closed as a host gap (never a refutation).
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

/**
 * `null` when no arm's plane is vault-scrubbed, or when broker custody proves every same-persona arm (but `sibling`)
 * rode one binding atom set; else the host gap (module doc).
 */
export function scrubbedPlaneCustodyGap<R extends string>(
  arms: ReadonlyMap<R, CustodyArmRef>,
  sibling: R,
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
  const byPersona = new Map<string, Set<string>>()
  for (const { role, arm, fact } of facts) {
    if (role === sibling) continue
    const persona = arm.actorPersona ?? ''
    const keys = byPersona.get(persona) ?? new Set<string>()
    keys.add(bindingKey(fact!.wireAuthCustody!.wireCredentialAtoms))
    byPersona.set(persona, keys)
  }
  const diverged = [...byPersona].filter(([, keys]) => keys.size > 1).map(([persona]) => persona)
  if (diverged.length === 0) return null
  return {
    code: 'temporal_revocation_credential_binding_diverged',
    hint:
      `broker custody shows ${diverged.map(p => p || 'anonymous').join(', ')} riding different credentials across ` +
      'the revocation arms behind one vault-scrubbed plane (a re-minted session is not the revoked grant): send every ' +
      "arm but role:'loginRepeat' on the same session.",
  }
}
