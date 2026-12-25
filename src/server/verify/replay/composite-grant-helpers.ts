/**
 * Composite-verify grant helpers (Council #38 W0 leaf extract from `verify/script/agent-script-proof.ts`).
 *
 * Derives `CompositeVerifyOptions` persona lists from a run `Grant`; owner/admin personas are always forbidden
 * shortcuts, never attackers. Consumed by live agent-script proofs, the oracle tool
 * handlers, the trace-proof compiler, and the remediation Gate-6 patch retest, so it lives beside the replay
 * verifier rather than inside the legacy script runner.
 */
import { createHash } from 'node:crypto'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { CompositeVerifyOptions } from '../../composite-receipt.ts'
import { parsePersonaPrivilegeProfile } from '../../composite-terminal.ts'
import { resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { deriveAccountAliases } from './composite-grant-account-aliases.ts'

interface GrantPersonaCandidate {
  readonly handle: string
  readonly privilege?: string | null
  readonly roleLabel?: string | null
  readonly tenantRef?: string | null
}

type GrantPersonaIdentity = {
  readonly privilege?: string | null | undefined
  readonly roleLabel?: string | null | undefined
  readonly tenantRef?: string | null | undefined
}

/** Grant persona -> identity-resolver input; absent identity fields stay absent (never written as `undefined`). */
function crossTenantCandidateOf(
  handle: string,
  persona: GrantPersonaIdentity,
): GrantPersonaCandidate {
  const { privilege, roleLabel, tenantRef } = persona
  return {
    handle,
    ...(privilege !== undefined ? { privilege } : {}),
    ...(roleLabel !== undefined ? { roleLabel } : {}),
    ...(tenantRef !== undefined ? { tenantRef } : {}),
  }
}

/**
 * H-11 / R4-H-6: Derive `CompositeVerifyOptions` caller/forbidden-shortcut persona lists from
 * the run's `Grant` whenever the caller did not supply explicit options. Mixed-role / dual-
 * membership personas (admin in tenant A, low-priv in tenant B) stay in `forbiddenShortcutPersonas`
 * by default (never unconditionally in `attackerPersonas`) and are recorded in
 * `dualTenantAbacPersonas` + `personaRoleLabels` so `verifyAttackerProvenance` permits them ONLY
 * when acting in a host-bound non-admin tenant under an explicit `dual_tenant_abac` oracle.
 */
export function buildCompositeVerifyOptionsFromGrant(
  grant: Pick<Grant, 'personas'> & { origin?: string; secrets?: Grant['secrets'] },
): Omit<CompositeVerifyOptions, 'signingKey'> | undefined {
  if (!grant.personas || grant.personas.size === 0) return undefined
  const attackerPersonas: string[] = [],
    forbiddenShortcutPersonas: string[] = [],
    dualTenantAbacPersonas: string[] = []
  const personaRoleLabels: Record<string, string> = {},
    personaOriginAllowlists: Record<string, readonly string[]> = {}
  const accountAliases = deriveAccountAliases(grant.personas)
  const grantSecretPrefixes = new Set<string>()
  const addSecretPrefix = (raw: unknown): void => {
    if (typeof raw !== 'string') return
    const s = raw.trim()
    if (s.length < 2) return
    grantSecretPrefixes.add(
      createHash('sha256')
        .update(s.length > 4096 ? s.slice(0, 4096) : s, 'utf8')
        .digest('hex')
        .slice(0, 12),
    )
  }
  const grantOrigin =
    typeof grant.origin === 'string' && grant.origin.trim() ? grant.origin.trim() : null
  for (const s of grant.secrets ?? []) addSecretPrefix(s?.value)
  for (const [handle, persona] of grant.personas.entries()) {
    if (persona.roleLabel?.trim()) personaRoleLabels[handle] = persona.roleLabel
    if (persona.originAllowlist !== undefined) {
      let loginOrigin: string | null = null
      if (persona.loginConfig?.loginUrl) {
        try {
          loginOrigin = new URL(persona.loginConfig.loginUrl).origin
        } catch {
          loginOrigin = null
        }
      }
      personaOriginAllowlists[handle] = [
        ...new Set([
          ...persona.originAllowlist,
          ...(grantOrigin ? [grantOrigin] : []),
          ...(persona.loginConfig?.verifyOrigin ? [persona.loginConfig.verifyOrigin] : []),
          ...(loginOrigin ? [loginOrigin] : []),
        ]),
      ]
    }
    addSecretPrefix(persona.secret)
    for (const h of persona.secretHistory ?? []) addSecretPrefix(h)
    const resolved = resolvePersonaIdentity(crossTenantCandidateOf(handle, persona))
    const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, persona.roleLabel)
    if (profile.alwaysForbidden) {
      forbiddenShortcutPersonas.push(handle)
    } else if (profile.isMixedDual) {
      forbiddenShortcutPersonas.push(handle)
      dualTenantAbacPersonas.push(handle)
    } else {
      attackerPersonas.push(handle)
    }
  }
  if (attackerPersonas.length === 0 && forbiddenShortcutPersonas.length === 0) return undefined
  return {
    ...(attackerPersonas.length ? { attackerPersonas } : {}),
    ...(forbiddenShortcutPersonas.length ? { forbiddenShortcutPersonas } : {}),
    ...(dualTenantAbacPersonas.length ? { dualTenantAbacPersonas } : {}),
    ...(Object.keys(personaRoleLabels).length ? { personaRoleLabels } : {}),
    ...(Object.keys(personaOriginAllowlists).length ? { personaOriginAllowlists } : {}),
    ...(grantSecretPrefixes.size ? { grantSecretPrefixes: [...grantSecretPrefixes] } : {}),
    ...(accountAliases ? { accountAliases } : {}),
  }
}
