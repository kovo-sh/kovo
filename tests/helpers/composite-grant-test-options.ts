/**
 * Composite-verify options for the composite-receipt parity replays, derived from a run `Grant` (test support only:
 * the host has no production caller). Owner/admin personas are always forbidden shortcuts, never attackers, and
 * R4-H-6 account aliases group only host-attested sessions of one account.
 */
import { createHash } from 'node:crypto'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import type { CompositeVerifyOptions } from '../../src/server/composite-receipt.ts'
import { parsePersonaPrivilegeProfile } from '../../src/server/composite-terminal.ts'
import { parseRoleMemberships, resolvePersonaIdentity } from '../../src/server/oracle-invariants.ts'

/** One persona's host-declared role-label memberships: canonical `role:tenant` key (>= 2 tenants) + tenant set. */
interface PersonaMembershipProfile {
  readonly key: string
  readonly tenants: ReadonlySet<string>
}

/**
 * The ONE shared membership parser for grant personas (account aliasing and cross-tenant owner tenant span):
 * `key` is the sorted `role:tenant` token set when the label declares >= 2 tenants (else `''`), `tenants` the
 * normalized tenant set of the authoritative privilege profile.
 */
function personaMembershipProfile(
  handle: string,
  roleLabel: string | null | undefined,
): PersonaMembershipProfile {
  const label = roleLabel ?? '',
    prof = parsePersonaPrivilegeProfile(handle, null, label)
  if (prof.allTenants.size < 2) return { key: '', tenants: prof.allTenants }
  const toks = new Set(
    parseRoleMemberships(label)
      .filter(m => m.role && m.tenant)
      .map(m => `${m.role}:${m.tenant!.trim().toLowerCase()}`),
  )
  for (const m of label.matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)) {
    for (const raw of m[1]!
      .split(',')
      .map(s => s.trim())
      .filter(Boolean)) {
      const kv = /^([a-z0-9_.-]{1,40})[:@]([a-z0-9_.:-]{1,64})$/i.exec(raw)
      if (kv) toks.add(`${kv[1]!.toLowerCase()}:${kv[2]!.toLowerCase()}`)
    }
  }
  return { key: [...toks].sort().join(','), tenants: prof.allTenants }
}

/**
 * R4-H-6: Host-attested canonical account grouping for multi-membership session aliases. Personas that share
 * one normalized `loginConfig.email`, or a `<base>__<tenant>` sibling session whose base persona carries the exact
 * same >= 2-tenant `memberships` profile (and no conflicting email), are ONE account. A group that would join two
 * distinct non-empty emails is never aliased. The canonical handle is the one without a `__` suffix, then the
 * shortest, then the lexicographically first. Returns `undefined` unless at least one non-identity alias exists.
 */
function deriveAccountAliases(
  personas: NonNullable<Grant['personas']>,
): Record<string, string> | undefined {
  const handles = [...personas.keys()].filter(
    h => !/^(?:__proto__|constructor|prototype)$/i.test(h.trim()),
  )
  const parent = new Map(handles.map(h => [h, h]))
  const emailOf = (h: string): string =>
    personas.get(h)?.loginConfig?.email?.trim().toLowerCase() || ''
  const compEmail = new Map(handles.map(h => [h, emailOf(h)]))
  const find = (h: string): string => {
    let r = h
    while (parent.get(r) !== r) r = parent.get(r)!
    return r
  }
  const union = (a: string, b: string): void => {
    const ra = find(a),
      rb = find(b)
    if (ra === rb) return
    const ea = compEmail.get(ra) || '',
      eb = compEmail.get(rb) || ''
    if (ea && eb && ea !== eb) return
    parent.set(ra, rb)
    if (ea && !eb) compEmail.set(rb, ea)
  }
  const membershipInfo = (h: string): PersonaMembershipProfile =>
    personaMembershipProfile(h, personas.get(h)?.roleLabel)
  const byEmail = new Map<string, string>()
  for (const h of handles) {
    const email = emailOf(h),
      first = email ? byEmail.get(email) : undefined
    if (first) union(h, first)
    else if (email) byEmail.set(email, h)
  }
  for (const h of handles) {
    for (let i = h.indexOf('__'); i > 0; i = h.indexOf('__', i + 1)) {
      const base = h.slice(0, i),
        suf = h.slice(i + 2).toLowerCase(),
        sufBase = suf.replace(/[-_]\d+$/, '')
      const ea = emailOf(h),
        eb = emailOf(base),
        info = membershipInfo(h),
        ref = personas.get(h)?.tenantRef?.trim().toLowerCase()
      if (!personas.has(base) || !/^[a-z0-9][a-z0-9._-]*$/i.test(suf)) continue
      if (
        !info.tenants.has(suf) &&
        !info.tenants.has(sufBase) &&
        !(ref && (suf === ref || sufBase === ref))
      )
        continue
      if (info.key && info.key === membershipInfo(base).key && (!ea || !eb || ea === eb)) {
        union(h, base)
        break
      }
    }
  }
  const groups = new Map<string, string[]>()
  for (const h of handles) groups.set(find(h), [...(groups.get(find(h)) ?? []), h])
  const pairs: Array<[string, string]> = []
  for (const members of groups.values()) {
    if (members.length < 2 || new Set(members.map(emailOf).filter(Boolean)).size > 1) continue
    const canonical = [...members].sort(
      (a, b) =>
        Number(a.includes('__')) - Number(b.includes('__')) ||
        a.length - b.length ||
        (a < b ? -1 : a > b ? 1 : 0),
    )[0]!
    for (const h of members) pairs.push([h, canonical])
  }
  return pairs.some(([h, c]) => h !== c) ? Object.fromEntries(pairs) : undefined
}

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
