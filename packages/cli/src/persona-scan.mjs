// Test accounts ("personas") as the CLI shows and picks them: the public view of `projectData().personas` and the
// handle/id resolution shared by `kovo persona …` and `kovo scan --persona`. Leaf module: no I/O.

/**
 * @typedef {{ id: string, handle: string, roleLabel: string, tenantRef: string | null, privilege: string | null,
 *   authKind: string, adapter: string | null, originAllowlist: string[] }} PersonaView
 *   `adapter` is the stored login adapter (`browser_session`, `json`, `imported`), null for cookie/bearer/header
 * @typedef {{ kind: 'resolved', personas: PersonaView[] } | { kind: 'unknown', refs: string[] }} PersonaResolution
 * @typedef {'cross_tenant' | 'privilege'} PersonaPair
 * @typedef {{ kind: 'covered', pairs: PersonaPair[] }
 *   | { kind: 'thin', pairs: PersonaPair[], missing: PersonaPair[], hint: string }} PersonaCoverage
 * @typedef {{ kind: 'planned', approvedIds: string[], tier: 0 | 1 | 2 | 3 | undefined,
 *     summary: { approved: string[], available: PersonaView[], coverage: PersonaCoverage } }
 *   | { kind: 'usage', message: string, hint: string }} ScanPersonaPlan
 */

/**
 * The secret-free view of one persona the server returned (`PublicPersona`): never credentials or login emails.
 * @param {any} p @returns {PersonaView}
 */
export function personaView(p) {
  return {
    id: String(p?.id ?? ''),
    handle: String(p?.handle ?? ''),
    roleLabel: String(p?.roleLabel ?? ''),
    tenantRef: typeof p?.tenantRef === 'string' ? p.tenantRef : null,
    privilege: typeof p?.privilege === 'string' ? p.privilege : null,
    authKind: String(p?.authKind ?? ''),
    adapter: typeof p?.loginConfig?.adapter === 'string' ? p.loginConfig.adapter : null,
    originAllowlist: Array.isArray(p?.originAllowlist) ? p.originAllowlist.map(String) : [],
  }
}

/** @param {any} detail `projectData()` result, or null for a project that does not exist yet @returns {PersonaView[]} */
export function personaViews(detail) {
  return (Array.isArray(detail?.personas) ? detail.personas : []).map(personaView)
}

/**
 * Resolve each `<handle|id>` to one of the project's personas (exact id or handle match), deduplicated in input order.
 * @param {PersonaView[]} personas @param {string[]} refs @returns {PersonaResolution}
 */
export function resolvePersonaRefs(personas, refs) {
  const picked = new Map()
  const unknown = []
  for (const ref of refs) {
    const hit = personas.find(p => p.id === ref || p.handle === ref)
    if (hit === undefined) unknown.push(ref)
    else picked.set(hit.id, hit)
  }
  return unknown.length ? { kind: 'unknown', refs: unknown } : { kind: 'resolved', personas: [...picked.values()] }
}

const COVERAGE_HINT = Object.freeze({
  empty: 'No test accounts: add two in different tenants (three when the app has roles: an admin and a member in '
    + 'one tenant, a member in another) and pass each with --persona.',
  cross_tenant: 'Add a test account in another tenant (kovo persona add --tenant <other-tenant> ...) so Kovo can test '
    + 'cross-tenant access; in an app without tenants, give each user its own --tenant.',
  privilege: 'Add a test account with a different --privilege in the same --tenant as an existing one so Kovo can '
    + 'test access between roles.',
})

/**
 * The comparison pairs a persona set covers, from the attested `tenantRef` and `privilege` fields only (the topology
 * the lab seeding reports): `cross_tenant` = two personas with different tenants; `privilege` = two personas in one
 * tenant with different privileges. A persona without a tenant joins no pair, and one without a privilege joins no
 * privilege pair. `privilege` counts as missing only when the set itself shows roles (two different privileges) and
 * no tenant holds two of them. Advisory: it never blocks a scan.
 * @param {PersonaView[]} personas @returns {PersonaCoverage}
 */
export function personaCoverage(personas) {
  const attributed = personas.filter(p => p.tenantRef !== null)
  let crossTenant = false
  let privilege = false
  attributed.forEach((a, i) => {
    for (const b of attributed.slice(i + 1)) {
      if (a.tenantRef !== b.tenantRef) crossTenant = true
      else if (a.privilege !== null && b.privilege !== null && a.privilege !== b.privilege) privilege = true
    }
  })
  const hasRoles = new Set(personas.map(p => p.privilege).filter(p => p !== null)).size > 1
  /** @type {PersonaPair[]} */
  const pairs = [...(crossTenant ? ['cross_tenant'] : []), ...(privilege ? ['privilege'] : [])]
  /** @type {PersonaPair[]} */
  const missing = [...(crossTenant ? [] : ['cross_tenant']), ...(hasRoles && !privilege ? ['privilege'] : [])]
  if (!missing.length) return { kind: 'covered', pairs }
  const hint = personas.length ? missing.map(m => COVERAGE_HINT[m]).join(' ') : COVERAGE_HINT.empty
  return { kind: 'thin', pairs, missing, hint }
}

/**
 * `kovo scan --persona …`: the persona ids to approve and the capability tier to request. Signing in needs tier 2 or 3
 * (the server drops personas below tier 2), so personas raise an unset tier to 2 like the dashboard does, and an
 * explicit `--tier 0|1` with personas is refused instead of silently scanning signed out.
 * @param {{ projectId: string | null, detail: any, refs: string[], tier: number | undefined }} input
 * @returns {ScanPersonaPlan}
 */
export function planScanPersonas({ projectId, detail, refs, tier }) {
  const available = personaViews(detail)
  const asTier = /** @type {0 | 1 | 2 | 3 | undefined} */ (tier)
  if (!refs.length) {
    return { kind: 'planned', approvedIds: [], tier: asTier, summary: { approved: [], available, coverage: personaCoverage([]) } }
  }
  if (projectId === null) {
    return {
      kind: 'usage',
      message: '--persona needs a project that already has test accounts: pass --project <id>, or run kovo scan in the '
        + 'repo of a lab Kovo booted. Add accounts with kovo persona add.',
      hint: 'kovo persona list --json',
    }
  }
  const resolved = resolvePersonaRefs(available, refs)
  if (resolved.kind === 'unknown') {
    const known = available.map(p => p.handle).join(', ') || 'none yet'
    return {
      kind: 'usage',
      message: `Unknown persona ${resolved.refs.join(', ')} in project ${projectId} (its personas: ${known}).`,
      hint: `kovo persona list --project ${projectId} --json`,
    }
  }
  if (tier === 0 || tier === 1) {
    return {
      kind: 'usage',
      message: `--persona signs in, which needs --tier 2 or 3 (got --tier ${tier}). Drop --tier, or pass --tier 2.`,
      hint: `kovo scan --project ${projectId} ${refs.map(r => `--persona ${r}`).join(' ')} --json`,
    }
  }
  return {
    kind: 'planned',
    approvedIds: resolved.personas.map(p => p.id),
    tier: asTier ?? 2,
    summary: { approved: resolved.personas.map(p => p.handle), available, coverage: personaCoverage(resolved.personas) },
  }
}
