// Test accounts ("personas") as the CLI shows and picks them: the public view of `projectData().personas` and the
// handle/id resolution shared by `kovo persona …` and `kovo scan --persona`. Leaf module: no I/O.

/**
 * @typedef {{ id: string, handle: string, roleLabel: string, tenantRef: string | null, privilege: string | null,
 *   authKind: string, adapter: string | null, originAllowlist: string[] }} PersonaView
 *   `adapter` is the stored login adapter (`browser_session`, `json`, `imported`), null for cookie/bearer/header
 * @typedef {{ kind: 'resolved', personas: PersonaView[] } | { kind: 'unknown', refs: string[] }} PersonaResolution
 * @typedef {{ kind: 'planned', approvedIds: string[], tier: 0 | 1 | 2 | 3 | undefined,
 *     summary: { approved: string[], available: PersonaView[] } }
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
  if (!refs.length) return { kind: 'planned', approvedIds: [], tier: asTier, summary: { approved: [], available } }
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
    summary: { approved: resolved.personas.map(p => p.handle), available },
  }
}
