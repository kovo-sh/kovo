// Test accounts ("personas") as the CLI shows and picks them: the public view of `projectData().personas` and the
// handle/id resolution shared by `kovo persona …` and `kovo scan --persona`. Leaf module: no I/O.
import { createHash } from 'node:crypto'

/**
 * @typedef {{ price: string, status: string, customer: string, subscription: string,
 *   webhooks: 'delivered' | 'failed' | 'pending' | 'none' }} PersonaEntitlement what `kovo persona subscribe` recorded:
 *   the Stripe price and subscription status, their ids, and whether the app accepted the webhooks about it
 * @typedef {{ id: string, handle: string, roleLabel: string, tenantRef: string | null, privilege: string | null,
 *   entitlement: PersonaEntitlement | null, authKind: string, adapter: string | null, originAllowlist: string[],
 *   accountKey: string | null }} PersonaView
 *   `adapter` is the stored login adapter (`browser_session`, `json`, `imported`), null for cookie/bearer/header;
 *   `accountKey` is a SHA-256 digest of the account the persona signs in as (its stored sign-in email), null when the
 *   server holds no sign-in identity for it (cookie, bearer, header and captured-session personas)
 * @typedef {{ duplicates: string[][], unconfirmed: string[] }} PersonaAccounts `duplicates`: handles that sign in as
 *   one account (counted once); `unconfirmed`: handles Kovo cannot tell apart from the others (no sign-in identity)
 * @typedef {{ kind: 'resolved', personas: PersonaView[] } | { kind: 'unknown', refs: string[] }} PersonaResolution
 * @typedef {'cross_tenant' | 'privilege' | 'entitlement'} PersonaPair
 * @typedef {{ kind: 'covered', pairs: PersonaPair[], notApplicable: PersonaPair[], accounts: PersonaAccounts,
 *     hint: string }
 *   | { kind: 'thin', pairs: PersonaPair[], missing: PersonaPair[], accounts: PersonaAccounts, hint: string }
 * } PersonaCoverage `covered`: `notApplicable` lists the pairs the set shows the app has no use for (`cross_tenant`
 *   when every account shares one tenant and roles cover `privilege`); `hint` says that and any duplicate or
 *   unconfirmed accounts ('' when there is nothing to say)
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
    entitlement: p?.entitlement ?? null,
    authKind: String(p?.authKind ?? ''),
    adapter: typeof p?.loginConfig?.adapter === 'string' ? p.loginConfig.adapter : null,
    originAllowlist: Array.isArray(p?.originAllowlist) ? p.originAllowlist.map(String) : [],
    accountKey: accountKey(p),
  }
}

/** Digest of the stored sign-in email of a login persona (exact, as the server stores it), else null. @param {any} p */
function accountKey(p) {
  const email = p?.authKind === 'login' ? p?.loginConfig?.email : undefined
  return typeof email === 'string' && email ? createHash('sha256').update(email).digest('hex') : null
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
    + 'cross-tenant access. In an app without tenants: with roles, add an account with a different --privilege in the '
    + 'same --tenant; without roles, give each user its own --tenant.',
  privilege: 'Add a test account with a different --privilege in the same --tenant as an existing one so Kovo can '
    + 'test access between roles.',
  entitlement: 'Every account has a paid plan: add one you do not subscribe (in the same --tenant, or in another when a '
    + 'plan belongs to the whole tenant) so Kovo can test that paid features are closed to free accounts.',
})
const SINGLE_TENANT_NOTE = 'Cross-tenant access is not applicable: every account is in one tenant, as in a single-tenant '
  + 'app with roles or paid plans. If the app has tenants, add a member in another tenant (kovo persona add --tenant <other-tenant> '
  + '...).'

/** The subscription statuses that give an account its paid plan. */
const PAID_STATUSES = Object.freeze(['active', 'trialing'])

/**
 * Whether an account pays, from what `kovo persona subscribe` recorded: `unknown` when the subscription is not active or
 * the app did not accept (or has not yet accepted) the webhooks about it, so the app may not have granted the plan.
 * @param {PersonaView} p @returns {'paid' | 'free' | 'unknown'}
 */
function billingOf({ entitlement }) {
  if (entitlement === null) return 'free'
  const told = entitlement.webhooks !== 'failed' && entitlement.webhooks !== 'pending'
  return told && PAID_STATUSES.includes(entitlement.status) ? 'paid' : 'unknown'
}

/**
 * The comparison pairs a persona set covers, from the attested `tenantRef` and `privilege` fields (the topology
 * the lab seeding reports) and the recorded `entitlement` only: `cross_tenant` = two personas with different tenants;
 * `privilege` = two personas in one
 * tenant with different privileges. A persona without a tenant joins no pair, and one without a privilege joins no
 * privilege pair. `privilege` counts as missing only when the set itself shows roles (two different privileges) and
 * no tenant holds two of them. Two roles in one tenant with no second tenant is a single-tenant app with roles: it
 * covers `privilege`, and `cross_tenant` is not applicable. `entitlement` = one paid and one free account, in one tenant
 * (which, like two roles, makes a single-tenant set covered) or in two (an app that bills whole tenants has no other
 * pair); it counts as missing only when the set shows a paid account and no free one. Advisory: it never blocks a scan.
 * @param {PersonaView[]} personas @returns {PersonaCoverage}
 */
export function personaCoverage(personas) {
  const accounts = distinctAccounts(personas)
  const counted = personas.filter(p => !accounts.repeats.has(p.id))
  const attributed = counted.filter(p => p.tenantRef !== null)
  let crossTenant = false
  let privilege = false
  let plansInTenant = false
  attributed.forEach((a, i) => {
    for (const b of attributed.slice(i + 1)) {
      if (a.tenantRef !== b.tenantRef) {
        crossTenant = true
        continue
      }
      if (a.privilege !== null && b.privilege !== null && a.privilege !== b.privilege) privilege = true
      const plans = [billingOf(a), billingOf(b)]
      if (plans.includes('paid') && plans.includes('free')) plansInTenant = true
    }
  })
  const hasRoles = new Set(counted.map(p => p.privilege).filter(p => p !== null)).size > 1
  const billing = new Set(counted.map(billingOf))
  const hasPaid = billing.has('paid')
  const entitlement = hasPaid && billing.has('free')
  /** @type {PersonaPair[]} */
  const pairs = [
    ...(crossTenant ? ['cross_tenant'] : []), ...(privilege ? ['privilege'] : []), ...(entitlement ? ['entitlement'] : []),
  ]
  /** @type {PersonaPair[]} */
  const missing = [
    ...(crossTenant || privilege || plansInTenant ? [] : ['cross_tenant']),
    ...(hasRoles && !privilege ? ['privilege'] : []),
    ...(hasPaid && !entitlement ? ['entitlement'] : []),
  ]
  const singleTenant = !crossTenant && (privilege || plansInTenant)
  const { duplicates, unconfirmed, note } = accounts
  const said = notes => notes.filter(Boolean).join(' ')
  if (!missing.length) {
    return { kind: 'covered', pairs, notApplicable: singleTenant ? ['cross_tenant'] : [], accounts: { duplicates, unconfirmed },
      hint: said([singleTenant ? SINGLE_TENANT_NOTE : '', note]) }
  }
  const hint = personas.length ? said([...missing.map(m => COVERAGE_HINT[m]), note]) : COVERAGE_HINT.empty
  return { kind: 'thin', pairs, missing, accounts: { duplicates, unconfirmed }, hint }
}

/**
 * Which personas are one account: the same {@link PersonaView} `accountKey` (exact sign-in identity, never a name)
 * is one account however many handles or tenants it is added under; only its first persona counts. A persona with no
 * sign-in identity cannot be told apart, so a set holding one says so instead of claiming distinct accounts.
 * @param {PersonaView[]} personas
 * @returns {{ duplicates: string[][], unconfirmed: string[], repeats: Set<string>, note: string }}
 */
function distinctAccounts(personas) {
  const byAccount = new Map()
  for (const p of personas) {
    if (typeof p.accountKey !== 'string') continue
    byAccount.set(p.accountKey, [...(byAccount.get(p.accountKey) ?? []), p])
  }
  const groups = [...byAccount.values()].filter(group => group.length > 1)
  const duplicates = groups.map(group => group.map(p => p.handle))
  const repeats = new Set(groups.flatMap(group => group.slice(1).map(p => p.id)))
  const unconfirmed = personas.length > 1 ? personas.filter(p => typeof p.accountKey !== 'string').map(p => p.handle) : []
  const notes = duplicates.map(handles => `${handles.join(' and ')} sign in as the same account (one sign-in email), `
    + 'so coverage counts them once: add a different user instead.')
  if (unconfirmed.length) {
    notes.push(`Coverage could not confirm that ${unconfirmed.join(', ')} ${unconfirmed.length > 1 ? 'are' : 'is a'} `
      + `distinct account${unconfirmed.length > 1 ? 's' : ''} (no sign-in email): make sure each persona is a different user.`)
  }
  return { duplicates, unconfirmed, repeats, note: notes.join(' ') }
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
