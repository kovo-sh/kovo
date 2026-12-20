/**
 * Boot / floor persona custody (`PersonaCustodyPolicy`): which roster personas the pre-Root boot sends as (the
 * deterministic floor crawl, the depth-0 browser seed, the `--focus-report` auth preflight). Once the roster holds a
 * reserved account beside a recon-capable one, the boot is recon: it sends as the recon lane (`recon_only` and
 * `shared_any` accounts) while `prove_lane` accounts stay reserved for prove rounds and `round_disposable_pool` accounts
 * for the one round that draws them. A prove actor's own run-wide reads (an admin `GET /roles/1`) are the prober's own
 * prior hops, which the kernel always vetoes as `intervening_share_or_grant`; so a reserved account that booted would
 * poison its own later prove windows. A differential needs two authenticated actors, so when the recon lane alone
 * holds fewer than two, the boot re-admits reserved accounts (prove lane first, pool last) only up to that pair.
 * Pure host custody, zero I/O.
 */
import { custodyPolicyOfLifecycle, type PersonaCustodyPolicy } from '../../../../domain/persona.ts'
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import { ADMIN_RANK } from '../../../core/auth/declared-role-rank.ts'
import { declaredPersonaRank, type PrivilegePersona } from '../prove-persona-privilege.ts'

/** A grant persona's custody: the declared sidecar policy, else the one its lifecycle implies. */
export function personaCustodyOf(
  p: Pick<ResolvedPersona, 'custody' | 'lifecycle'>,
): PersonaCustodyPolicy {
  return p.custody ?? custodyPolicyOfLifecycle(p.lifecycle ?? 'shared')
}

const isReserved = (c: PersonaCustodyPolicy): boolean =>
  c === 'prove_lane' || c === 'round_disposable_pool'

/**
 * The authenticated ids the boot sends as, in roster order: all of them unless the roster holds both a reserved account
 * and a recon-lane one (`recon_only` / `shared_any`); else the recon lane, topped up with reserved ones (prove lane
 * first, pool last) only to the two-account floor.
 */
function bootRosterIdsOf(
  roster: readonly { readonly id: string; readonly custody: PersonaCustodyPolicy }[],
): ReadonlySet<string> {
  const ids = roster.map(p => p.id)
  const kept = roster.filter(p => !isReserved(p.custody)).map(p => p.id)
  if (kept.length === 0 || kept.length === roster.length) return new Set(ids)
  // The differential pair: two authenticated actors (the pair the floor's own differential requires).
  const missing = Math.max(0, 2 - kept.length)
  const reAdmitted = [
    ...roster.filter(p => p.custody === 'prove_lane'),
    ...roster.filter(p => p.custody === 'round_disposable_pool'),
  ]
    .map(p => p.id)
    .slice(0, missing)
  return new Set([...kept, ...reAdmitted])
}

/**
 * The boot's persona list: every unauthenticated entry plus the authenticated personas `bootRosterIdsOf` admits,
 * in input order. A persona without a declared `custody` is `shared_any` (the vault's v1 / sidecar-less default).
 */
export function bootPersonasOf<
  P extends {
    readonly id: string
    readonly authenticated: boolean
    readonly custody?: PersonaCustodyPolicy
  },
>(personas: readonly P[]): readonly P[] {
  const admitted = bootRosterIdsOf(
    personas
      .filter(p => p.authenticated)
      .map(p => ({ id: p.id, custody: p.custody ?? 'shared_any' })),
  )
  return personas.filter(p => !p.authenticated || admitted.has(p.id))
}

/**
 * PULSE4: the personas an interactive explore round sends as. The boot's recon lane (`bootPersonasOf`), minus every
 * `shared_any` account whose declared role ranks at the administrative tier or above (`admin` / `owner` on the host's
 * declared-role ladder, `declaredPersonaRank`) once the roster holds a dedicated `recon_only` seat: an elevated
 * account's exploratory reads are run-wide grants that would poison its own later prove windows, and the dedicated recon
 * seats already crawl. Excluded accounts are re-admitted (roster order) only up to the two-account differential floor,
 * so a roster with no `recon_only` seat, or too few non-elevated recon actors, explores exactly as the boot does.
 */
export function exploreReconPersonasOf<
  P extends PrivilegePersona & { readonly custody?: PersonaCustodyPolicy },
>(personas: readonly P[]): readonly P[] {
  const recon = bootPersonasOf(personas)
  const custody = (p: P): PersonaCustodyPolicy => p.custody ?? 'shared_any'
  if (!recon.some(p => p.authenticated && custody(p) === 'recon_only')) return recon
  const elevated = (p: P): boolean =>
    p.authenticated && custody(p) === 'shared_any' && (declaredPersonaRank(p) ?? -1) >= ADMIN_RANK
  const kept = recon.filter(p => p.authenticated && !elevated(p)).length
  const reAdmitted = new Set(
    recon
      .filter(elevated)
      .map(p => p.id)
      .slice(0, Math.max(0, 2 - kept)),
  )
  return recon.filter(p => !elevated(p) || reAdmitted.has(p.id))
}
