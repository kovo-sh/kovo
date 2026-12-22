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

/** The differential pair: two authenticated actors (the pair the floor's own differential requires). */
const DIFFERENTIAL_PAIR = 2

/**
 * The dedicated recon seats when the roster declares a full differential pair of them (`>= 2` explicit `recon_only`
 * accounts), else `null`. Such a roster explores and boots ONLY as those seats, so every `shared_any` tenant principal
 * stays pristine for prove rounds (no exploratory read of its own becomes a run-wide `intervening_share_or_grant` /
 * `attacker_already_entitled` fact against its later prove windows).
 */
function dedicatedReconSeatsOf(
  roster: readonly { readonly id: string; readonly custody: PersonaCustodyPolicy }[],
): ReadonlySet<string> | null {
  const seats = roster.filter(p => p.custody === 'recon_only').map(p => p.id)
  return seats.length >= DIFFERENTIAL_PAIR ? new Set(seats) : null
}

/**
 * The authenticated ids the boot sends as, in roster order: only the dedicated `recon_only` seats when the roster holds
 * at least two (`dedicatedReconSeatsOf`); else all of them unless the roster holds both a reserved account and a
 * recon-lane one (`recon_only` / `shared_any`); else the recon lane, topped up with reserved ones (prove lane first,
 * pool last) only to the two-account floor.
 */
function bootRosterIdsOf(
  roster: readonly { readonly id: string; readonly custody: PersonaCustodyPolicy }[],
): ReadonlySet<string> {
  const seats = dedicatedReconSeatsOf(roster)
  if (seats !== null) return seats
  const ids = roster.map(p => p.id)
  const kept = roster.filter(p => !isReserved(p.custody)).map(p => p.id)
  if (kept.length === 0 || kept.length === roster.length) return new Set(ids)
  const missing = Math.max(0, DIFFERENTIAL_PAIR - kept.length)
  const reAdmitted = [
    ...roster.filter(p => p.custody === 'prove_lane'),
    ...roster.filter(p => p.custody === 'round_disposable_pool'),
  ]
    .map(p => p.id)
    .slice(0, missing)
  return new Set([...kept, ...reAdmitted])
}

/** The authenticated roster's custody, in input order (no declared `custody` = `shared_any`). */
const authedRosterOf = (
  personas: readonly {
    readonly id: string
    readonly authenticated: boolean
    readonly custody?: PersonaCustodyPolicy
  }[],
): readonly { readonly id: string; readonly custody: PersonaCustodyPolicy }[] =>
  personas.filter(p => p.authenticated).map(p => ({ id: p.id, custody: p.custody ?? 'shared_any' }))

/**
 * The custody-scoped recon lane: every unauthenticated entry plus the authenticated personas `bootRosterIdsOf` admits,
 * in input order. A persona without a declared `custody` is `shared_any` (the vault's v1 / sidecar-less default).
 */
function reconLanePersonasOf<
  P extends {
    readonly id: string
    readonly authenticated: boolean
    readonly custody?: PersonaCustodyPolicy
  },
>(personas: readonly P[]): readonly P[] {
  const admitted = bootRosterIdsOf(authedRosterOf(personas))
  return personas.filter(p => !p.authenticated || admitted.has(p.id))
}

/** An authenticated `shared_any` account whose declared role ranks at the administrative tier or above (`ADMIN_RANK`). */
function elevatedSharedAny<P extends PrivilegePersona & { readonly custody?: PersonaCustodyPolicy }>(
  p: P,
): boolean {
  return (
    p.authenticated &&
    (p.custody ?? 'shared_any') === 'shared_any' &&
    (declaredPersonaRank(p) ?? -1) >= ADMIN_RANK
  )
}

/**
 * The one recon-lane custody rule: the personas the pre-Root boot (the floor crawl, `swarmFloorPersonasOf`) and every
 * interactive explore round send as. A roster with `>= 2` dedicated `recon_only` seats explores ONLY as
 * them (the boot's own lane, `dedicatedReconSeatsOf`): every `shared_any` principal stays reserved for prove rounds.
 * Otherwise: the custody recon lane (`reconLanePersonasOf`) minus every `shared_any`
 * account whose declared role ranks at the administrative tier or above (`admin` / `owner` on the host's declared-role
 * ladder, `declaredPersonaRank`), with or without a dedicated `recon_only` seat (a sidecar-less roster is all
 * `shared_any`): an elevated account's exploratory reads are run-wide grants that would poison its own later prove
 * windows, while the non-elevated recon actors already crawl. Excluded accounts are re-admitted (roster order) only up
 * to the two-account differential floor, so a roster with fewer than two non-elevated recon actors still explores as a
 * pair. Proof rounds never read this (`sendablePersonasOf` keeps their whole view), so they still admit the admin.
 */
export function exploreReconPersonasOf<
  P extends PrivilegePersona & { readonly custody?: PersonaCustodyPolicy },
>(personas: readonly P[]): readonly P[] {
  const recon = reconLanePersonasOf(personas)
  if (dedicatedReconSeatsOf(authedRosterOf(personas)) !== null) return recon
  const elevated = elevatedSharedAny<P>
  const kept = recon.filter(p => p.authenticated && !elevated(p)).length
  const reAdmitted = new Set(
    recon
      .filter(elevated)
      .map(p => p.id)
      .slice(0, Math.max(0, DIFFERENTIAL_PAIR - kept)),
  )
  return recon.filter(p => !elevated(p) || reAdmitted.has(p.id))
}

/**
 * P25-3b: the roster an unforkable (`shared_recon_readonly`) explore round sends as: the recon lane
 * ({@link exploreReconPersonasOf}) plus every elevated `shared_any` account (`admin` / `owner`), so the round can read
 * elevated-persona objects and create / delete disposable rows as an elevated principal. The shared seeded state stays
 * guarded per hop by the local-lab judge (`sharedReconStateChangeRefusal` + the run's disposable-object ledger refuse
 * every privilege / credential route and every non-disposable write whatever the persona), and the elevated account's
 * explore hops reach the kernel as unfiltered prior run grants, so a later prove window it would poison fails closed.
 * Explicit `prove_lane` / `round_disposable_pool` seats stay reserved for prove rounds. Pure host custody, zero I/O.
 */
export function sharedReconExplorePersonasOf<
  P extends PrivilegePersona & { readonly custody?: PersonaCustodyPolicy },
>(personas: readonly P[]): readonly P[] {
  const recon = new Set(exploreReconPersonasOf(personas).map(p => p.id))
  return personas.filter(p => recon.has(p.id) || elevatedSharedAny(p))
}
