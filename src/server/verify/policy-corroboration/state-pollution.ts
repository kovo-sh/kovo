/**
 * Host-attested mid-run state pollution: the reject codes with which the kernel (or the prove host) attests that another
 * exchange may have changed who may do what, or the state under test, between a round's own exchanges. A served probe
 * then proves nothing about the app's policy, so no attorney may argue it (`wire-gate.ts`, `intervening_state_pollution`).
 *
 * The table is keyed on exact registered codes (never a substring of one); tests/tier2-wire-corroboration-gate pins that
 * every registered `intervening` code is in it. A causal capsule carries its grant veto only inside the kernel's own
 * `verdict.reason` (`causal <code> (premise:causal_intervening_grant:<kind>)`), so that text is read token by token.
 *
 * An `explore_unproved` capsule has no kernel verdict of its own, so it inherits the run's: `authorityPollutionOf`.
 */
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { bareKernelRejectCode } from '../leads/reject-lattice.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'

/**
 * `principal_authority`: a grant, share, membership or role changed what a principal may do (it outlives the round, so
 * it also taints the run's unproved explore reads); `round_state`: some write or session exchange landed in this
 * round's own window (it taints this round only).
 */
type PollutionScope = 'principal_authority' | 'round_state'

/** The host's own code: a persona's 403 / 2xx answer to one request flipped across a served write of the run. */
export const PERSONA_AUTHORITY_CHANGED = 'persona_authority_changed'

/** The host's own code: a sealed attempt of the run cannot be read, so it may hide any of the others (fail closed). */
export const RUN_CAPSULE_UNREADABLE = 'run_capsule_unreadable'

const POLLUTION_CODES: Readonly<Record<string, PollutionScope>> = {
  intervening_share_or_grant: 'principal_authority',
  intervening_share_grant: 'principal_authority',
  intervening_grant: 'principal_authority',
  intervening_role_mutation: 'principal_authority',
  membership_intervening_mutation: 'principal_authority',
  causal_intervening_grant: 'principal_authority',
  causal_prior_grant_unproven: 'principal_authority',
  prior_run_grant_veto: 'principal_authority',
  db_row_diff_grant_frontier_moved: 'principal_authority',
  [PERSONA_AUTHORITY_CHANGED]: 'principal_authority',
  [RUN_CAPSULE_UNREADABLE]: 'principal_authority',
  intervening_mutation: 'round_state',
  intervening_mutations_not_excluded: 'round_state',
  intervening_victim_mutation: 'round_state',
  denied_commit_intervening_mutation: 'round_state',
  intervening_jar_exchange: 'round_state',
  anon_window_tainted: 'round_state',
  grant_window_write: 'round_state',
  grant_window_set_cookie: 'round_state',
  grant_window_redirect_read: 'round_state',
  grant_window_token_relay: 'round_state',
  grant_window_single_use_redemption: 'round_state',
  grant_window_unattested_link: 'round_state',
  grant_window_action_read: 'round_state',
}

/** The verdict fields a pollution code can ride. */
type PollutionVerdict = Pick<KernelInputSnapshotV1, 'reasonCode' | 'failedStage'> & {
  readonly verdict: Pick<KernelInputSnapshotV1['verdict'], 'reasonCode' | 'rejectedBy' | 'reason'>
}

/** Every pollution code a verdict carries, protocol-state `<oracleId>_` prefixes stripped. */
function pollutionCodesOf({ reasonCode, failedStage, verdict }: PollutionVerdict): string[] {
  const words = verdict.reason.replaceAll('(', ' ').replaceAll(')', ' ').replaceAll(':', ' ')
  return [reasonCode, failedStage, verdict.reasonCode, verdict.rejectedBy, ...words.split(' ')]
    .flatMap(code => (code ? [bareKernelRejectCode(code)] : []))
    .filter(code => Object.hasOwn(POLLUTION_CODES, code))
}

/** The host-attested pollution code a capsule was rejected with, or `null`. */
export const statePollutionOf = (v: PollutionVerdict): string | null =>
  pollutionCodesOf(v)[0] ?? null

/** One recorded broker row, in broker record order. */
export interface AuthorityRow {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly personaHandle?: string | null
  readonly status: number | null
}

/**
 * The personas whose authority provably changed during the run: the same persona's same request was answered `403` and
 * `2xx` (either order) with a served write of the run between the two. A `401` is a lapsed session, never a policy
 * line (RFC 9110 §15.5.2), so it neither opens nor closes a flip.
 */
export function personasWithChangedAuthority(rows: readonly AuthorityRow[]): ReadonlySet<string> {
  const changed = new Set<string>()
  const last = new Map<string, { readonly served: boolean; readonly writes: number }>()
  let writes = 0
  for (const { origin, method, pathAndQuery, personaHandle, status } of rows) {
    if (status === null) continue
    const served = status >= 200 && status <= 299
    if (personaHandle && (served || status === 403)) {
      const key = JSON.stringify([personaHandle, origin, method.toUpperCase(), pathAndQuery])
      const prior = last.get(key)
      if (prior !== undefined && prior.served !== served && writes > prior.writes)
        changed.add(personaHandle)
      last.set(key, { served, writes: writes + (served && !isSafeMethod(method) ? 1 : 0) })
    }
    if ((served || (status >= 300 && status <= 399)) && !isSafeMethod(method)) writes += 1
  }
  return changed
}

/**
 * The `principal_authority` code a sealed attempt was rejected with, or `null`. One such attempt taints every unproved
 * explore read of the run: the kernel cites the exchange, not every principal it reached.
 */
export const authorityPollutionOf = (v: PollutionVerdict): string | null =>
  pollutionCodesOf(v).find(c => POLLUTION_CODES[c] === 'principal_authority') ?? null
