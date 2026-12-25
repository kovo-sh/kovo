/**
 * Autonomous-replay custody (`layer: verify`; host admission only, the untouched kernel judges every claim):
 *
 * - `holdsPlatformScope`: a declared platform-scope principal is never a host peer control or probe;
 * - `checkAutoReplayDbDiffWindow`: an autonomous replay (a hop no script wrote) never seals a row DISAPPEARANCE
 *   (`before` present, `after` absent) as its own effect: a background job deleting the row inside the window is
 *   indistinguishable on the snapshot alone (CE-7), so the bracket stays unarmed with
 *   `db_row_diff_probe_window_unwitnessed`.
 */
import { holdsDeclaredPlatformScope } from '../../core/auth/persona-rank.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import { assertNever } from '../../run-status.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'

/**
 * Whether `p` holds declared platform scope (`holdsDeclaredPlatformScope`: the typed vault `platformScope` flag, or the
 * one structural platform-scope role rule the tenancy kernel's `prober_platform_scope` reject reads): its cross-tenant read is declared instance-wide authority, never a
 * leak claim, so it is never a probe. A tenant-scoped admin / owner of another tenant is no platform scope.
 */
export const holdsPlatformScope = (p: CodingProvePersonaInfo): boolean =>
  p.authenticated && holdsDeclaredPlatformScope(p)

/** Who authored the bracketed probe: a script call site, or the host's own autonomous replay. */
export type AutoReplayAuthorship = 'script_authored' | 'host_autonomous_replay'

export interface AutoReplayDbDiffWindowInput {
  readonly authorship: AutoReplayAuthorship
  /** The target row as the pre-probe snapshot read it (`null`: not read, or read `absent`). */
  readonly before: DbRowObservation | null
  /** The target row as the post-probe snapshot read it (`null`: not read, or read `absent`). */
  readonly after: DbRowObservation | null
}

/** The host code an autonomous replay's unwitnessed row disappearance settles with (`reject-codes/db-row-diff.ts`). */
export const DB_ROW_DIFF_PROBE_WINDOW_UNWITNESSED = 'db_row_diff_probe_window_unwitnessed'

export type AutoReplayDbDiffWindowAdmission =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'refused'; readonly reason: typeof DB_ROW_DIFF_PROBE_WINDOW_UNWITNESSED }

/** The present observation of a snapshot row (`absent` reads are no row). */
export const presentRowOf = (row: DbRowObservation | undefined): DbRowObservation | null =>
  row !== undefined && row.presence === 'present' ? row : null

/** CE-7: an autonomous replay never seals a row disappearance as its own effect (module doc). */
export function checkAutoReplayDbDiffWindow(
  input: AutoReplayDbDiffWindowInput,
): AutoReplayDbDiffWindowAdmission {
  switch (input.authorship) {
    case 'script_authored':
      return { kind: 'admitted' }
    case 'host_autonomous_replay':
      return input.before !== null && input.after === null
        ? { kind: 'refused', reason: DB_ROW_DIFF_PROBE_WINDOW_UNWITNESSED }
        : { kind: 'admitted' }
    default:
      return assertNever(input.authorship, 'AutoReplayAuthorship')
  }
}
