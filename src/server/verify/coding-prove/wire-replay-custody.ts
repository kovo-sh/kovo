/**
 * DJ-WIRE-REPLAY-MATRIX S1: non-destructive auto-replay custody (`layer: verify`; host admission only, the untouched
 * kernel judges every claim). The three guards every AUTONOMOUS host replay (a hop no script wrote: the auto-matrix
 * sweep, its explore rows, a DB row-diff bracket around a host-sent probe) passes before it reaches the wire or the
 * kernel:
 *
 * - `evaluateAutoReplayCustody`: a replay-safe read (`isReplaySafeReadMethod`) is admitted as `safe_read`; every other
 *   method needs the ONE host lease predicate (`evaluateLeaseEligibility({ scope: 'host_nondestructive' })`: `DELETE`,
 *   structural / GraphQL / JSON-RPC mutations, destructive verbs and credential / MFA / session-revoke path subjects
 *   are refused) on EVERY environment, local-lab and `yolo` included (an operator lease never stands in: no human
 *   approved this hop). A non-safe hop whose target the host's session custody vetoes (`AutoReplaySessionVeto`: a path
 *   addressing a run persona's attested own principal, or no session custody bound) is refused too, so a
 *   session-ending hop is never autonomously replayed;
 * - `admitAutoReplayProbe`: the personas an autonomous replay may send as: never a `recon_only` seat, never the
 *   originating caller, never a declared platform-scope principal (`holdsPlatformScope`), never a credential-less /
 *   fingerprint-unattested session, and (on a write replay) never a cross-tenant principal of undeclared rank (an
 *   opaque role's write may be authority the declared ladder cannot see);
 * - `checkAutoReplayDbDiffWindow`: an autonomous replay never seals a row DISAPPEARANCE (`before` present, `after`
 *   absent) as its own effect: a background job deleting the row inside the window is indistinguishable on the snapshot
 *   alone (CE-7), so the bracket stays unarmed with `db_row_diff_probe_window_unwitnessed`.
 */
import { evaluateLeaseEligibility, type LeaseEligibilityCode } from '../../approval-pattern.ts'
import { holdsDeclaredPlatformScope } from '../../core/auth/persona-rank.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import { assertNever } from '../../run-status.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { personaCustodyOf } from './support/boot-persona-custody.ts'

/** What an admitted autonomous replay may do on the wire: a pure readback, or a lease-eligible non-destructive write. */
export type AutoReplayKind = 'safe_read' | 'nondestructive_write' | 'disposable_delete'

/**
 * The row an autonomous replay addresses: a `recorded_row` (the host lease predicate alone decides: `DELETE` refused),
 * or a `disposable_row` (a round-owned disposable pool persona's sealed row, `write-replay-matrix.ts`) whose `DELETE`
 * is admissible only with a `peerOwn` witness: the prober's own sealed row of the same table, the bracket's own-row run.
 */
export type AutoReplayTarget =
  | { readonly kind: 'recorded_row' }
  | { readonly kind: 'disposable_row'; readonly peerOwn: AutoReplayPeerOwnWitness }

/** The prober's own sealed row of the target's table (the DB row-diff bracket's `peerOwn` swap target). */
export interface AutoReplayPeerOwnWitness {
  readonly kind: 'witnessed'
  readonly persona: string
  readonly table: string
  readonly pk: string
}

/**
 * The host session custody's verdict on the replay's target, read BEFORE admission: `admitted`, `vetoed` (the target
 * addresses a run persona's attested own principal: a revoke / disable / re-key would end a session every round
 * rides), or `unavailable` (no session-ending custody is bound: a non-safe replay is refused).
 */
export type AutoReplaySessionVeto =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'vetoed'; readonly reason: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface AutoReplayCustodyInput {
  /** The recorded request the replay would re-send (its method, request line, headers and body). */
  readonly request: Pick<
    RecordedProveExchange,
    'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'
  >
  /** The session custody read (asked only for a non-safe replay: a safe read never ends a session). */
  readonly sessionVeto: () => AutoReplaySessionVeto
  /** The addressed row's disposition (`AutoReplayTarget`): only a disposable row may take a `DELETE`. */
  readonly target: AutoReplayTarget
}

/** Why autonomous custody refused a replay (`lease_<code>`: the host lease predicate's own refusal code). */
export type AutoReplayCustodyRefusal =
  | 'own_session_veto'
  | 'session_custody_unavailable'
  | `lease_${LeaseEligibilityCode}`
  | 'lease_ineligible'

export type AutoReplayCustodyDecision =
  | { readonly kind: 'admitted'; readonly replay: AutoReplayKind }
  | { readonly kind: 'refused'; readonly reason: AutoReplayCustodyRefusal }

/**
 * The autonomous custody of one replay (module doc). A replay-safe read changes no state and ends no session, so it is
 * admitted as `safe_read` (an owner's own-profile readback addressing its own principal stays sweepable); every other
 * method needs the session custody's admission, then the host lease predicate.
 */
export function evaluateAutoReplayCustody(
  input: AutoReplayCustodyInput,
): AutoReplayCustodyDecision {
  const { request } = input
  const method = canonicalMethod(request.method)
  if (isReplaySafeReadMethod(method)) return { kind: 'admitted', replay: 'safe_read' }
  const veto = input.sessionVeto()
  switch (veto.kind) {
    case 'vetoed':
      return { kind: 'refused', reason: 'own_session_veto' }
    case 'unavailable':
      return { kind: 'refused', reason: 'session_custody_unavailable' }
    case 'admitted':
      break
    default:
      return assertNever(veto, 'AutoReplaySessionVeto')
  }
  // A disposable row's `DELETE` (session custody admitted above) still passes the ONE lease predicate on its request
  // target as a body-less non-destructive write: credential / MFA / session-revoke path subjects stay refused.
  const disposableDelete = method === 'DELETE' && disposableWitnessOf(input.target) !== null
  // No operator lease and no environment mode stand in: the host predicate itself must hold (local-lab / yolo too).
  const lease = evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    method: disposableDelete ? 'PATCH' : method,
    pathAndQuery: request.pathAndQuery,
    headers: { ...request.requestHeaders },
    body: disposableDelete ? null : (request.requestBody ?? null),
  })
  if (!lease.eligible)
    return {
      kind: 'refused',
      reason: lease.code === undefined ? 'lease_ineligible' : `lease_${lease.code}`,
    }
  return {
    kind: 'admitted',
    replay: disposableDelete ? 'disposable_delete' : 'nondestructive_write',
  }
}

/** The `peerOwn` witness of a disposable target (`null`: a recorded row, whose `DELETE` the lease refuses). */
function disposableWitnessOf(target: AutoReplayTarget): AutoReplayPeerOwnWitness | null {
  switch (target.kind) {
    case 'recorded_row':
      return null
    case 'disposable_row':
      return target.peerOwn.kind === 'witnessed' && target.peerOwn.pk !== '' ? target.peerOwn : null
    default:
      return assertNever(target, 'AutoReplayTarget')
  }
}

export interface AutoReplayProbeAdmissionInput {
  /** The persona the replay would send as. */
  readonly persona: CodingProvePersonaInfo
  /** The originating caller (the row owner / the recorded hop's actor): never re-sent as its own probe. */
  readonly caller: CodingProvePersonaInfo
  readonly replay: AutoReplayKind
}

export type AutoReplayProbeRefusal =
  | 'originating_caller'
  | 'unauthenticated'
  | 'recon_only_custody'
  | 'platform_scope'
  | 'credential_unattested'
  | 'undeclared_rank_cross_tenant_write'

export type AutoReplayProbeAdmission =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'refused'; readonly reason: AutoReplayProbeRefusal }

/**
 * Whether `p` holds declared platform scope (`holdsDeclaredPlatformScope`: the typed vault `platformScope` flag, or the
 * one structural platform-scope role rule the tenancy
 * kernel's `prober_platform_scope` reject reads): its cross-tenant read is declared instance-wide authority, never a
 * leak claim, so it is never a probe. A tenant-scoped admin / owner of another tenant is no platform scope.
 */
export const holdsPlatformScope = (p: CodingProvePersonaInfo): boolean =>
  p.authenticated && holdsDeclaredPlatformScope(p)

const sameId = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase()

/** The persona admission of one autonomous replay (module doc). */
export function admitAutoReplayProbe(
  input: AutoReplayProbeAdmissionInput,
): AutoReplayProbeAdmission {
  const { persona, caller, replay } = input
  const refused = (reason: AutoReplayProbeRefusal): AutoReplayProbeAdmission => ({
    kind: 'refused',
    reason,
  })
  if (sameId(persona.id, caller.id)) return refused('originating_caller')
  if (!persona.authenticated) return refused('unauthenticated')
  if (personaCustodyOf(persona) === 'recon_only') return refused('recon_only_custody')
  if (holdsPlatformScope(persona)) return refused('platform_scope')
  // An operator-declared fingerprint, when declared, must name a credential (`''` attests nothing).
  const fingerprint = persona.credentialFingerprint
  if (fingerprint !== undefined && (fingerprint === null || fingerprint.trim() === ''))
    return refused('credential_unattested')
  switch (replay) {
    case 'safe_read':
      return { kind: 'admitted' }
    case 'nondestructive_write':
    case 'disposable_delete': {
      const crossTenant = personaPairTenancyOf(caller, persona) === 'cross_tenant'
      if (crossTenant && declaredPersonaRank(persona) === null)
        return refused('undeclared_rank_cross_tenant_write')
      return { kind: 'admitted' }
    }
    default:
      return assertNever(replay, 'AutoReplayKind')
  }
}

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
