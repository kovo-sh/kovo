/**
 * The standing settlement of an authenticated tenancy round (`layer: verify`, pure, zero sends): what the round leaves
 * when the AuthZ effect core (`projector/authz-core-lane.ts`) does not settle it. It never confirms. A foreign read or
 * write the target served, and never refused in another spelling, proves an effect but no policy, so it settles
 * `effect_policy_open` and stays an open lead for the Tier 2 review (`AKS-M4-READ-IDOR: a`,
 * `AUTH-KERNEL-SIMPLIFICATION-H2-WRITES: a`). A round that shows no such effect names the leg it lacks, or the wire fact
 * that answers the claim: a refused probe, an object the anonymous control was served too, a write that changed nothing.
 */
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { missingControlUnsat } from '../../kernel/primitives/missing-control-unsat.ts'
import {
  assessTenantBoundaryRelation,
  type TenantBoundaryRejectCode,
  type TenantHierarchyAttestation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import { binaryExportPresence } from '../../kernel/support/response-leaves.ts'
import { isAnonExchange } from '../../kernel/support/tenant-identity.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx } from './prove-request-targets.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import { machineCode, rejectedSettlement, withObligationUnsat } from './prove-terminal-evidence.ts'

/** Counter prefix: one per standing settlement, by its code. */
export const TENANCY_STANDING_COUNTER = 'coding_prove.tenancy.standing'

/** Why an authenticated round stands where it does (closed). */
export type TenancyStandingCode =
  | typeof EFFECT_POLICY_OPEN
  | TenantBoundaryRejectCode
  | 'probe_not_ok_or_empty_data'
  | 'public_route_or_anon_canary_leak'
  | 'canary_absent_from_probe_data'
  | 'canary_absence_unobservable'
  | 'missing_mutation_canary'
  | 'missing_after_readback'
  | 'mutation_canary_not_in_bound_object'
  | 'delete_probe_zero_affected'

/** An authenticated round's bound facts, as recorded. */
export interface TenancyStandingRound {
  readonly mode: TenancyCanaryInput['mode']
  readonly probe: RecordedProveExchange
  /** The owner's exchange the claim is anchored on (`undefined`: the round recorded none). */
  readonly owner: RecordedProveExchange | undefined
  /** The planted owner value a read must show (`null`: the claim's effect is no disclosure of one). */
  readonly victimCanary: string | null
  readonly mutationCanary: string | null
  readonly afterRead: RecordedProveExchange | undefined
  /** Whether a same-tenant owner and prober are an equal-rank peer claim (a host mint bound the owner). */
  readonly isPeerClaim: boolean
  readonly hierarchy: TenantHierarchyAttestation
  readonly exchanges: readonly RecordedProveExchange[]
}

/** The response serves `value`: in its text, or in a text leaf of a ZIP / PDF export the broker holds as raw bytes. */
const shows = (e: RecordedProveExchange, value: string): boolean =>
  e.responseBody.includes(value) || binaryExportPresence(e.binaryCustody, value) === 'present'

/** The whole response was read and lacks `value`: raw bytes prove that only as a fully decoded export. */
const isAbsenceSeen = (e: RecordedProveExchange, value: string | null): boolean =>
  e.binaryCustody === undefined ||
  (value !== null && binaryExportPresence(e.binaryCustody, value) === 'absent')

/** A `kovo.ws` conversation the target opened: its handshake answered `101` (RFC 6455 section 4.2.2), its frames the rest. */
const isOpenedSocket = (e: RecordedProveExchange): boolean => e.method === 'WS' && e.status === 101

const isServed = (e: RecordedProveExchange): boolean => isHttp2xx(e.status) || isOpenedSocket(e)

/** The target answered the probe as done: a `2xx`, an opened socket, or a form write's Post/Redirect/Get. */
const isAccepted = (e: RecordedProveExchange): boolean =>
  isServed(e) || (!decodedRequestOf(e).isReadOperation && exchangeIsPostRedirectGet(e))

/** The code a round's own wire facts stand on (`effect_policy_open`: the effect shows, the policy does not). */
export function standingTenancyCode(round: TenancyStandingRound): TenancyStandingCode {
  const { mode, probe, owner, victimCanary, mutationCanary, afterRead, exchanges } = round
  if (owner !== undefined) {
    const claim = { sameTenantPeer: round.isPeerClaim ? 'claimed' : 'not_claimed' } as const
    const relation = assessTenantBoundaryRelation(owner, probe, claim, round.hierarchy)
    // One tenant at unequal ranks is a role question, never a tenant boundary: the round names the role oracle's pivot.
    // A named holder above the prober owns a private read alone.
    const isUnequal =
      relation.kind === 'rejected'
        ? relation.code === 'peer_tier_asymmetric'
        : relation.kind === 'same_tenant_holder_custody' && mode !== 'read'
    if (isUnequal) return 'same_tenant_not_cross_tenant'
    if (relation.kind === 'rejected') return relation.code
  }
  const isBare = mode === 'write' || mode === 'delete'
  if (isBare && mutationCanary === null && mode === 'write') return 'missing_mutation_canary'
  if (!isAccepted(probe)) return 'probe_not_ok_or_empty_data'
  if (mode === 'read') {
    if (victimCanary === null || !shows(probe, victimCanary))
      return isAbsenceSeen(probe, victimCanary)
        ? 'canary_absent_from_probe_data'
        : 'canary_absence_unobservable'
    const isPublic = exchanges.some(
      e => e !== probe && isAnonExchange(e) && isServed(e) && shows(e, victimCanary),
    )
    return isPublic ? 'public_route_or_anon_canary_leak' : EFFECT_POLICY_OPEN
  }
  if (afterRead === undefined) return 'missing_after_readback'
  if (mode === 'write' && mutationCanary !== null && !shows(afterRead, mutationCanary))
    return 'mutation_canary_not_in_bound_object'
  const isStillThere = victimCanary !== null && isHttp2xx(afterRead.status)
  if (mode === 'delete' && isStillThere && shows(afterRead, victimCanary))
    return 'delete_probe_zero_affected'
  return EFFECT_POLICY_OPEN
}

/** What a write or delete claim is judged on, in the SDK's own terms (one line on every standing settlement). */
const EVIDENCE_LINE =
  "a write needs kovo.mint('mutationCanary') carried by the cross-tenant probe, and a write or delete needs the victim " +
  "owner's readback of the object after the probe: kovo.bind({ afterRead: res })"

/** Codes the host settles by itself; the rest keep the tenancy family's machine-code prefix. */
const HOST_CODES: ReadonlySet<TenancyStandingCode> = new Set<TenancyStandingCode>([
  EFFECT_POLICY_OPEN,
  'canary_absence_unobservable',
  'missing_mutation_canary',
  'missing_after_readback',
])

/** `code` as the round's settlement (never a confirmation). A missing readback names the read the host can still send. */
export function standingTenancyResult(
  code: TenancyStandingCode,
  pathTemplate: string | undefined,
  probe: RecordedProveExchange,
): RoundExecutionResult {
  const reason = HOST_CODES.has(code) ? code : machineCode('tenancy_canary_rejected', code)
  const result = rejectedSettlement(pathTemplate, reason, `${code}: ${EVIDENCE_LINE}`)
  if (code !== 'missing_after_readback') return result
  const unsat = missingControlUnsat(code, ['persistence_readback'], [probe.exchangeId])
  return withObligationUnsat(result, unsat)
}
