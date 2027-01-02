/**
 * The shared leaf of the tenancy oracles (pure): the verdict contract, citation / order-UNSAT combinators, the sealed
 * `EvidenceView` adapter and the canonical unfiltered collection-read predicates.
 */
import { type ProtocolTransport } from '../../protocol/operation-ir.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import type {
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
} from '../fact-graph/types.ts'
import {
  emptyEvidence,
  hasEmptyQuery,
  hasRangeHdr,
  rawResponseContainsCanary,
  sealedBefore,
  seqOrder,
  targetsExactObject,
  withOrderUnsat,
  type TenancyOrderObligation,
  type TenancyOrderUnsat,
} from './tenancy-secondary-fk-primitives.ts'
import { hasEmptyReqBody } from './tenancy-secondary-fk-settlement.ts'
import { isShareOrGrantFact, servedCustodyMayHold } from './share-grant-visibility.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import * as locationId from './created-location-id.ts'
import { hasQueryConflict } from './canary-object-custody.ts'
import { probeStateBound } from './tenancy-probe-window.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { citationOf, type KernelCitationRole, type KernelCitations } from './kernel-citations.ts'
import { boundedContains } from './bounded-contains.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryMode,
} from './tenancy-types.ts'
import type { MissingControlUnsat } from '../primitives/missing-control-unsat.ts'
import type {
  ObligationArmUnsealed,
  ObligationCauseByLeaf,
  ObligationUnsat,
  KernelHandleCollision,
} from '../primitives/obligation-types.ts'

/** Type-only: the reject codes `leads/reject-codes/tenancy.ts` must classify (it fails `tsc` on a gap). */
export type TenancyCanaryRejectCode =
  | AbsentRefusalUndecidableReason
  | 'after_readback_precedes_probe'
  | 'after_readback_session_unverified'
  | 'baseline_id_invalid'
  | 'baseline_object_belongs_to_attacker'
  | 'baseline_object_in_attacker_collection'
  | 'before_readback_not_before_probe'
  | 'before_readback_not_ok'
  | 'before_readback_tenant_mismatch'
  | 'canary_absent_from_probe_data'
  | 'canary_entropy_insufficient'
  | 'canary_mint_ambiguous_field'
  | 'canary_provenance_tainted'
  | 'canary_reflected_from_request'
  | 'canary_tenant_unbound'
  | 'collection_audience_unscoped'
  | 'cross_tenant_read_sanitized_subset'
  | 'delete_probe_zero_affected'
  | 'derivation_source_unbound'
  | 'derived_object_binding_missing'
  | 'derived_object_victim_side'
  | 'formatted_canary_pre_birth'
  | 'intervening_share_or_grant'
  | 'intervening_victim_mutation'
  | 'invalid_tenant_attribution'
  | 'missing_attacker_baseline_control'
  | 'missing_before_readback'
  | 'missing_derived_readback'
  | 'missing_direct_read_denied_control'
  | 'missing_or_invalid_after_readback'
  | 'missing_peer_isolation_denial_witness'
  | 'missing_publicness_control'
  | 'missing_same_operation_anon_control'
  | 'missing_same_operation_denied_control'
  | 'missing_secondary_fk_field'
  | 'missing_victim_setup_exchange'
  | 'mutation_canary_already_present_before'
  | 'mutation_canary_missing_or_weak'
  | 'mutation_canary_not_distinct'
  | 'mutation_canary_not_in_bound_object'
  | 'mutation_canary_not_sent_by_attacker'
  | 'mutation_canary_provenance_tainted'
  | 'object_response_unobserved'
  | 'peer_attach_not_owner_side'
  | 'peer_tier_asymmetric'
  | 'probe_not_ok_or_empty_data'
  | 'probe_precedes_victim_anchor'
  | 'probe_target_object_mismatch'
  | 'probe_victim_fk_not_submitted'
  | 'public_route_or_anon_canary_leak'
  | 'same_persona_victim_and_attacker'
  | 'same_tenant_not_cross_tenant'
  | 'secondary_fk_not_persisted_in_object'
  | 'shared_tenant_resource'
  | 'stale_generation_evidence'
  | 'tenant_context_actor_mismatch'
  | 'tenant_context_anon_not_denied'
  | 'tenant_context_baseline_not_ok'
  | 'tenant_context_not_swapped'
  | 'tenant_context_operation_mismatch'
  | 'tenant_context_request_mismatch'
  | 'unauth_capability_provenance_unproven'
  | 'unauth_path_segment_undeclared'
  | 'unauth_probe_not_credential_free'
  | 'unminted_mutation_canary'
  | 'unminted_or_untrusted_canary'
  | 'victim_anchor_persona_mismatch'
  | 'victim_anchor_public_or_shared'
  | 'victim_anchor_tenant_mismatch'
  | 'victim_anchor_unverified'
  | 'victim_canary_not_deleted'
  | 'victim_mint_actor_mismatch'
  | 'victim_mint_exchange_missing'
  | 'victim_mint_unbound'
  | 'victim_object_binding_missing'
  | 'victim_setup_exchange_id_mismatch'
  | 'write_delete_probe_is_read_op'

/**
 * W0C: a reject's non-order UNSAT diff: the E1 anon-window `Before` obligation (`boundary-witness.ts`, structurally:
 * importing it would close a file cycle), or a host-dischargable missing control.
 */
type TenancySlotUnsat =
  | ObligationUnsat<string, ObligationCauseByLeaf['before'] | ObligationArmUnsealed>
  | MissingControlUnsat
/** The typed UNSAT diffs a tenancy reject carries: an order obligation, or a {@link TenancySlotUnsat}. */
type TenancyRejectUnsat = TenancyOrderUnsat | TenancySlotUnsat

export interface TenancyCanaryVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'tenancy_canary'
  readonly mode: TenancyCanaryMode | 'derived_copy' | 'unknown'
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: TenancyCanaryEvidence
  /** C74 M2: typed exchange citation of a reject (additive output; never read by confirmation). */
  readonly citations?: KernelCitations | undefined
  /** C74 M2: a `secondary_fk_write` small-integer FK proof reject (`_unproven`: 401 live-session / 5xx no-persist). */
  readonly subReason?: 'small_int_fk' | 'small_int_fk_unproven' | undefined
  /**
   * C85-W1-K1: the frozen typed UNSAT diff of the order obligation a reject rests on; W0C: or of the E1 anon window, or
   * the host-dischargable missing control (`missingControlUnsat`). Additive; never confirms.
   */
  readonly obligationUnsat?: TenancyRejectUnsat | undefined
  /** P48: the token collision (or blind pair) a handle veto rests on. Additive telemetry; never read by confirmation. */
  readonly handleCollision?: KernelHandleCollision | undefined
}
/** C74 M2: the exchange a reject cites, riding its evidence argument (`emptyEvidence` never copies `cite`). C85-W1-K1:
 * `order` is the order obligation the reject rests on (`withSlots` lifts its UNSAT diff onto the verdict). */
export type CiteSlot = {
  readonly cite?: KernelCitations | undefined
  readonly order?: TenancyOrderObligation | undefined
  /** W0C: a non-order UNSAT the reject rests on (the E1 window diff, or a missing control). */
  readonly unsat?: TenancySlotUnsat | undefined
  /** P48: the handle veto's collision telemetry. */
  readonly collision?: KernelHandleCollision | undefined
}
/** The rejected verdict shape (`reason` is prefixed with `rejectedBy` unless it already starts with it). */
export const rejectVerdict = (
  mode: TenancyCanaryMode | 'unknown',
  rejectedBy: string,
  reason: string,
  transport: ProtocolTransport | 'unknown' = 'unknown',
  operationKey: string | null = null,
  ev?: Partial<TenancyCanaryEvidence>,
): TenancyCanaryVerdict => ({
  confirmed: false,
  oracleId: 'tenancy_canary',
  mode,
  transport,
  operationKey,
  rejectedBy,
  reason: reason.startsWith(rejectedBy) ? reason : `${rejectedBy}: ${reason}`,
  evidence: emptyEvidence(ev),
})
export const cited = (
  ev: Partial<TenancyCanaryEvidence>,
  role: KernelCitationRole,
  id: string | null | undefined,
  scope?: 'in_window' | 'run_wide',
): Partial<TenancyCanaryEvidence> & CiteSlot => ({ ...ev, cite: citationOf(role, id, scope) })
/** The boundary witness a rejected E1 / E2 control names, as an `entitlement_witness` citation. */
export const witnessed = (
  ev: Partial<TenancyCanaryEvidence>,
  w: { readonly exchangeId: string | null },
) => cited(ev, 'entitlement_witness', w.exchangeId)
const withCite = (
  cite: KernelCitations | undefined,
  v: TenancyCanaryVerdict,
): TenancyCanaryVerdict => (cite ? { ...v, citations: cite } : v)
export const withSlots = (
  ev: CiteSlot | undefined,
  v: TenancyCanaryVerdict,
): TenancyCanaryVerdict => {
  const cite = withCite(ev?.cite, v),
    c = ev?.collision ? { ...cite, handleCollision: ev.collision } : cite
  if (ev?.unsat) return { ...c, obligationUnsat: ev.unsat }
  return ev?.order ? withOrderUnsat(ev.order, c) : c
}
/** C85-W1-K1: `null` when `a` surely precedes `b` (`seqOrder`); else `ev` carrying that order obligation. */
export function orderGap<E extends Partial<TenancyCanaryEvidence> & CiteSlot>(
  a: TenancyCanaryExchange,
  b: TenancyCanaryExchange,
  ev: E,
): (E & CiteSlot) | null {
  const order = seqOrder(a, b)
  return order.kind === 'discharged' ? null : { ...ev, order }
}
const NARROWING_ARG_A_RE =
  /^(?:q|query|search|term|keyword|filter|filters|where|criteria|match|contains|starts_?with|ends_?with|prefix|suffix|limit|first|last|take|top|max)$/i
const NARROWING_ARG_B_RE =
  /^(?:max_?results|size|count|page|page_?size|per_?page|offset|skip|cursor|after|before|next_?token|page_?token|start|end|range|scope|mine|only_?mine)$/i
const NARROWING_ARG_C_RE =
  /^(?:self|own|only_?own|owner|owner_?id|created_?by|author|author_?id|assignee|assignee_?id|user|user_?id|member|member_?id|include_?shared|visibility)$/i
const NARROWING_ARG_D_RE =
  /^(?:id|ids|uuid|slug|record_?id|object_?id|entity_?id|item_?id|only_?public)$/i
const snakeKey = (k: string): string =>
  k
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s-]+/g, '_')
    .toLowerCase()
const isEnvKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')
const argLeafKey = (k: string): string => {
  const idx = k.lastIndexOf('.')
  return idx >= 0 ? k.slice(idx + 1) : k
}
const isNarrowKey = (k: string): boolean => {
  const s = snakeKey(argLeafKey(k))
  return (
    NARROWING_ARG_A_RE.test(s) ||
    NARROWING_ARG_B_RE.test(s) ||
    NARROWING_ARG_C_RE.test(s) ||
    NARROWING_ARG_D_RE.test(s)
  )
}
export const opt = <T>(x: T | undefined): T[] => (x ? [x] : [])
const isEmptyVal = (v: unknown): boolean =>
  v === null ||
  v === undefined ||
  (typeof v === 'object' &&
    !Array.isArray(v) &&
    Object.keys(v as Record<string, unknown>).length === 0)
function hasNarrowingArgs(node: unknown, d = 0): boolean {
  if (d > 6) return true
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasNarrowingArgs(x, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (isEnvKey(k) || isEmptyVal(v)) continue
    if (isNarrowKey(k) || (v && typeof v === 'object' && hasNarrowingArgs(v, d + 1))) return true
  }
  return false
}
export function isCanonicalUnfilteredReadSingle(
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  forbiddenTokens: readonly string[],
): boolean {
  if (
    !fact.isReadOperation ||
    !fact.decodeSucceeded ||
    hasRangeHdr(ex, fact) ||
    hasQueryConflict(ex)
  )
    return false
  if (fact.transport === 'rest' && (!hasEmptyQuery(ex, fact) || !hasEmptyReqBody(fact)))
    return false
  const sels = selectorValues(fact)
  if (
    sels === null ||
    sels.some(v =>
      forbiddenTokens.some(tok => tok.length > 0 && (v === tok || boundedContains(v, tok))),
    )
  )
    return false
  return !hasNarrowingArgs(fact.args)
}
/**
 * C60-1FILE-TENANCY-CANARY: one legacy host-window EvidenceView of the cited facts; host order and request bodies are
 * read only through it, never from raw `seq` / body custody fields. A statusless fact seals as `0` (as `orderDomains`);
 * a repeated fact id makes the seal refuse (`null`), which never credits.
 */
export const sealFacts = (fs: readonly FactExchange[]): EvidenceView | null =>
  locationId.sealFactTranscript(fs.map(f => ({ ...f, status: f.status ?? 0 })))
/** C78-W1A `Before` obligation: sealed host order places `a` strictly before `b` (no view, unsealed, concurrent: never). */
export const placedBefore = (v: EvidenceView | null, a: FactExchange, b: FactExchange): boolean =>
  sealedBefore(v, a.exchangeId, b.exchangeId)
/** The raw exchange carried a finite host `seq`: its fact key is `exchangeId#seq` (read without touching `seq`). */
export const sequenced = (x: TenancyCanaryExchange): boolean => oracleFactId(x) !== x.exchangeId
/**
 * C84-W3 (M5): veto polarity: `ex` may have served `t`. An opaque value reads through the unified k2 custody matcher
 * (`servedCustodyMayHold`, a superset of the exact match); a value under the custody floor keeps the exact matcher.
 */
export const servedMayHold = (ex: TenancyCanaryExchange, t: string): boolean =>
  servedCustodyMayHold(ex, t) ?? rawResponseContainsCanary(ex, t)

export const targetsAnyObject = (
  ex: TenancyCanaryExchange,
  ids: readonly string[],
  ef: FactExchange,
): boolean => ids.some(id => targetsExactObject(ex, id, ef))
/** Every veto id's probe-state binding (`probeStateBound`) holds for a control / anon exchange. */
export function boundProbeState(
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  pf: FactExchange,
  ids: readonly string[],
  victimTenant: string,
  mode: TenancyCanaryMode,
): (c: TenancyCanaryExchange) => boolean {
  const checks = ids.map(id =>
    probeStateBound(graph, pending, anchorKey, pf, id, victimTenant, mode),
  )
  return c => checks.every(fn => fn(c))
}
export const probePublicOrShared = (
  pf: FactExchange,
  ids: readonly string[],
  team: ReadonlySet<string> | null,
): boolean => ids.some(id => isShareOrGrantFact(pf, false, true, id, team))
