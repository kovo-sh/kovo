/** V10-P2 canary-taint oracle, C95-S4 shared leaf (pure): verdict contract, citation / order-UNSAT combinators, the sealed
 * `EvidenceView` adapter, canonical unfiltered collection-read predicates; imports no other `tenancy-canary-*` module. */
import {
  canonicalArgShape,
  graphqlCollectionSelectionMatches,
  type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import { isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type {
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
} from '../fact-graph/types.ts'
import {
  emptyEvidence,
  hasEmptyQuery,
  hasEmptyReqBody,
  hasRangeHdr,
  rawResponseContainsCanary,
  sealedBefore,
  seqOrder,
  stripErrorSubtrees,
  targetsExactObject,
  withOrderUnsat,
  type TenancyOrderObligation,
  type TenancyOrderUnsat,
} from './tenancy-secondary-fk.ts'
import { isShareOrGrantFact, servedCustodyMayHold } from './tenancy-visibility.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import * as locationId from './tenancy-location-id.ts'
import {
  canaryEntityIds,
  hasQueryConflict,
  listedCanaryTarget,
  responseLeaf,
} from './tenancy-context-swap.ts'
import { scopesAudience } from './tenancy-control-audience.ts'
import { probeStateBound } from './tenancy-probe-window.ts'
import { type AnchorBinding, OWN_ID_ALIAS_PORT } from './tenancy-created-id.ts'
import { pathHasSegment } from '../support/tenancy-context-helpers.ts'
import { isMethodOverridden } from '../support/tenancy-visibility-helpers.ts'
import { oracleFactId, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import {
  citationOf,
  type KernelCitationRole,
  type KernelCitations,
} from '../support/kernel-citations.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import { sameParentCollection } from '../support/same-parent-collection.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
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
/** One stage's reject: `code` + `msg`, carrying the evidence (and its citation / order slots) gathered so far. */
export type CanaryFail = (
  code: string,
  msg: string,
  ev?: Partial<TenancyCanaryEvidence> & CiteSlot,
) => TenancyCanaryVerdict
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
/** Wire arg keys accumulate in a `Map` (`Object.fromEntries` keeps a `__proto__` arg an own key, never a setter). */
function stripVoidArgs(args: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out = new Map<string, unknown>()
  for (const [k, v] of Object.entries(args)) {
    if (isEnvKey(k) || v === undefined || ((k === 'input' || /^\d+\.input$/.test(k)) && v === null))
      continue
    out.set(k, v)
  }
  return Object.fromEntries(out)
}
/** Canonical arg leaves (`walkJsonLeaves`, fail-closed past bounds; env keys skipped). */
function collectArgLeaves(node: unknown, out: Map<string, { k: string; v: string }>): boolean {
  const walk = walkJsonLeaves(node, {
    maxDepth: 6,
    maxLeaves: 256,
    maxArrayItems: 64,
    onOverflow: 'fail',
    sortKeys: true,
    skipKey: isEnvKey,
  })
  if (!walk.ok) return false
  for (const l of walk.leaves) out.set(l.path, { k: l.key, v: l.value.trim() })
  return true
}
function argsAlignedForCollection(
  vArgs: Readonly<Record<string, unknown>>,
  aArgs: Readonly<Record<string, unknown>>,
  victimT: string,
  attackerT: string,
): boolean {
  const vc = stripVoidArgs(vArgs),
    ac = stripVoidArgs(aArgs),
    vs = canonicalArgShape(vc),
    as = canonicalArgShape(ac)
  if (vs === null || as === null || vs !== as) return false
  const vl = new Map<string, { k: string; v: string }>(),
    al = new Map<string, { k: string; v: string }>()
  if (!collectArgLeaves(vc, vl) || !collectArgLeaves(ac, al) || vl.size !== al.size) return false
  for (const [p, ve] of vl) {
    const ae = al.get(p)
    if (!ae) return false
    if (ae.v === ve.v || (normStr(ve.v) === victimT && normStr(ae.v) === attackerT)) continue
    return false
  }
  return true
}
export const tenantArgSwap = (
  p: Readonly<Record<string, unknown>>,
  b: Readonly<Record<string, unknown>>,
  vT: string,
  aT: string,
): number =>
  !argsAlignedForCollection(p, b, vT, aT)
    ? -1
    : stableJson(stripVoidArgs(p)) === stableJson(stripVoidArgs(b))
      ? 0
      : 1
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
/** IR: victim setup & attacker baseline are canonical unfiltered shape-matched collection reads. */
export function isCanonicalUnfilteredCollectionRead(opts: {
  readonly victimEx: TenancyCanaryExchange
  readonly victimFact: FactExchange
  readonly attackerEx: TenancyCanaryExchange
  readonly attackerFact: FactExchange
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly forbiddenTokens: readonly string[]
  readonly restParentPath?: string | null
}): boolean {
  const {
    victimEx,
    victimFact,
    attackerEx,
    attackerFact,
    victimTenant,
    attackerTenant,
    forbiddenTokens,
    restParentPath,
  } = opts
  if (victimFact.transport !== attackerFact.transport) return false
  if (
    !isCanonicalUnfilteredReadSingle(victimEx, victimFact, forbiddenTokens) ||
    !isCanonicalUnfilteredReadSingle(attackerEx, attackerFact, forbiddenTokens)
  )
    return false
  const sameOp =
    attackerFact.operationKey === victimFact.operationKey && attackerFact.opId === victimFact.opId
  const restAlt =
    attackerFact.transport === 'rest' &&
    (sameParentCollection(victimFact, attackerFact, victimTenant, attackerTenant) ||
      (restParentPath != null && attackerFact.pathTemplate === restParentPath))
  if (!sameOp && !restAlt) return false
  if (attackerFact.transport !== 'rest') {
    if (!argsAlignedForCollection(victimFact.args, attackerFact.args, victimTenant, attackerTenant))
      return false
    const toReq = (f: FactExchange, body: unknown) => ({
      origin: f.origin,
      method: f.method,
      path: f.pathAndQuery,
      headers: f.requestHeaders,
      body,
    })
    if (attackerFact.transport === 'graphql') {
      const b = sealedBodies(victimFact, attackerFact) // C60: an unobservable body never pairs
      if (
        !b ||
        !graphqlCollectionSelectionMatches(toReq(victimFact, b[0]), toReq(attackerFact, b[1]))
      )
        return false
    }
  }
  return true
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
/** Both request bodies read whole through one sealed view, as the fact graph decodes them (`null` = unobservable). */
export function sealedBodies(a: FactExchange, b: FactExchange): readonly [unknown, unknown] | null {
  const v = sealFacts([a, b]),
    ba = v && locationId.sealedRequestBody(v, a),
    bb = v && locationId.sealedRequestBody(v, b)
  return ba && bb ? [ba.json ?? (ba.text || null), bb.json ?? (bb.text || null)] : null
}
/**
 * C84-W3 (M5): veto polarity: `ex` may have served `t`. An opaque value reads through the unified k2 custody matcher
 * (`servedCustodyMayHold`, a superset of the exact match); a value under the custody floor keeps the exact matcher.
 */
export const servedMayHold = (ex: TenancyCanaryExchange, t: string): boolean =>
  servedCustodyMayHold(ex, t) ?? rawResponseContainsCanary(ex, t)
/** OB-B1 (k2 port): every k3 anchor read + seal primitive `victimNodeBinding` reads, injected by the canary. */
export const VICTIM_NODE_PORT = {
  anchor: { innermostRecord, listedTarget, listingAudience },
  alias: OWN_ID_ALIAS_PORT,
  seal: locationId,
}
/** OB-B1 anchor read: the id of the innermost record holding the canary in the anchor's response (`null`: none). */
function innermostRecord(
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  input: TenancyCanaryInput,
): string | null {
  const af = graph.exchangesById.get(oracleFactId(anchor))
  if (!af) return null
  return canaryEntityIds(stripErrorSubtrees(responseLeaf(af)), input.victimCanary)?.chain[0] ?? null
}
/** C10 cliff 5 ({@link listedCanaryTarget}): an off-target listed canary binds none. */
function listedTarget(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  id: string | null,
  inner: string | null,
): string | null {
  const pf = graph.exchangesById.get(oracleFactId(input.probeExchange))
  return pf ? listedCanaryTarget(input, pf, id, inner) : null
}
/**
 * FIX-C10V17-P0-4B B10a: a listing probe binds its selected FK only as a cross-tenant authenticated read of a
 * substantive, non-overridden anchor, path-addressing the FK as an exact segment, beside a post-probe named stranger's
 * 403 / not-found on the probe's exact request plane (`scopesAudience`); `findDeniedControl` re-checks the full witness
 * (host order, op, outsider listing).
 */
function listingAudience(
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  input: TenancyCanaryInput,
  pool: readonly TenancyCanaryExchange[],
  fk: string,
): boolean {
  const probe = input.probeExchange,
    af = graph.exchangesById.get(oracleFactId(anchor)),
    pf = graph.exchangesById.get(oracleFactId(probe))
  const vt = normStr(anchor.actorTenant),
    pt = normStr(probe.actorTenant)
  if (!af || !pf || isAnonExchange(probe) || pt === vt || !isSubstantiveSuccess(af)) return false
  if (isMethodOverridden(af) || isMethodOverridden(pf)) return false
  if (!pathHasSegment(probe.path, fk) || !targetsExactObject(probe, fk, pf, true)) return false
  return pool.some(c => {
    const cf = graph.exchangesById.get(oracleFactId(c)),
      ct = normStr(c.actorTenant)
    return (
      !!cf &&
      !isAnonExchange(c) &&
      isNamedTenant(ct) &&
      ct !== vt &&
      ct !== pt &&
      pathHasSegment(c.path, fk) &&
      placedBefore(sealFacts([af, pf, cf]), pf, cf) &&
      scopesAudience(c, cf, pf, probe, anchor, af)
    )
  })
}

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
/** The denied control's scope: the exact object, a seed collection, or a B10a FK listing. */
export type DeniedControlScope = 'exact' | 'seed_collection' | 'b10a_listing'
export const deniedVictim = (
  canary: string,
  ids: readonly string[],
  seed: boolean,
  base: boolean,
  bind: AnchorBinding,
): { canary: string; ids: readonly string[]; scope: DeniedControlScope } => ({
  canary,
  ids,
  scope: !seed || base ? 'exact' : bind.audience !== 'exact' ? 'b10a_listing' : 'seed_collection',
})
export const probePublicOrShared = (
  pf: FactExchange,
  ids: readonly string[],
  team: ReadonlySet<string> | null,
): boolean => ids.some(id => isShareOrGrantFact(pf, false, true, id, team))
/** C69-SIGNOFF-H1: the self-denied wire differential (`wireDeniedVisibilityPairs`) covers read, write and delete. */
export const wireControlMode = (mode: TenancyCanaryMode): mode is 'read' | 'write' | 'delete' =>
  mode === 'read' || mode === 'write' || mode === 'delete'
