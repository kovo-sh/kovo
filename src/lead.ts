/**
 * C19 W0: canonical verification-lead types (layer `shared`, zero Node builtins).
 * A `VerificationLead` is a host-witnessed, kernel-REJECTED attempt an operator may re-verify. It is NOT a finding: no
 * severity / replay spec / verification tier, and its brand makes it unassignable to `Finding`. Selected only at run
 * close, from sealed facts, by the pure wire selector `src/server/verify/leads/lead-admission.ts`.
 */
import { assertNever } from './shared/run-status.ts'

declare const leadBrand: unique symbol

/** Reject classes whose kernel-rejected attempt may become a lead when the wire selector's predicates all hold. */
const LEAD_ADMIT_CLASSES = [
  'premise_gap',
  'unseedable_custody',
  'safety_blocked_destructive',
  'taxonomy_unclassified',
  'structural_block',
  /**
   * A control the prover never supplied, on an access-control attempt whose effect the host sealed all the same. Never a
   * registered class of any reject code: only the wire selector promotes to it (`lead-admission-control-gap.ts`).
   */
  'control_gap',
] as const
export type LeadAdmitClass = (typeof LEAD_ADMIT_CLASSES)[number]
export const isLeadAdmitClass = (v: string): v is LeadAdmitClass =>
  (LEAD_ADMIT_CLASSES as readonly string[]).includes(v)
/**
 * Closed classification of every kernel / host reject code. `inconclusive` is the fail-safe class of an unregistered /
 * unknown code (and of registered host evidence-gap codes): never a lead, and never a refutation that poisons one.
 */
export type LeadRejectClass =
  | 'refuted'
  | 'inconclusive'
  | 'integrity'
  | 'glue'
  | 'flash_suppliable'
  | LeadAdmitClass
/**
 * The pre-close wire selector's one witness (`verify/leads/lead-admission.ts`): the sealed live authenticated 2xx probe
 * of a kernel-rejected attempt plus that attempt's sealed same-operation facts (`[probe, ...sameOperation]`), the wire
 * truth table the blind Defense-Attorney pass rebuilds. Never a confirmation (CI exit 0).
 */
export type LeadWitnessKind = 'wire_probe_2xx' | 'explore_served_2xx'
export type OperatorLeadDisposition = 'open' | 'dismissed' | 'reverify_requested'

export interface LeadWitness {
  readonly kind: LeadWitnessKind
  readonly exchangeIds: readonly string[]
}
/** One sealed kernel-rejected attempt a lead is argued from, with the provenance of that very attempt. */
export interface SealedWitnessRef {
  readonly kind: 'sealed'
  /** Persisted `kernel_input_snapshots` row id. */
  readonly kisSnapshotId: string
  readonly admitClass: LeadAdmitClass
  readonly rejectCode: string
  readonly missingFact: string | null
}
/** The oracle, family and admit class of a lead no prove round sealed: a host-internal label no reviewer is shown. */
export const EXPLORE_UNPROVED_ORACLE = 'explore_unproved'
/** The class a raw served exchange is reviewed and stored under: who may run the operation, about no named actors. */
export const EXPLORE_REVIEW_CLASS = 'broken_access_control'
/**
 * What shows that the app restricts what an explore probe was served:
 *   - `same_operation_peer`: another persona was refused the probe's own operation;
 *   - `same_object_sibling`: the probe's OWN persona was refused the probe's object on another operation, which another
 *     persona was served there. It proves no restriction of this operation: source review (Tier 3) only.
 */
export type ExploreDenialWitness =
  | { readonly kind: 'same_operation_peer'; readonly denialExchangeIds: readonly string[] }
  | { readonly kind: 'same_object_sibling'; readonly siblingDenialExchangeIds: readonly string[] }

/** The refused exchanges a denial witness cites. */
export function denialIdsOf(denial: ExploreDenialWitness): readonly string[] {
  switch (denial.kind) {
    case 'same_operation_peer':
      return denial.denialExchangeIds
    case 'same_object_sibling':
      return denial.siblingDenialExchangeIds
    default:
      return assertNever(denial, 'ExploreDenialWitness')
  }
}

const denialOfKind = (
  kind: ExploreDenialWitness['kind'],
  ids: readonly string[],
): ExploreDenialWitness => {
  switch (kind) {
    case 'same_operation_peer':
      return { kind, denialExchangeIds: ids }
    case 'same_object_sibling':
      return { kind, siblingDenialExchangeIds: ids }
    default:
      return assertNever(kind, 'ExploreDenialWitness')
  }
}

/** The raw broker rows an `explore_unproved` lead is argued from (it seals no capsule). */
export interface ExploreWitnessRef {
  readonly kind: 'explore'
  readonly probeExchangeId: string
  readonly denial: ExploreDenialWitness
}
export type WitnessRef = SealedWitnessRef | ExploreWitnessRef

interface VerificationLeadCore {
  readonly [leadBrand]: 'VerificationLead'
  readonly leadId: string
  readonly origin: string
  readonly operationKey: string
  readonly family: string
  readonly oracle: string
  readonly probeExchangeId: string
  readonly witnesses: readonly LeadWitness[]
  readonly disposition: OperatorLeadDisposition
  readonly severity?: never
  readonly replaySpecId?: never
  readonly verificationTier?: never
}
/** A kernel-REJECTED sealed attempt the wire selector admitted (`selectWireLeads`). */
export interface KernelRejectLead extends VerificationLeadCore {
  readonly admitClass: LeadAdmitClass
  readonly reasonCode: string
  /** Persisted `kernel_input_snapshots` row id of the rejected attempt the lead was selected from. */
  readonly kisSnapshotId: string
  /**
   * Every further admissible rejected attempt on the SAME operation and oracle that probed a distinct
   * `(persona, path, RPC / GraphQL arguments)` object
   * (attempt order): the Judged pass's alternate witnesses (it argues exactly one witness per lead).
   */
  readonly alternateWitnesses: readonly SealedWitnessRef[]
  /** Kernel-named missing fact of the rejected attempt (`null` = none named). */
  readonly missingFact: string | null
}
/**
 * A live authenticated 2xx explore hit no access-control prove round sealed (`selectUnprovedExploreLeads`): no kernel attempt,
 * so no reject code and no persisted snapshot. The Judged pass argues it over an in-memory capsule of its cited raw
 * broker rows (`run-evidence.ts`), admitted only through the `$0` thin wire; otherwise it stays an internal lead.
 */
export interface UnprovedExploreLead extends VerificationLeadCore {
  readonly admitClass: typeof EXPLORE_UNPROVED_ORACLE
  readonly reasonCode: null
  readonly kisSnapshotId: null
  /** What the lead's own probe rests on. */
  readonly denial: ExploreDenialWitness
  /** Every further `(persona, object)` served beside a refusal of that very object, in record order. */
  readonly alternateWitnesses: readonly ExploreWitnessRef[]
  readonly missingFact: null
}
export type VerificationLead = KernelRejectLead | UnprovedExploreLead
type MintedKeys = typeof leadBrand | 'leadId' | 'disposition'
type FieldsOf<L> = L extends VerificationLead ? Omit<L, MintedKeys> : never
export type VerificationLeadFields = FieldsOf<VerificationLead>

/** Deterministic run-local identity of a lead: one per stored row, `(origin, operationKey, family, oracle)`. */
const leadKeyOf = (v: VerificationLeadFields): string =>
  `${v.family}|${v.oracle}|${v.origin}|${v.operationKey}`

/** The only constructor of a `VerificationLead` (always `open`; operators move it via disposition updates). */
export function mintVerificationLead(fields: FieldsOf<KernelRejectLead>): KernelRejectLead
export function mintVerificationLead(fields: FieldsOf<UnprovedExploreLead>): UnprovedExploreLead
export function mintVerificationLead(fields: VerificationLeadFields): VerificationLead {
  const leadId = `lead:${leadKeyOf(fields)}`
  return Object.freeze({ ...fields, leadId, disposition: 'open' }) as VerificationLead
}

/** Every witness a lead is argued from, its own first. */
export function witnessRefsOf(lead: VerificationLead): readonly WitnessRef[] {
  if (lead.kisSnapshotId === null) {
    const { probeExchangeId, denial } = lead
    return [{ kind: 'explore', probeExchangeId, denial }, ...lead.alternateWitnesses]
  }
  const { kisSnapshotId, admitClass, reasonCode, missingFact, alternateWitnesses } = lead
  return [
    { kind: 'sealed', kisSnapshotId, admitClass, rejectCode: reasonCode, missingFact },
    ...alternateWitnesses,
  ]
}

/** The `verification_leads.evidence_json` key of a lead's `WitnessRef[]` (`witnessRefsOf`). */
export const WITNESS_REFS_EVIDENCE_KEY = 'witnessRefs'
/** The key rows recorded before `WitnessRef[]` name their alternate capsules under, as bare snapshot ids. */
export const LEGACY_ALTERNATE_WITNESSES_KEY = 'alternateKisSnapshotIds'

const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(id => typeof id === 'string')

/** A recorded denial witness (`null`: malformed). */
function denialFrom(v: unknown): ExploreDenialWitness | null {
  if (typeof v !== 'object' || v === null) return null
  const { kind, denialExchangeIds, siblingDenialExchangeIds } = v as Record<string, unknown>
  if (kind === 'same_operation_peer' && isStringArray(denialExchangeIds))
    return denialOfKind(kind, denialExchangeIds)
  return kind === 'same_object_sibling' && isStringArray(siblingDenialExchangeIds)
    ? denialOfKind(kind, siblingDenialExchangeIds)
    : null
}

/** A recorded witness (`null`: malformed). An explore one recorded before its denial was tagged cited peers alone. */
function witnessRefFrom(v: unknown): WitnessRef | null {
  if (typeof v !== 'object' || v === null) return null
  const r = v as Record<string, unknown>
  if (r['kind'] !== 'explore') return isSealedWitnessRef(r) ? r : null
  const { probeExchangeId, denialExchangeIds } = r
  const denial = isStringArray(denialExchangeIds)
    ? denialOfKind('same_operation_peer', denialExchangeIds)
    : denialFrom(r['denial'])
  return typeof probeExchangeId === 'string' && denial !== null
    ? { kind: 'explore', probeExchangeId, denial }
    : null
}

function isSealedWitnessRef(
  r: Readonly<Record<string, unknown>>,
): r is Readonly<Record<string, unknown>> & SealedWitnessRef {
  return (
    r['kind'] === 'sealed' &&
    typeof r['kisSnapshotId'] === 'string' &&
    typeof r['admitClass'] === 'string' &&
    isLeadAdmitClass(r['admitClass']) &&
    typeof r['rejectCode'] === 'string' &&
    (r['missingFact'] === null || typeof r['missingFact'] === 'string')
  )
}

/** The `WitnessRef[]` a stored lead's evidence records (`[]`: none recorded; `null`: malformed). */
function recordedWitnessRefs(
  evidence: Readonly<Record<string, unknown>>,
): readonly WitnessRef[] | null {
  const { [WITNESS_REFS_EVIDENCE_KEY]: refs = [] } = evidence
  if (!Array.isArray(refs)) return null
  const read = refs.map(witnessRefFrom)
  return read.every(r => r !== null) ? read : null
}

/**
 * The sealed capsules a stored lead's evidence names (a row recorded before `WitnessRef[]`: its alternates only), or
 * `null` when the evidence is malformed: a witness that may veto the lead cannot be named, so the lead is unreadable.
 */
export function storedWitnessSnapshotIds(
  evidence: Readonly<Record<string, unknown>>,
): readonly string[] | null {
  if (evidence[WITNESS_REFS_EVIDENCE_KEY] === undefined) {
    const legacy = evidence[LEGACY_ALTERNATE_WITNESSES_KEY] ?? []
    return isStringArray(legacy) ? legacy : null
  }
  const refs = recordedWitnessRefs(evidence)
  return refs && refs.flatMap(r => (r.kind === 'sealed' ? [r.kisSnapshotId] : []))
}

/** The raw broker rows a stored lead's explore witnesses cite (`[]`: a sealed lead, or malformed evidence). */
export function storedExploreExchangeIds(
  evidence: Readonly<Record<string, unknown>>,
): readonly string[] {
  return (recordedWitnessRefs(evidence) ?? []).flatMap(r =>
    r.kind === 'explore' ? [r.probeExchangeId, ...denialIdsOf(r.denial)] : [],
  )
}

/** One witness of a STORED lead; its provenance is `null` when the row that names it recorded none. */
export type StoredWitnessRef =
  | {
      readonly kind: 'sealed'
      readonly kisSnapshotId: string
      readonly admitClass: LeadAdmitClass | null
      readonly rejectCode: string | null
    }
  | ExploreWitnessRef

/** The columns of a stored lead that name its witnesses. */
export interface StoredLeadWitnesses {
  readonly kisSnapshotId: string | null
  readonly admitClass: string | null
  readonly rejectCode: string | null
  readonly exchangeIds: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

/** A stored lead's own witness, by its row's columns. */
export function ownWitnessRefOf(lead: StoredLeadWitnesses): StoredWitnessRef {
  const { kisSnapshotId, admitClass, rejectCode } = lead
  if (kisSnapshotId === null) {
    const [probeExchangeId = '', ...denialIds] = lead.exchangeIds
    // The row's columns name the exchanges; only its recorded witness says what their refusals show.
    const recorded = recordedWitnessRefs(lead.evidence)?.find(
      r => r.kind === 'explore' && r.probeExchangeId === probeExchangeId,
    )
    const kind = recorded?.kind === 'explore' ? recorded.denial.kind : 'same_operation_peer'
    return { kind: 'explore', probeExchangeId, denial: denialOfKind(kind, denialIds) }
  }
  return {
    kind: 'sealed',
    kisSnapshotId,
    admitClass: admitClass !== null && isLeadAdmitClass(admitClass) ? admitClass : null,
    rejectCode,
  }
}

/**
 * Every further witness of a stored lead: a sealed one with the provenance of its own attempt (a row recorded before
 * `WitnessRef[]` names bare capsules, so those carry the row's), an explore one with the raw rows it
 * cites. `null`: malformed evidence, as
 * {@link storedWitnessSnapshotIds}.
 */
export function alternateWitnessRefsOf(
  lead: StoredLeadWitnesses,
): readonly StoredWitnessRef[] | null {
  const ids = storedWitnessSnapshotIds(lead.evidence)
  if (ids === null) return null
  const recorded = recordedWitnessRefs(lead.evidence) ?? []
  const own = ownWitnessRefOf(lead)
  if (own.kind === 'explore')
    return recorded.filter(r => r.kind === 'explore' && r.probeExchangeId !== own.probeExchangeId)
  return ids
    .filter(id => id !== lead.kisSnapshotId)
    .map(kisSnapshotId => {
      const ref = recorded.find(r => r.kind === 'sealed' && r.kisSnapshotId === kisSnapshotId)
      return ref ?? { ...own, kisSnapshotId }
    })
}

/**
 * The ONE exported tier taxonomy every operator-facing projection (`leads.json`, Markdown, SARIF, CLI, RPC, UI) reads.
 * Only Tier 1 Proved counts toward confirmed findings or blocks CI by default; Tiers 2 and 3 are advisory with CI exit
 * policy `0`. An unreviewed lead has no exported tier at all: it stays in `InternalLeadCustody`. Internal identifiers
 * (`tier2`, `JudgedAssessment.tier: 'judged'`) are storage/runtime names; this is their exported projection.
 */
export type ExportedTier = 'tier_1_proved' | 'tier_2_live_verified' | 'tier_3_source_evidenced'

/** Tier 2 Live Verified (`policy_corroborated_assessments`): a blind review corroborated the recorded live behavior. */
export const LIVE_VERIFIED_EXPORTED_TIER = 'tier_2_live_verified' as const satisfies ExportedTier
/** Tier 3 Source-Evidenced (`source_evidenced_findings`): blind-reviewed pinned source spans, never wire-proven. */
export const SOURCE_EVIDENCED_EXPORTED_TIER =
  'tier_3_source_evidenced' as const satisfies ExportedTier

interface AdvisoryTierPolicy {
  readonly runtimeConfirmed: false
  readonly countsTowardConfirmed: false
  readonly defaultCiBlocking: false
  readonly ciExitPolicy: 0
}
export type ExportedTierSpec =
  | {
      readonly tier: 'tier_1_proved'
      readonly displayTier: 'Tier 1'
      readonly label: 'Proved'
      readonly runtimeConfirmed: true
      readonly countsTowardConfirmed: true
      readonly defaultCiBlocking: true
    }
  | ({
      readonly tier: typeof LIVE_VERIFIED_EXPORTED_TIER
      readonly displayTier: 'Tier 2'
      readonly label: 'Live Verified'
    } & AdvisoryTierPolicy)
  | ({
      readonly tier: typeof SOURCE_EVIDENCED_EXPORTED_TIER
      readonly displayTier: 'Tier 3'
      readonly label: 'Source-Evidenced'
    } & AdvisoryTierPolicy)

/**
 * Per-tier counts (`summary.json`, SARIF run properties, `leads.json`): one key per exported tier, plus
 * `internalInvestigationLeads`, the stored leads kept out of every tier.
 */
export interface ExportedTierCounts {
  readonly tier1Proved: number
  readonly tier2LiveVerified: number
  readonly tier3SourceEvidenced: number
  readonly internalInvestigationLeads: number
}

const ADVISORY: AdvisoryTierPolicy = {
  runtimeConfirmed: false,
  countsTowardConfirmed: false,
  defaultCiBlocking: false,
  ciExitPolicy: 0,
}

/** The display label and CI / confirmed-count policy of one exported tier (exhaustive). */
export function exportedTierSpec(tier: ExportedTier): ExportedTierSpec {
  switch (tier) {
    case 'tier_1_proved':
      return {
        tier,
        displayTier: 'Tier 1',
        label: 'Proved',
        runtimeConfirmed: true,
        countsTowardConfirmed: true,
        defaultCiBlocking: true,
      }
    case LIVE_VERIFIED_EXPORTED_TIER:
      return { tier, displayTier: 'Tier 2', label: 'Live Verified', ...ADVISORY }
    case SOURCE_EVIDENCED_EXPORTED_TIER:
      return { tier, displayTier: 'Tier 3', label: 'Source-Evidenced', ...ADVISORY }
    default:
      return assertNever(tier, 'ExportedTier')
  }
}

/**
 * Where an UNREVIEWED lead stands (debug drawer and opt-in RPC only), never an `ExportedTier`: `kis_sealed` is a
 * kernel-rejected attempt bound to its sealed kernel input snapshot, `unsealed_explore` is everything else. Only a
 * settled blind review moves a lead into a tier, so even a sealed lead may be a clean no-op write.
 */
export type InternalLeadCustody = 'kis_sealed' | 'unsealed_explore'

/** Any lead-shaped row (`KernelRejectLead`, `UnprovedExploreLead`, a stored `verification_leads` row, a finding row). */
interface LeadCustodyInput {
  readonly kisSnapshotId?: string | null
  readonly admitClass?: string | null
  readonly rejectCode?: string | null
  readonly reasonCode?: string | null
  readonly exchangeIds?: readonly string[] | null
  readonly witnesses?: readonly LeadWitness[] | null
}

const nonEmpty = (v: string | null | undefined): v is string =>
  typeof v === 'string' && v.trim().length > 0

/**
 * Deterministic, fail-closed custody: `kis_sealed` ONLY when the row is bound to a sealed kernel input snapshot, carries
 * an admissible kernel reject class (never `explore_unproved`) and its reject code, and names at least one recorded
 * exchange; anything missing or unknown is `unsealed_explore`.
 */
export function internalLeadCustodyOf(lead: LeadCustodyInput): InternalLeadCustody {
  const sealed = nonEmpty(lead.kisSnapshotId)
  const admitted = nonEmpty(lead.admitClass) && isLeadAdmitClass(lead.admitClass)
  const coded = nonEmpty(lead.rejectCode ?? lead.reasonCode)
  const exchanges = [
    ...(lead.exchangeIds ?? []),
    ...(lead.witnesses ?? []).flatMap(w => w.exchangeIds),
  ]
  const witnessed = exchanges.some(id => nonEmpty(id))
  return sealed && admitted && coded && witnessed ? 'kis_sealed' : 'unsealed_explore'
}

/** What a recorded tier token means today: an exported tier, an unreviewed lead's custody, or nothing known. */
export type NormalizedExportedTier =
  | { readonly kind: 'exported_tier'; readonly tier: ExportedTier }
  | { readonly kind: 'internal_lead'; readonly custody: InternalLeadCustody }
  | { readonly kind: 'unknown'; readonly token: string }

/**
 * Reads a tier token recorded before or after the three-tier taxonomy (historical stores, `read_only_snapshot`). The two
 * retired lead tokens named UNREVIEWED leads, so they resolve to a custody and never to Tier 2 or Tier 3.
 */
export function normalizeLegacyExportedTier(token: string): NormalizedExportedTier {
  switch (token) {
    case 'tier_1_proved':
    case LIVE_VERIFIED_EXPORTED_TIER:
    case SOURCE_EVIDENCED_EXPORTED_TIER:
      return { kind: 'exported_tier', tier: token }
    case 'tier_1_5_judged':
      return { kind: 'exported_tier', tier: LIVE_VERIFIED_EXPORTED_TIER }
    case 'tier_2_runtime_evidenced':
      return { kind: 'internal_lead', custody: 'kis_sealed' }
    case 'tier_3_unverified':
      return { kind: 'internal_lead', custody: 'unsealed_explore' }
    default:
      return { kind: 'unknown', token }
  }
}
