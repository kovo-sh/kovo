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
 * truth table the blind Defense-Attorney pass rebuilds. Never a confirmation (Tier 2 Judged, CI exit 0).
 */
export type LeadWitnessKind = 'wire_probe_2xx' | 'explore_served_2xx'
export type OperatorLeadDisposition = 'open' | 'dismissed' | 'reverify_requested'

export interface LeadWitness {
  readonly kind: LeadWitnessKind
  readonly exchangeIds: readonly string[]
}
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
  readonly alternateKisSnapshotIds: readonly string[]
  /** Kernel-named missing fact of the rejected attempt (`null` = none named). */
  readonly missingFact: string | null
}
/**
 * A live authenticated 2xx explore hit no prove round ever sealed (`selectUnprovedExploreLeads`): no kernel attempt,
 * so no reject code and no persisted snapshot. The Judged pass argues it over an in-memory capsule of its cited raw
 * broker rows (`judged-lead-snapshots.ts`), admitted only through the host wire gate; otherwise it stays Tier 3.
 */
export interface UnprovedExploreLead extends VerificationLeadCore {
  readonly admitClass: 'explore_unproved'
  readonly reasonCode: null
  readonly kisSnapshotId: null
  readonly missingFact: null
}
export type VerificationLead = KernelRejectLead | UnprovedExploreLead
type MintedKeys = typeof leadBrand | 'leadId' | 'disposition'
type FieldsOf<L> = L extends VerificationLead ? Omit<L, MintedKeys> : never
export type VerificationLeadFields = FieldsOf<VerificationLead>

/** Deterministic run-local identity of a lead: one per `(origin, operationKey, family)`. */
const leadKeyOf = (v: { origin: string; operationKey: string; family: string }): string =>
  `${v.family}|${v.origin}|${v.operationKey}`

/** The only constructor of a `VerificationLead` (always `open`; operators move it via disposition updates). */
export function mintVerificationLead(fields: FieldsOf<KernelRejectLead>): KernelRejectLead
export function mintVerificationLead(fields: FieldsOf<UnprovedExploreLead>): UnprovedExploreLead
export function mintVerificationLead(fields: VerificationLeadFields): VerificationLead {
  const leadId = `lead:${leadKeyOf(fields)}`
  return Object.freeze({ ...fields, leadId, disposition: 'open' }) as VerificationLead
}

/**
 * The ONE exported tier taxonomy every operator-facing projection (`leads.json`, Markdown, SARIF, CLI, RPC, UI) reads.
 * Only Tier 1 Proved counts toward confirmed findings or blocks CI by default; every other tier is advisory with CI
 * exit policy `0`. Internal identifiers (`tier2`, `JudgedAssessment.tier: 'judged'`) are unchanged storage/runtime
 * names; this is their exported projection. The machine token `tier_1_5_judged` is stable (scorecards and SARIF
 * consumers key on it) while its display tier is `Tier 2`.
 */
export const JUDGED_EXPORTED_TIER = 'tier_1_5_judged' as const
/** Tier 3 Source-Evidenced (`source_evidenced_findings`): blind-reviewed pinned source spans, never wire-proven. */
export const SOURCE_EVIDENCED_EXPORTED_TIER = 'tier_3_source_evidenced' as const

export type ExportedTier =
  | 'tier_1_proved'
  | typeof JUDGED_EXPORTED_TIER
  | typeof SOURCE_EVIDENCED_EXPORTED_TIER
  | 'tier_2_runtime_evidenced'
  | 'tier_3_unverified'
/** The tiers a stored or finding-backed lead (never a Judged assessment, never a proof) exports as. */
export type LeadExportTier = Extract<ExportedTier, 'tier_2_runtime_evidenced' | 'tier_3_unverified'>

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
      readonly tier: typeof JUDGED_EXPORTED_TIER
      readonly displayTier: 'Tier 2'
      readonly label: 'Judged'
    } & AdvisoryTierPolicy)
  | ({
      readonly tier: typeof SOURCE_EVIDENCED_EXPORTED_TIER
      readonly displayTier: 'Tier 3'
      readonly label: 'Source-Evidenced'
    } & AdvisoryTierPolicy)
  | ({
      readonly tier: 'tier_2_runtime_evidenced'
      readonly displayTier: 'Tier 2'
      readonly label: 'Runtime-Evidenced Lead'
    } & AdvisoryTierPolicy)
  | ({
      readonly tier: 'tier_3_unverified'
      readonly displayTier: 'Tier 3'
      readonly label: 'Unverified Lead'
    } & AdvisoryTierPolicy)

/**
 * Per-tier counts (`summary.json`, SARIF run properties, `leads.json`). Additive: the legacy keys keep their meaning
 * for existing scorecard readers, `tier3SourceEvidenced` counts reviewed `source_evidenced_findings` rows, and
 * `internalInvestigationLeads` counts the stored leads kept out of every user-facing tier.
 */
export interface ExportedTierCounts {
  readonly tier1Proved: number
  readonly tier15Judged: number
  readonly tier2RuntimeEvidenced: number
  readonly tier3SourceEvidenced: number
  readonly tier3Unverified: number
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
    case JUDGED_EXPORTED_TIER:
      return { tier, displayTier: 'Tier 2', label: 'Judged', ...ADVISORY }
    case SOURCE_EVIDENCED_EXPORTED_TIER:
      return { tier, displayTier: 'Tier 3', label: 'Source-Evidenced', ...ADVISORY }
    case 'tier_2_runtime_evidenced':
      return { tier, displayTier: 'Tier 2', label: 'Runtime-Evidenced Lead', ...ADVISORY }
    case 'tier_3_unverified':
      return { tier, displayTier: 'Tier 3', label: 'Unverified Lead', ...ADVISORY }
    default:
      return assertNever(tier, 'ExportedTier')
  }
}

/** Any lead-shaped row (`KernelRejectLead`, `UnprovedExploreLead`, a stored `verification_leads` row, a finding row). */
export interface LeadTierClassificationInput {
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
 * Deterministic, fail-closed lead tier: `tier_2_runtime_evidenced` ONLY when the row is bound to a sealed kernel input
 * snapshot, carries an admissible kernel reject class (never `explore_unproved`) and its reject code, and names at
 * least one recorded exchange; anything missing or unknown is `tier_3_unverified`.
 */
export function classifyLeadExportTier(lead: LeadTierClassificationInput): LeadExportTier {
  const sealed = nonEmpty(lead.kisSnapshotId)
  const admitted = nonEmpty(lead.admitClass) && isLeadAdmitClass(lead.admitClass)
  const coded = nonEmpty(lead.rejectCode ?? lead.reasonCode)
  const exchanges = [
    ...(lead.exchangeIds ?? []),
    ...(lead.witnesses ?? []).flatMap(w => w.exchangeIds),
  ]
  const witnessed = exchanges.some(id => nonEmpty(id))
  return sealed && admitted && coded && witnessed ? 'tier_2_runtime_evidenced' : 'tier_3_unverified'
}
