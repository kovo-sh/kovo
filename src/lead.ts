/**
 * C19 W0: canonical verification-lead types (layer `shared`, zero Node builtins).
 * A `VerificationLead` is a host-witnessed, kernel-REJECTED attempt an operator may re-verify. It is NOT a finding: no
 * severity / replay spec / verification tier, and its brand makes it unassignable to `Finding`. Selected only at run
 * close, from sealed facts, by the pure wire selector `src/server/verify/leads/lead-admission.ts`.
 */
declare const leadBrand: unique symbol

/** Reject classes whose kernel-rejected attempt may become a lead when the wire selector's predicates all hold. */
export type LeadAdmitClass =
  | 'premise_gap'
  | 'unseedable_custody'
  | 'safety_blocked_destructive'
  | 'taxonomy_unclassified'
  | 'structural_block'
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
   * Further admissible rejected attempts on the SAME operation that probed a distinct `(persona, path)` object (attempt
   * order, bounded by `TIER2_JUDGED_ALTERNATE_WITNESSES`): the Judged pass's alternate witnesses.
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
