/**
 * The blindness firewall of the post-loop review: what a reviewer may be shown, stated as types.
 *
 *   - {@link WithholdsPriorJudgment}: a type carrying it cannot be given anything an earlier judge or worker concluded;
 *   - {@link ReviewerFacts}: the whole sealed-capsule view the case-file renderer reads. It is an explicit positive
 *     projection: {@link reviewerFactsOf} names every field it copies, so a field added to the capsule stays out until it
 *     is listed here, and the raw claims, verdict, reject code and failed stage have no place in it.
 *
 * Pure over recorded host facts. It imports no tier verdict, mint or store module
 * (`scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisClaims,
  type KisFact,
  type KisPersona,
} from '../replay/kernel-input-snapshot.ts'
import { capsuleShieldedCanariesOf } from '../replay/kis-wire-fidelity.ts'
import { isAnonymousKisFact, priorRunExchangesOf, restrictingPeerDenials } from './wire-facts.ts'

/** What an earlier judge, or a worker (the explorer that raised it, the verifier that tried it), said about a lead. */
type WithheldField =
  | 'rejectCode'
  | 'reasonCode'
  | 'failedStage'
  | 'verdict'
  | 'admitClass'
  | 'missingFact'
  | 'hint'
  | 'evidence'
  | 'boardLeads'
  | 'claims'
  | 'verifierSpans'
  | 'verifierNotes'
  | 'verifierSummary'
  | 'verifierHypothesis'
  | 'verifierAcquittal'
  | 'steelman'
  | 'scriptSource'

/** The blindness firewall: a type carrying it cannot be given any {@link WithheldField}. */
export type WithholdsPriorJudgment = { readonly [K in WithheldField]?: never }

/** Neutral exchange slots (kernel claim names are never emitted); `prior`: a run-wide state change touching the probe. */
export type CaseSlot =
  | 'setup'
  | 'probe'
  | 'before'
  | 'after'
  | 'baseline'
  | 'control'
  | 'prior'
  | 'other'

/** One recorded exchange as the renderer reads it. */
export interface ReviewerFact {
  readonly exchangeId: string
  readonly seq: number | null
  readonly method: string
  readonly path: string
  readonly query: KisFact['query']
  readonly queryPairs: KisFact['queryPairs']
  readonly status: number
  readonly responseBody: KisFact['responseBody']
  readonly responseJson: unknown
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole: string | null
  /** Decided once for every reader (`isAnonymousKisFact`), the capsule's sealed anonymous controls included. */
  readonly isAnonymous: boolean
}

/** Which exchange plays which part. The probe is named apart: it may also be listed as one of the controls. */
export interface ReviewerSlots {
  readonly probe: string
  readonly anchor: string | null
  readonly nameOf: ReadonlyMap<string, CaseSlot>
}

/** Everything of a sealed capsule the case-file renderer may read. */
export type ReviewerFacts = {
  /** The claim's exchanges, without the run-wide siblings nothing ties to the probe. */
  readonly facts: readonly ReviewerFact[]
  readonly personas: readonly KisPersona[]
  /** Host-minted values, kept verbatim through redaction. */
  readonly canaries: readonly string[]
  readonly slots: ReviewerSlots
  readonly oracle: string
  readonly opId: string | null
  readonly mode: string | null
  /** The run-wide state changes that touch the probed object or its actor: possible grants, by exchange id. */
  readonly priorRunGrants: readonly string[]
  /** Whether the probe's own operation recorded a refusal that restricts its actor (`restrictingPeerDenials`). */
  readonly peerRestricted: boolean
} & WithholdsPriorJudgment

/** Single-exchange claim slots and their neutral names (typed over `KisClaims`, never a text match). */
const SINGLE_SLOTS: readonly (readonly [keyof KisClaims, CaseSlot])[] = [
  ['probe', 'probe'],
  ['anchor', 'setup'],
  ['before', 'before'],
  ['after', 'after'],
  ['capabilityUnlockBefore', 'before'],
  ['capabilityUnlockAfter', 'after'],
  ['attackerBaseline', 'baseline'],
  ['privilegedControl', 'control'],
]

function slotNamesOf(claims: KisClaims): Map<string, CaseSlot> {
  const out = new Map<string, CaseSlot>()
  for (const id of [...claims.anonControls, ...claims.controls]) out.set(id, 'control')
  for (const [key, slot] of SINGLE_SLOTS) {
    const id = claims[key]
    if (typeof id === 'string' && !out.has(id)) out.set(id, slot)
  }
  return out
}

/** Project a sealed capsule onto what a reviewer may be shown (every field is named: nothing is spread). */
export function reviewerFactsOf(snapshot: KernelInputSnapshotV1): ReviewerFacts {
  const { claims } = snapshot
  const { touching, unrelated } = priorRunExchangesOf(snapshot)
  const left = new Set(unrelated)
  const probe = snapshot.facts.find(f => f.exchangeId === claims.probe)
  return {
    facts: snapshot.facts
      .filter(f => !left.has(f))
      .map((f): ReviewerFact => ({
        exchangeId: f.exchangeId,
        seq: f.seq,
        method: f.method,
        path: f.path,
        query: f.query,
        queryPairs: f.queryPairs,
        status: f.status,
        responseBody: f.responseBody,
        responseJson: f.responseJson,
        actorPersona: f.actorPersona,
        actorTenant: f.actorTenant,
        actorRole: f.actorRole ?? null,
        isAnonymous: isAnonymousKisFact(snapshot, f),
      })),
    personas: snapshot.personas.map(({ handle, tenantRef, role }) => ({ handle, tenantRef, role })),
    canaries: capsuleShieldedCanariesOf(snapshot),
    slots: { probe: claims.probe, anchor: claims.anchor ?? null, nameOf: slotNamesOf(claims) },
    oracle: kisOracleIdentityOf(snapshot),
    opId: snapshot.opId,
    mode: claims.mode ?? null,
    priorRunGrants: touching.map(f => f.exchangeId),
    peerRestricted: probe !== undefined && restrictingPeerDenials(snapshot, probe).length > 0,
  }
}
