/**
 * Who sent the request a Tier 2 row was judged on, read back at export time from the sealed attempt its reviewer argued
 * (the run's `lead_judged` event names the probe, the lead names its capsules). Host records only, never the reviewer's
 * reply, and no guess: whatever those records do not settle is {@link UNATTESTED_ACTOR}.
 */
import { judgedAttemptOf } from '../../orchestration/judged-attempt.ts'
import { TIER2_JUDGED_EVENT } from '../../orchestration/run-session-judged.ts'
import type { StandingPolicyCorroboratedAssessment } from '../../storage/repos/policy-corroborated-assessments.ts'
import {
  judgedCaseOf,
  judgedCasesOf,
  UNSTATED_CONFIDENCE,
  type JudgedCase,
  type JudgedConfidence,
} from '../../storage/repos/proof-evidence-reads.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { StorePart } from '../../store.ts'

export const UNATTESTED_ACTOR = 'unattested'

/** A standing Tier 2 row, its reviewer's confidence and its host-recorded actor persona: the only kind an export projects. */
export interface AttributedAssessment extends StandingPolicyCorroboratedAssessment {
  /** The sealed persona handle, or {@link UNATTESTED_ACTOR}. */
  readonly actorPersona: string
  /** How sure its reviewer was (`unstated`: recorded before confidence levels were). */
  readonly confidence: JudgedConfidence
}

/** The store reads that attribute a row. */
export type ActorPersonaStore = StorePart<'db' | 'client' | 'createKisExchangeReader'>

function actorPersonaOf(
  store: ActorPersonaStore,
  lead: StoredVerificationLead | undefined,
  argued: JudgedCase | undefined,
): string {
  if (lead === undefined || argued === undefined) return UNATTESTED_ACTOR
  const { kind, probeExchangeId } = argued.effect
  // That probe is the viewer's page load: the persona that planted the script is not its sender (`tier2-cvss-facts.ts`).
  if (kind === 'stored_sink_execution') return UNATTESTED_ACTOR
  // Nor is that of a cross-site round: a browser the other site drove, or an anonymous redemption.
  if (kind === 'cross_site_redirect_open') return UNATTESTED_ACTOR
  const attempt = judgedAttemptOf(store, lead.runId, lead, probeExchangeId)
  const probe = attempt?.facts.find(f => f.exchangeId === probeExchangeId)
  return probe?.actorPersona || UNATTESTED_ACTOR
}

/** `rows` of the run, in the order given, each with its actor. `leads`: the run's stored leads. */
export function attributedAssessmentsOf(
  store: ActorPersonaStore,
  runId: string,
  rows: readonly StandingPolicyCorroboratedAssessment[],
  leads: readonly StoredVerificationLead[],
): AttributedAssessment[] {
  if (rows.length === 0) return []
  const leadById = new Map(leads.map(l => [l.id, l]))
  const cases = judgedCasesOf(store.db, runId, TIER2_JUDGED_EVENT.leadJudged)
  return rows.map(row => {
    const argued = judgedCaseOf(cases, row)
    return {
      ...row,
      actorPersona: actorPersonaOf(store, leadById.get(row.leadId), argued),
      confidence: argued?.confidence ?? UNSTATED_CONFIDENCE,
    }
  })
}
