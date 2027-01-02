/**
 * The one writer of a run's Tier 2 verdicts: the advisory row of a conviction and its run event, in one transaction.
 *
 * A conviction given while the scan runs is stored as soon as its review ends, so a run whose process dies keeps every verdict
 * it paid for. Until the close decides its case on the final evidence such a verdict is provisional: the close settles it
 * unchanged (nothing is written twice), replaces it, or withdraws it. A Tier 1 finding on its operation withdraws it at once. A
 * run that never reaches its close keeps it, and a resumed one counts it like a conviction of any earlier close.
 */
import { assertNever } from '../../shared/run-status.ts'
import {
  convictionOf,
  type Tier2JudgedPass,
} from '../verify/policy-corroboration/attorney-runner.ts'
import type { ReviewedCase } from '../verify/policy-corroboration/conviction-cache.ts'
import { createRootCauses } from '../verify/policy-corroboration/disclosure-root-cause.ts'
import type { JudgedAssessment } from '../verify/policy-corroboration/verdict.ts'
import { tier2CvssOf } from '../verify/tier2-cvss-facts.ts'
import { judgedAttemptOf } from './judged-attempt.ts'
import { standingRootCausesOf } from './judged-root-causes.ts'
import type { Tier2JudgedSession } from './run-session-judged.ts'

/**
 * The pass's run event kinds. `started` carries `{ deadlineMs, maxWallMs }` (the pass wall) and is followed by
 * a `settled` or `failed` once the pass ends; outer pollers read the pair (`scripts/lib/tier2-poll-deadline.ts`).
 * Every `settled` / `failed` carries `spendUsd`, what the reviewer spent so far.
 */
export const TIER2_JUDGED_EVENT = {
  started: 'policy.tier2_judged.started',
  settled: 'policy.tier2_judged.settled',
  failed: 'policy.tier2_judged.failed',
  skipped: 'policy.tier2_judged.skipped',
  leadAbstained: 'policy.tier2_judged.lead_abstained',
  leadJudged: 'policy.tier2_judged.lead_judged',
  /** `{ leadId, reviewedAs, probeExchangeId }`: another lead's review covers that probe exchange, or (`rootCause`) its defect. */
  leadDeduplicated: 'policy.tier2_judged.lead_deduplicated',
} as const

type Conviction = Parameters<Tier2JudgedPass['record']>

export interface JudgedVerdicts {
  /** Store a conviction the scan was given just now. A lead an earlier close convicted keeps its row, and the close decides. */
  readonly recordEarly: (
    reviewed: ReviewedCase,
    verdict: JudgedAssessment,
    intakeHeadSha: string,
  ) => void
  /** Store what the close settled; a provisional verdict that says the same stands as it is, any other is replaced. */
  readonly record: Tier2JudgedPass['record']
  /** The lead's provisional verdict no longer counts. Does nothing when it has none. */
  readonly withdraw: (leadId: string) => void
  /** The close decided every case: what is still provisional answers none of them. */
  readonly withdrawUnsettled: () => void
  /** Whether the lead holds a provisional verdict: no earlier close decided it. */
  readonly isProvisional: (leadId: string) => boolean
}

export function createJudgedVerdicts(
  session: Pick<Tier2JudgedSession, 'run' | 'graph'>,
): JudgedVerdicts {
  const { storage } = session.graph
  const runId = session.run.id
  /** What each provisional verdict was stored as, by lead. */
  const provisional = new Map<string, string>()

  const recordingOf = (...[lead, verdict, convictionKey, claims, standing]: Conviction) => {
    const { effect } = verdict
    const { rootCause } = standing
    switch (standing.kind) {
      case 'folded':
        return {
          kind: 'folded',
          detail: {
            leadId: lead.id,
            reviewedAs: standing.reviewedAs,
            probeExchangeId: effect.probeExchangeId,
            convictionKey,
            rootCause,
            ciExitPolicy: 0,
          },
        } as const
      case 'own':
        return {
          kind: 'judged',
          cvss: tier2CvssOf({
            ...{ vulnClass: lead.vulnClass, method: lead.method, effect },
            effectDataClass: verdict.effectDataClass,
            snapshot: judgedAttemptOf(storage, runId, lead, effect.probeExchangeId),
          }),
          // The conviction's confidence and reasoning, keyed to its `(runId, leadId)` row (`lead_abstained` carries the
          // same reply fields).
          detail: {
            leadId: lead.id,
            operation: verdict.operation,
            packetSha256: verdict.packetSha256,
            ...{ convictionKey, claims, rootCause },
            confidence: verdict.confidence,
            reasoning: verdict.reasoning,
            effect,
            effectDataClass: verdict.effectDataClass,
            verifiedCitedDefectClass: verdict.verifiedCitedDefectClass ?? null,
            ciExitPolicy: verdict.ciExitPolicy,
          },
        } as const
      default:
        return assertNever(standing, 'RootCauseStanding')
    }
  }
  type Recording = ReturnType<typeof recordingOf>

  const write = (lead: Conviction[0], verdict: JudgedAssessment, recording: Recording): void => {
    switch (recording.kind) {
      case 'folded':
        storage.event(
          runId,
          TIER2_JUDGED_EVENT.leadDeduplicated,
          'The conviction of another lead has the same root cause.',
          recording.detail,
        )
        return
      case 'judged':
        storage.recordPolicyCorroboratedAssessment(runId, lead, verdict, recording.cvss)
        storage.event(
          runId,
          TIER2_JUDGED_EVENT.leadJudged,
          'Tier 2 Judged lead judged.',
          recording.detail,
        )
        return
      default:
        assertNever(recording, 'Recording')
    }
  }
  /** What tells two recordings of one lead apart: everything stored of them. */
  const nameOf = (verdict: JudgedAssessment, recording: Recording): string =>
    JSON.stringify([recording, verdict.citedSpans])

  const withdraw = (leadId: string): void => {
    if (!provisional.has(leadId)) return
    storage.policyCorroborated.withdrawPolicyCorroboratedAssessment(runId, leadId)
    provisional.delete(leadId)
  }

  return {
    recordEarly: (reviewed, verdict, intakeHeadSha) => {
      const { lead } = reviewed
      const stored = storage.listPolicyCorroboratedAssessmentsForRun(runId)
      if (stored.some(row => row.leadId === lead.id)) return
      const standing = createRootCauses(
        standingRootCausesOf(session, TIER2_JUDGED_EVENT.leadJudged),
      )
      const recording = recordingOf(...convictionOf(intakeHeadSha, reviewed, verdict, standing))
      storage.transaction(() => write(lead, verdict, recording), { behavior: 'immediate' })
      provisional.set(lead.id, nameOf(verdict, recording))
    },
    record: (...conviction) => {
      const [lead, verdict] = conviction
      const recording = recordingOf(...conviction)
      if (provisional.get(lead.id) !== nameOf(verdict, recording))
        storage.transaction(
          () => {
            if (provisional.has(lead.id))
              storage.policyCorroborated.withdrawPolicyCorroboratedAssessment(runId, lead.id)
            write(lead, verdict, recording)
          },
          { behavior: 'immediate' },
        )
      provisional.delete(lead.id)
    },
    withdraw,
    withdrawUnsettled: () => {
      for (const leadId of [...provisional.keys()]) withdraw(leadId)
    },
    isProvisional: leadId => provisional.has(leadId),
  }
}
