/**
 * How a proof attempt ended for the account of its run (`unfinished-checks.ts`): it got a fair try, or what took that from it.
 * `attemptDispositionOf` says whether it was a loss; the exact code says why the host cut it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { AttemptEnd } from '../../../shared/unfinished-checks.ts'
import {
  attemptDispositionOf,
  sendCodeOf,
  witnessFactOf,
  type ProveOutcomeEvidence,
} from './prove-outcome-classifier.ts'

export function endOfAttempt(evidence: ProveOutcomeEvidence): AttemptEnd {
  const disposition = attemptDispositionOf(evidence)
  switch (disposition) {
    case 'origin_outage':
      return 'originOutage'
    case 'throttled':
      return 'throttled'
    case 'env_failure':
      return hostCutOf(evidence)
    case 'settled':
      // The closing run refused the attempt before it began: nothing judged it.
      return evidence.reasonCode === 'seam_closed' ? 'scanEnding' : 'fairTry'
    case 'preflight_misuse':
    case 'runtime_misuse':
    case 'causal_ambiguity':
    case 'setup_rejected':
    case 'canary_missing':
      return 'fairTry'
    default:
      return assertNever(disposition, 'Unhandled end of a proof attempt')
  }
}

function hostCutOf(evidence: ProveOutcomeEvidence): AttemptEnd {
  switch (sendCodeOf(evidence.reasonCode ?? '')) {
    case 'run_aborted':
    case 'run_duration_limit':
    case 'run_budget_limit':
      return 'scanEnding'
    case 'sandbox_timeout':
      return 'timeLimit'
    case 'settlement_phase_ended': {
      const gap = witnessFactOf(evidence)?.['gap']
      const end = typeof gap === 'object' && gap !== null && 'end' in gap ? gap.end : 'unknown'
      return end === 'cancelled' ? 'scanEnding' : end === 'deadline' ? 'timeLimit' : 'envFailure'
    }
    // Set only while none of the run's targets answers (`OriginLivenessMonitor`).
    case 'infra_unavailable':
      return 'originOutage'
    default:
      return 'envFailure'
  }
}
