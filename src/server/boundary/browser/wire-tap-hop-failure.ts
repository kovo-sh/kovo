/**
 * How a browser hop that never fulfilled its page settles: the ledger outcome and the reason code the page's denial
 * carries. A broker refusal is classified by its structured `reasonCode` only, never by its (human-facing) message text.
 */
import type { OperationBoundaryOutcome } from '../../core/discovery/operation-ledger-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { brokerFailureDetailOf, classifyBrokerFailure } from '../transport/broker-denial.ts'
import type { AdmissionBudgetReasonCode } from '../transport/request-admission.ts'
import { CookiesUnknown, CorsPreflightRefused } from './cors-fulfill-parity.ts'
import { BrowserResponseTruncated } from './wire-tap-page-response.ts'

interface HopFailure {
  readonly outcome: OperationBoundaryOutcome
  readonly code: string
}

/** A settled failure with the concrete error behind its code. */
interface DetailedHopFailure extends HopFailure {
  readonly detail: string
}

const unsent = (
  disposition: Exclude<OperationBoundaryOutcome['disposition'], 'sent'>,
  code: string,
): HopFailure => ({ outcome: { disposition, denyReason: code }, code })

export const hopFailureOf = (err: unknown): DetailedHopFailure => ({
  ...codedFailureOf(err),
  detail: brokerFailureDetailOf(err),
})

function codedFailureOf(err: unknown): HopFailure {
  // The target answered: only the page was refused the body, so the endpoint stays an observed `sent` one.
  if (err instanceof BrowserResponseTruncated) {
    return {
      outcome: { disposition: 'sent', delivery: 'body_over_page_ceiling' },
      code: 'response_body_ceiling',
    }
  }
  if (err instanceof CorsPreflightRefused) return unsent('denied_policy', 'cors_preflight_refused')
  if (err instanceof CookiesUnknown) return unsent('denied_policy', 'cookies_unknown')
  const failure = classifyBrokerFailure(err)
  switch (failure.kind) {
    case 'circuit_open':
      return unsent('quarantined', 'circuit_open')
    case 'throttled':
      return unsent('budget_exhausted', 'broker_throttled')
    case 'other':
      return unsent('failed_network', 'network_error')
    case 'denied':
      return denialFailure(failure.denial.reasonCode)
    default:
      return assertNever(failure, 'BrokerFailure')
  }
}

/** The denial's closed-enum budget/throttle admission code, or `null` when it is a policy refusal (or uncoded). */
function admissionBudgetCode(reasonCode: string | undefined): AdmissionBudgetReasonCode | null {
  switch (reasonCode) {
    case 'budget_exhausted':
    case 'rate_limited':
      return reasonCode
    default:
      return null
  }
}

function denialFailure(reasonCode: string | undefined): HopFailure {
  const budget = admissionBudgetCode(reasonCode)
  if (budget === null) return unsent('denied_policy', 'broker_denied')
  switch (budget) {
    case 'budget_exhausted':
    case 'rate_limited':
      return unsent('budget_exhausted', 'broker_budget')
    default:
      return assertNever(budget, 'wire-tap broker budget denial code')
  }
}
