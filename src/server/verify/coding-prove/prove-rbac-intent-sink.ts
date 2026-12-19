/**
 * `intra_tenant_rbac` intent-review sink (c88 W0-C, `layer: verify`, no kernel files).
 *
 * A same-tenant allow that settles as `missing_role_restriction_premise` is observed behavior. Without a
 * role premise it is an operator intent question, so it becomes an `inconclusive`
 * `ObservedAccessReviewCell` for `accessPolicyReviews`. It is never a `FindingSink` write or a
 * `KernelConfirmedVerdict`. Exclusion depends on credential custody, not on status codes: a probe
 * whose broker delivered no attested credential (`credentialFingerprint === null`: anonymous, or
 * authenticated but unattested) is excluded whatever any anonymous control answered.
 */
import {
  observedAccessReviewCell,
  type ObservedAccessReviewCell,
} from '../../../access-intent-review.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

type IntentReviewExclusion =
  | 'credential_custody_undelivered'
  | 'tenant_unbound'
  | 'probe_not_allowed'
  | 'cell_malformed'

export type IntentReviewOutcome =
  | { readonly kind: 'recorded'; readonly cell: ObservedAccessReviewCell }
  | { readonly kind: 'excluded'; readonly reason: IntentReviewExclusion }

/**
 * Builds the review cell of a settled RBAC probe, or the typed reason it is excluded, and counts the
 * outcome under `coding_prove.rbac.intent_review.<recorded|reason>`.
 */
export function recordIntentReviewCell(
  probe: RecordedProveExchange,
  pathTemplate: string,
  onCounter: (name: string) => void,
): IntentReviewOutcome {
  const outcome = intentReviewOutcomeOf(probe, pathTemplate)
  onCounter(
    `coding_prove.rbac.intent_review.${outcome.kind === 'recorded' ? 'recorded' : outcome.reason}`,
  )
  return outcome
}

function intentReviewOutcomeOf(
  probe: RecordedProveExchange,
  pathTemplate: string,
): IntentReviewOutcome {
  if (probe.credentialFingerprint === null)
    return { kind: 'excluded', reason: 'credential_custody_undelivered' }
  if (probe.actorTenant === null) return { kind: 'excluded', reason: 'tenant_unbound' }
  if (!isHttp2xx(probe.status)) return { kind: 'excluded', reason: 'probe_not_allowed' }
  const parsed = observedAccessReviewCell.safeParse({
    origin: probe.origin,
    method: probe.method.toUpperCase(),
    pathTemplate,
    persona: probe.actorPersona,
    tenant: probe.actorTenant,
    role: probe.actorRole,
    observedStatus: probe.status,
    status: 'inconclusive',
  })
  return parsed.success
    ? { kind: 'recorded', cell: parsed.data }
    : { kind: 'excluded', reason: 'cell_malformed' }
}
