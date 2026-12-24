/**
 * The RBAC settlement's rejection-hint assembly (`layer: verify`; advisory text only, never a settlement input): raw host
 * facts of the settled probe and of a `missing_role_restriction_premise` gap. A probe the target did not serve
 * (`denied` / `not_found` / ...) leads the hint with its `probe_<outcome>` facts ({@link rbacRejectHintHead}), so a
 * `403` / `404` is never buried behind a premise veto.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { RbacAliveProbeFact, RolePremiseGapFacts } from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export const MISSING_ROLE_PREMISE_CODE = 'missing_role_restriction_premise'

/** Raw facts of the settled probe: `probe=<METHOD> <template> status=<n> typedDenial=<bool>`. */
const probeFacts = (
  method: string,
  template: string,
  status: number,
  typedDenial: boolean,
): string => `probe=${method.toUpperCase()} ${template} status=${status} typedDenial=${typedDenial}`

/** The kernel's own fact view of the probe: served (a semantic success with no typed denial) or not, never raw status. */
export interface ProbeServedFact {
  readonly served: boolean
  readonly semanticOutcome: string
  readonly typedDenial: boolean
}

export function probeServedFactOf(probe: RecordedProveExchange): ProbeServedFact {
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return { served: false, semanticOutcome: 'unobserved', typedDenial: false }
  const typedDenial = fact.hasTypedDenialError
  return {
    served: fact.semanticOutcome === 'ok' && !typedDenial,
    semanticOutcome: fact.semanticOutcome,
    typedDenial,
  }
}

/** Raw facts of a probe the target did not serve, beside the kernel's own reject (advisory text only). */
const probeOutcomeFacts = (
  probe: RecordedProveExchange,
  template: string,
  fact: ProbeServedFact,
): string =>
  `probe_outcome=${fact.semanticOutcome} ${probeFacts(probe.method, template, probe.status, fact.typedDenial)}`

/** The settled probe as the missing-premise hint reports it (method, path template, recorded status). */
export interface PremiseHintProbe {
  readonly method: string
  readonly template: string
  readonly status: number
}

/**
 * `missing_role_restriction_premise` diagnostic as raw host facts: the veto key, the settled probe
 * (`probe=<METHOD> <template> status=<n> typedDenial=false` — only a probe the kernel's fact view saw served carries
 * these gap facts), the host-recorded denial witness count for the probe's origin + tenant, and the first
 * structural check the live premise resolver failed (`unresolved=`).
 */
export function missingPremiseHint(
  reason: string,
  probe: PremiseHintProbe,
  denialWitnessCount: number,
  unresolved: DynamicPremiseUnresolvedReason | null,
  aliveProbe: RbacAliveProbeFact,
): string {
  return (
    `${reason} veto=${MISSING_ROLE_PREMISE_CODE} ${probeFacts(probe.method, probe.template, probe.status, false)} ` +
    `denialWitnessCount=${denialWitnessCount}${unresolved ? ` unresolved=${unresolved}` : ''}` +
    aliveProbeNote(aliveProbe)
  )
}

/** ` aliveProbe=<kind>[:<reason>|:<status>@<exchangeId>]` when the broker sent (or tried) an alive read, else ''. */
function aliveProbeNote(a: RbacAliveProbeFact): string {
  switch (a.kind) {
    case 'not_probed':
      return ''
    case 'alive':
    case 'not_alive':
      return ` aliveProbe=${a.kind}:${a.status}@${a.exchangeId}`
    case 'unavailable':
    case 'seam_unavailable':
      return ` aliveProbe=${a.kind}:${a.reason}`
    case 'budget_exhausted':
      return ` aliveProbe=${a.kind}`
    default:
      return assertNever(a, 'alive probe fact')
  }
}

/**
 * The head of an RBAC reject hint. A probe the target did not serve leads with `probe_<outcome>: probe_outcome=<outcome>
 * probe=<METHOD> <template> status=<n> typedDenial=<bool>`, then the kernel's reason; a served probe's premise gap
 * renders {@link missingPremiseHint}; any other reject is the kernel's reason alone.
 */
export function rbacRejectHintHead(
  reason: string,
  gap: RolePremiseGapFacts | null,
  probe: RecordedProveExchange,
  template: string,
  served: ProbeServedFact,
): string {
  if (!served.served)
    return `probe_${served.semanticOutcome}: ${probeOutcomeFacts(probe, template, served)}; ${reason}`
  if (gap === null) return reason
  const settled = { method: probe.method, template, status: probe.status }
  return missingPremiseHint(reason, settled, gap.denialWitnessCount, gap.unresolved, gap.aliveProbe)
}
