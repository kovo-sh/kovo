/**
 * The RBAC settlement's rejection-hint assembly (`layer: verify`; advisory text only, never a settlement input): raw host
 * facts of the settled probe and of an open role policy. A probe the target did not serve
 * (`denied` / `not_found` / ...) leads the hint with its `probe_<outcome>` facts ({@link rbacRejectHintHead}), so a
 * `403` / `404` is never buried behind the policy question.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  classifyWriteRedirect,
  type PrgWriteClassification,
} from '../../core/http/prg-write-redirect.ts'
import type { RejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../kernel/support/shared-authz-bedrock.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { RolePremiseGapFacts } from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The target did not serve the lower-role probe: no allow was observed, which says nothing about a role restriction. */
export const RBAC_PROBE_NOT_SERVED_CODE = 'rbac_probe_not_served' satisfies RejectReasonCode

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

/** How the redirect that answered a write reads, on an app served under `observedMounts`. */
export const writeRedirectOf = (
  { status, origin, responseHeaders }: RecordedProveExchange,
  observedMounts: readonly string[],
): PrgWriteClassification =>
  classifyWriteRedirect(
    {
      status,
      target: { kind: 'location', location: headerCI(responseHeaders, 'location'), origin },
    },
    observedMounts,
  )

/**
 * The kernel's wire fold knows no mount, so it reads a write bounced to `/ctx/login` as served; the shared reading denies it.
 * It takes nothing else away: another redirect (a `307`) may still have landed, which policy review asks of its effect.
 */
export function probeServedFactOf(
  probe: RecordedProveExchange,
  observedMounts: readonly string[],
): ProbeServedFact {
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return { served: false, semanticOutcome: 'unobserved', typedDenial: false }
  const typedDenial = fact.hasTypedDenialError
  const isBounced =
    isStateChangingMethod(probe.method) &&
    writeRedirectOf(probe, observedMounts).kind === 'auth_sink'
  if (isBounced) return { served: false, semanticOutcome: 'denied', typedDenial }
  return {
    served: fact.semanticOutcome === 'ok' && !typedDenial,
    semanticOutcome: fact.semanticOutcome,
    typedDenial,
  }
}

/** Raw facts of a probe the target did not serve, beside the settlement's reject (advisory text only). */
const probeOutcomeFacts = (
  probe: RecordedProveExchange,
  template: string,
  fact: ProbeServedFact,
): string =>
  `probe_outcome=${fact.semanticOutcome} ${probeFacts(probe.method, template, probe.status, fact.typedDenial)}`

/** The settled probe as the open-policy hint reports it (method, path template, recorded status). */
interface PremiseHintProbe {
  readonly method: string
  readonly template: string
  readonly status: number
}

/** An open role policy as raw host facts: the settled probe and the host-recorded denials on its origin + tenant. */
const openPolicyHint = (
  reason: string,
  probe: PremiseHintProbe,
  denialWitnessCount: number,
): string =>
  `${reason}: ${probeFacts(probe.method, probe.template, probe.status, false)} ` +
  `denialWitnessCount=${denialWitnessCount}`

/**
 * The head of an RBAC reject hint. A probe the target did not serve leads with `probe_<outcome>: probe_outcome=<outcome>
 * probe=<METHOD> <template> status=<n> typedDenial=<bool>`, then the reason; a served probe's open policy renders
 * {@link openPolicyHint}; any other reject is the reason alone.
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
  return openPolicyHint(reason, settled, gap.denialWitnessCount)
}

/** Host-ledger denial witnesses as the write-side facts: the state-changing count and their `METHOD <template>` routes. */
export function writeDenialFactsOf(
  witnesses: readonly { readonly method: string; readonly pathAndQuery: string }[],
): Pick<RolePremiseGapFacts, 'writeDenialWitnesses' | 'writeDenialRoutes'> {
  const writes = witnesses.filter(w => isStateChangingMethod(w.method))
  const routes = new Set(
    writes.map(w => `${w.method.toUpperCase()} ${normalizePathTemplate(w.pathAndQuery)}`),
  )
  return { writeDenialWitnesses: writes.length, writeDenialRoutes: [...routes] }
}

/** ` writeDenialWitnesses=<n>[ writeDenialRoutes=[METHOD /template; ...]]`: the write-side denial witness fact. */
export function writeDenialFactsNote(
  f: Pick<RolePremiseGapFacts, 'writeDenialWitnesses' | 'writeDenialRoutes'>,
): string {
  const routes = f.writeDenialRoutes
  return (
    ` writeDenialWitnesses=${f.writeDenialWitnesses}` +
    (routes.length > 0 ? ` writeDenialRoutes=[${routes.join('; ')}]` : '')
  )
}
