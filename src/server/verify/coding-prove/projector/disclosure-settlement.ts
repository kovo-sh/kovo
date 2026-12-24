/**
 * The pure half of a `sensitive_disclosure` settlement (`layer: verify`, synchronous, zero sends): a citation the host
 * already bound to its custody (`prove-sensitive-disclosure-route.ts`, which sends the anonymous and third-tenant
 * controls) plus the round's raw ledger -> the `sensitive_disclosure` projector -> `kernel.evaluateCausalProof`, the
 * only verdict source, relayed verbatim. The host never judges a status or a body.
 */
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import {
  visibilityDenialArms,
  type CausalProofFacadeResult,
  type SensitiveDisclosureCausalRequest,
} from '../../../kernel/index.ts'
import { assertNever } from '../../../run-status.ts'
import type { ProjectorSettlementContext } from '../oracle-module-contract.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../oracles/generated-oracle-projectors.ts'
import {
  buildSensitiveDisclosureCausalRequest,
  type SensitiveDisclosureBindResult,
  type SensitiveDisclosureCausalSpec,
  type SensitiveDisclosureUnarmedReason,
} from '../prove-causal-disclosure-producer.ts'
import type { CausalKisCore } from '../prove-causal-authz-settlement.ts'
import { causalMissRejection } from '../prove-causal-veto.ts'
import { roundFactExchanges } from '../prove-fact-exchange-views.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { resolveOracleRoute } from '../prove-oracle-routing.ts'
import { withRejectFacts, type RoundRejectFacts } from '../prove-reject-facts-types.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { evaluateIdSlotRequest } from './live-settlement.ts'

/** The route's canonical name (it rides the `field_scope_rls` settlement kind, dispatched by name). */
export const SENSITIVE_DISCLOSURE_ORACLE = 'sensitive_disclosure'

/** A `sensitive_disclosure` round after host preparation: a claim gap already settled, or its citation's host binding. */
export type PreparedDisclosure =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'claimed'
      readonly mode: SensitiveDisclosureCausalSpec['mode']
      /** The first exposure's recorded path. */
      readonly exposurePath: string
      readonly bound: SensitiveDisclosureBindResult
    }

/** Relay a prepared disclosure round: its claim gap, its typed unarmed reason, or the kernel's verdict. */
export function settlePreparedDisclosure(
  { core, state }: ProjectorSettlementContext,
  prepared: PreparedDisclosure,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  const probePath = normalizePathTemplate(prepared.exposurePath)
  const settled = judgeDisclosure(core, sealDisclosure(core, state, prepared.bound))
  if (settled.kind === 'unarmed')
    return withRejectFacts(
      rejectedSettlement(
        probePath,
        'causal_disclosure_unarmed',
        `Host custody could not arm the disclosure: ${settled.reason.kind}.`,
        `causal_disclosure_unarmed.${settled.reason.kind}`,
      ),
      unarmedControlGapOf(settled.reason),
    )
  const { result, request } = settled
  if (!result.ok) return causalMissRejection(probePath, result)
  return confirmedSettlement(result.verdict, probePath, result.verdict.reason, {
    oracle: SENSITIVE_DISCLOSURE_ORACLE,
    mode: prepared.mode,
    vulnClass: resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.kernelVulnClass,
    exchangeIds: citedArmsOf(request),
  })
}

/** Every arm the settled request cites (boundary + disclosure; `otherWrites` are uncited context). */
export function citedArmsOf(request: SensitiveDisclosureCausalRequest): readonly string[] {
  const { boundary, disclosure: d } = request
  const [c, e] = [boundary.control, boundary.entitlement]
  const parties =
    e.kind === 'outranked_peer_denied'
      ? [e.victim, ...visibilityDenialArms(e.peer).all, e.actorScopeTwinDenial]
      : c.kind === 'same_request_withheld' && e.kind === 'role_withheld_projection'
        ? [e.victim, c.served, c.withheld]
        : c.kind === 'peer_denied' && e.kind === 'victim_tenancy'
          ? [e.victim, c.ctrl]
          : [boundary.probe]
  const effect =
    d.kind === 'secret_mint'
      ? [d.lowBefore, d.plant, d.exposure, d.anonControl]
      : d.targets.flatMap(t => [t.privileged, t.lowBefore, t.exposure, t.anonControl])
  return [...new Set([...parties, ...effect])]
}

/** Stable counter label of an unarmed reason. */
function unarmedReasonLabel(r: SensitiveDisclosureUnarmedReason): string {
  switch (r.kind) {
    case 'victim_tenancy_unattested':
    case 'third_tenant_control_missing':
      return `${r.kind}.${r.reason}`
    case 'arm_unrecorded':
    case 'viewer_anonymous':
    case 'secret_mint_unbound':
    case 'secret_mint_ambiguous':
    case 'outranked_peer_denial_missing':
    case 'withheld_pair_untagged':
    case 'anon_control_missing':
      return r.kind
    default: {
      const unreachable: never = r
      throw new TypeError(`unknown disclosure unarmed reason ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The missing control leg behind an unarmed disclosure (`null`: the host could not arm it for another reason): the
 * exposure's anonymous replay, or the boundary's control (outranked-peer denial / served-withheld pair).
 */
export function unarmedControlGapOf(
  reason: SensitiveDisclosureUnarmedReason,
): RoundRejectFacts | null {
  switch (reason.kind) {
    case 'anon_control_missing':
      return { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'anon' } }
    case 'outranked_peer_denial_missing':
    case 'withheld_pair_untagged':
    case 'third_tenant_control_missing':
      return { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'control' } }
    case 'arm_unrecorded':
    case 'viewer_anonymous':
    case 'secret_mint_unbound':
    case 'secret_mint_ambiguous':
    case 'victim_tenancy_unattested':
      return null
    default:
      return assertNever(reason, 'SensitiveDisclosureUnarmedReason')
  }
}

/** The causal settlement of an authorized-read disclosure: a typed producer miss, or the kernel's evaluation. */
export type SensitiveDisclosureCausalSettlement =
  | { readonly kind: 'unarmed'; readonly reason: SensitiveDisclosureUnarmedReason }
  | {
      readonly kind: 'evaluated'
      readonly request: SensitiveDisclosureCausalRequest
      readonly result: CausalProofFacadeResult
    }

/** A host-bound citation with the round's raw ledger sealed into its request (an unarmed one has none). */
export type SealedDisclosure =
  | Extract<SensitiveDisclosureBindResult, { readonly kind: 'unarmed' }>
  | { readonly kind: 'sealed'; readonly request: SensitiveDisclosureCausalRequest }

/** Seal a host-bound disclosure citation over the round's raw ledger as it stands. */
export const sealDisclosure = (
  core: ProveHostCore,
  state: RoundState,
  bound: SensitiveDisclosureBindResult,
): SealedDisclosure =>
  bound.kind === 'unarmed'
    ? bound
    : {
        kind: 'sealed',
        request: buildSensitiveDisclosureCausalRequest(
          bound.binding,
          roundFactExchanges(core, state),
        ),
      }

/** Evaluate a sealed disclosure citation (an unarmed one never reaches the kernel). */
export function judgeDisclosure(
  core: CausalKisCore,
  sealed: SealedDisclosure,
): SensitiveDisclosureCausalSettlement {
  if (sealed.kind === 'unarmed') {
    core.onCounter?.(
      `coding_prove.sensitive_disclosure.causal_unarmed.${unarmedReasonLabel(sealed.reason)}`,
    )
    return sealed
  }
  const { ledger, ...custody } = sealed.request
  const { sensitive_disclosure: projector } = GENERATED_ORACLE_PROJECTORS
  const facts = ledger.map(exchange => ({ exchange, arms: [] }))
  const { request, result } = evaluateIdSlotRequest(core, projector, facts, custody)
  core.onCounter?.(
    result.ok
      ? 'coding_prove.sensitive_disclosure.causal_confirmed'
      : `coding_prove.sensitive_disclosure.causal_rejected.${result.rejectCode}`,
  )
  return { kind: 'evaluated', request, result }
}
