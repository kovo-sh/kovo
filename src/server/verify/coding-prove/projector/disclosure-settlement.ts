/**
 * The pure half of a `sensitive_disclosure` settlement (`layer: verify`, synchronous, zero sends): a citation the host
 * already bound to its custody (`prove-sensitive-disclosure-route.ts`, which sends the anonymous and third-tenant
 * controls) plus the round's raw ledger -> `kernel.evaluateCausalProof`, the only verdict source, relayed verbatim.
 * The host never judges a status or a body.
 */
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import {
  visibilityDenialArms,
  type CausalProofFacadeResult,
  type SensitiveDisclosureCausalRequest,
} from '../../../kernel/index.ts'
import { assertNever } from '../../../run-status.ts'
import type { PreparedSettlementContext } from '../oracle-module-contract.ts'
import {
  buildSensitiveDisclosureCausalRequest,
  disclosureArmIds,
  sameRequest,
  type SensitiveDisclosureBindResult,
  type SensitiveDisclosureCausalSpec,
  type SensitiveDisclosureUnarmedReason,
} from '../prove-causal-disclosure-producer.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { isWireOk } from '../support/wire-reading.ts'
import { causalMissRejection } from '../causal/producer-kit.ts'
import { resolveOracleRoute, roleTagsWithSynonyms } from '../prove-oracle-routing.ts'
import { withRejectFacts, type RoundRejectFacts } from '../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { ProofRoundEnvelope } from '../prove-round-envelope.ts'
import { adjudicateRoundProbe } from '../prove-round-probe.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { judgeKernelWithKis, type JudgePort } from './kernel-kis-judge.ts'

/** The route's canonical name (it rides the `field_scope_rls` settlement kind, dispatched by name). */
export const SENSITIVE_DISCLOSURE_ORACLE = 'sensitive_disclosure'

/** A `sensitive_disclosure` round after host preparation: a claim gap already settled, or its citation's host binding. */
export type PreparedDisclosure =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'claimed'
      readonly mode: SensitiveDisclosureCausalSpec['mode']
      /** The first exposure, as recorded. */
      readonly exposure: RecordedProveExchange
      readonly bound: SensitiveDisclosureBindResult
    }

/** Relay a prepared disclosure round: its claim gap, its typed unarmed reason, or the kernel's verdict. */
export function settlePreparedDisclosure(
  {
    core,
    state,
    envelope,
  }: Pick<PreparedSettlementContext<unknown>, 'core' | 'state' | 'envelope'>,
  prepared: PreparedDisclosure,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  adjudicateRoundProbe(state, prepared.exposure, state.exchanges)
  const probePath = normalizePathTemplate(prepared.exposure.path)
  const settled = judgeDisclosure(core, sealDisclosure(envelope, prepared.bound))
  if (settled.kind === 'unarmed') {
    const code = unarmedRejectCodeOf(settled.reason, envelope)
    return withRejectFacts(
      rejectedSettlement(
        probePath,
        code,
        `Host custody could not arm the disclosure: ${settled.reason.kind}.`,
        `${code}.${settled.reason.kind}`,
      ),
      unarmedControlGapOf(settled.reason),
    )
  }
  const { result, request } = settled
  if (!result.ok) return causalMissRejection(probePath, result)
  return confirmedSettlement(result.verdict, probePath, result.verdict.reason, {
    oracle: SENSITIVE_DISCLOSURE_ORACLE,
    mode: prepared.mode,
    vulnClass: resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.kernelVulnClass,
    decidingExchangeId: prepared.exposure.exchangeId,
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
  return [...new Set([...parties, ...disclosureArmIds(d)])]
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
    case 'viewer_named_in_foreign_write':
    case 'anon_control_missing':
      return r.kind
    default: {
      const unreachable: never = r
      throw new TypeError(`unknown disclosure unarmed reason ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Whether the round recorded an anonymous send of every exposure's own request and none was served. An exposure is any
 * arm the route's registry reads as one: tagged `exposure`, or an alias such as the marked `probe`. The producer names a
 * mint gap before it looks for that control, and the Tier 2 anonymous veto skips this family, so it is read here.
 */
function anonymousRefusedEveryExposure({
  exchanges,
}: Pick<ProofRoundEnvelope, 'exchanges'>): boolean {
  const modes = resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.spec.modes ?? []
  const tags = new Set(roleTagsWithSynonyms(modes, 'exposure'))
  const exposures = exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  return (
    exposures.length > 0 &&
    exposures.every(exposure => {
      const anon = exchanges.filter(
        e => e.actorPersona === ANONYMOUS_PERSONA && sameRequest(e, exposure),
      )
      return anon.length > 0 && !anon.some(isWireOk)
    })
  )
}

/**
 * The host code of an unarmed disclosure. A gap in Tier 1 custody alone is a `structural_block` Tier 2 may review, but
 * only beside a refused anonymous control; a missing arm, an anonymous viewer or a missing anonymous control never is.
 */
export function unarmedRejectCodeOf(
  reason: SensitiveDisclosureUnarmedReason,
  round: Pick<ProofRoundEnvelope, 'exchanges'>,
): 'causal_disclosure_custody_blocked' | 'causal_disclosure_unarmed' {
  switch (reason.kind) {
    case 'secret_mint_unbound':
    case 'secret_mint_ambiguous':
    case 'third_tenant_control_missing':
    case 'outranked_peer_denial_missing':
    case 'withheld_pair_untagged':
    case 'victim_tenancy_unattested':
    case 'viewer_named_in_foreign_write':
      return anonymousRefusedEveryExposure(round)
        ? 'causal_disclosure_custody_blocked'
        : 'causal_disclosure_unarmed'
    case 'anon_control_missing':
    case 'viewer_anonymous':
    case 'arm_unrecorded':
      return 'causal_disclosure_unarmed'
    default:
      return assertNever(reason, 'SensitiveDisclosureUnarmedReason')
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
    case 'viewer_named_in_foreign_write':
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

/** Seal a host-bound disclosure citation over the raw ledger of the round's envelope. */
export const sealDisclosure = (
  round: ProofRoundEnvelope,
  bound: SensitiveDisclosureBindResult,
): SealedDisclosure =>
  bound.kind === 'unarmed'
    ? bound
    : {
        kind: 'sealed',
        request: buildSensitiveDisclosureCausalRequest(bound.binding, round.factExchanges),
      }

/** Evaluate a sealed disclosure citation (an unarmed one never reaches the kernel). */
export function judgeDisclosure(
  core: JudgePort,
  sealed: SealedDisclosure,
): SensitiveDisclosureCausalSettlement {
  if (sealed.kind === 'unarmed') {
    core.onCounter?.(
      `coding_prove.sensitive_disclosure.causal_unarmed.${unarmedReasonLabel(sealed.reason)}`,
    )
    return sealed
  }
  const { request } = sealed
  const { verdict: result } = judgeKernelWithKis(core, {
    family: request.family,
    evaluate: () => core.kernel.evaluateCausalProof(request),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: port => port.onCausalProofEvaluated(request, verdict),
    }),
  })
  core.onCounter?.(
    result.ok
      ? 'coding_prove.sensitive_disclosure.causal_confirmed'
      : `coding_prove.sensitive_disclosure.causal_rejected.${result.rejectCode}`,
  )
  return { kind: 'evaluated', request, result }
}
