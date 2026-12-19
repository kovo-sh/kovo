/**
 * PGT-E5: the `sensitive_disclosure` prove route (`layer: verify`). It maps a finished round's role-tagged recorded arms
 * and its claimed JSON paths (`kovo.bind({ params })` / `--args`) onto a `SensitiveDisclosureCausalSpec`, records the
 * anonymous control of every exposure through the shared host control spine, and settles through
 * `settleSensitiveDisclosureCausal` -> `kernel.evaluateCausalProof` (the only verdict source; relayed verbatim).
 *  - `secret_mint`: the first `lowBefore`, `plant` and `exposure` arms; param `fieldPath`; optionally (C101 M2, a
 *    2-role tenant) the first `served` (the victim's) and `withheld` (the viewer's) reads of ONE exact request after
 *    the plant, tagged together or not at all.
 *  - `projection_differential`: the i-th `privileged`, `lowBefore` and `exposure` arms form target i (`>= 2` targets,
 *    equal counts); params `privilegedEntityPath`, `privilegedFieldPath`, `exposureEntityPath`, `exposureFieldPath`.
 * Every producer miss is a typed host reject naming its unarmed reason; the host never judges a status or a body.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  visibilityDenialArms,
  type CausalProofFacadeResult,
  type SensitiveDisclosureCausalRequest,
} from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { evaluateCausalProofWithKis } from './prove-causal-authz-settlement.ts'
import {
  bindSensitiveDisclosureSpec,
  buildSensitiveDisclosureCausalRequest,
  type DisclosureCodecPath,
  type DisclosureTargetIds,
  type SensitiveDisclosureCausalSpec,
  type SensitiveDisclosureUnarmedReason,
} from './prove-causal-disclosure-producer.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundFactExchanges } from './prove-identity-binding-settlement.ts'
import { oracleModeContractsOf, resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts, type RoundRejectFacts } from './prove-reject-facts-types.ts'
import { contractRoleSlotGap } from './prove-role-arity.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'

/** The route's canonical name (it rides the `field_scope_rls` settlement kind, dispatched by name). */
export const SENSITIVE_DISCLOSURE_ORACLE = 'sensitive_disclosure'
const ORACLE = SENSITIVE_DISCLOSURE_ORACLE
const SECRET_MINT = 'secret_mint'
const PROJECTION = 'projection_differential'

/** The round's claim: a spec plus its exposure arms, or the host gap naming what is missing. */
type DisclosureClaim =
  | {
      readonly kind: 'claim'
      readonly spec: SensitiveDisclosureCausalSpec
      readonly exposures: readonly RecordedProveExchange[]
    }
  | { readonly kind: 'gap'; readonly reasonCode: string; readonly hint: string }

class ClaimGap extends Error {
  readonly reasonCode: string
  constructor(reasonCode: string, hint: string) {
    super(hint)
    this.reasonCode = reasonCode
  }
}

function pathParam(args: Readonly<Record<string, unknown>>, key: string): DisclosureCodecPath {
  const raw = args[key]
  if (typeof raw !== 'string' && !Array.isArray(raw))
    throw new ClaimGap(
      'missing_disclosure_claim',
      `Name the claimed JSON path: kovo.bind({ params: { ${key} } }) or --args ${key}.`,
    )
  try {
    return parseProveJsonPath(raw as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw new ClaimGap('missing_disclosure_claim', `${key}: ${err.message}`)
  }
}

/** A projection differential's per-role arity: one privileged / lowBefore / exposure arm per entity, >= 2 entities. */
const PROJECTION_MIN_ARMS: Readonly<Record<string, number>> = {
  privileged: 2,
  lowBefore: 2,
  exposure: 2,
}

function claimOf(core: ProveHostCore, state: RoundState, mode: string): DisclosureClaim {
  const modes = oracleModeContractsOf(ORACLE, mode)
  const armsOf = (role: string): RecordedProveExchange[] => {
    const tags = new Set([role, ...modes.flatMap(m => m.roleAliases[role] ?? [])])
    return state.exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  }
  const arms = (role: string): [RecordedProveExchange, ...RecordedProveExchange[]] => {
    const [first, ...rest] = armsOf(role)
    if (first === undefined)
      throw new ClaimGap(
        'missing_witness_role',
        `Bind the ${role} arm: kovo.bind({ ${role}: res }).`,
      )
    return [first, ...rest]
  }
  const args = effectiveProveArgs(state.bindings)
  try {
    if (mode === SECRET_MINT) {
      const exposure = arms('exposure')[0]
      const [served, withheld] = [armsOf('served')[0], armsOf('withheld')[0]]
      if ((served === undefined) !== (withheld === undefined))
        throw new ClaimGap(
          'missing_witness_role',
          'Bind both arms: kovo.bind({ served: a, withheld: b }).',
        )
      return {
        kind: 'claim',
        exposures: [exposure],
        spec: {
          mode: SECRET_MINT,
          plant: arms('plant')[0].exchangeId,
          lowBefore: arms('lowBefore')[0].exchangeId,
          exposure: exposure.exchangeId,
          fieldPath: pathParam(args, 'fieldPath'),
          withheldPair:
            served === undefined || withheld === undefined
              ? { kind: 'untagged' }
              : { kind: 'tagged', served: served.exchangeId, withheld: withheld.exchangeId },
        },
      }
    }
    const privileged = arms('privileged')
    const lowBefore = arms('lowBefore')
    const exposures = arms('exposure')
    if (privileged.length !== lowBefore.length || privileged.length !== exposures.length)
      throw new ClaimGap(
        'ambiguous_witness_role',
        `Tag one privileged, lowBefore and exposure arm per entity (got ${privileged.length} / ` +
          `${lowBefore.length} / ${exposures.length}).`,
      )
    const target = (i: number): DisclosureTargetIds => ({
      privileged: privileged[i]!.exchangeId,
      lowBefore: lowBefore[i]!.exchangeId,
      exposure: exposures[i]!.exchangeId,
    })
    if (privileged.length < 2)
      throw new ClaimGap(
        'missing_witness_role',
        `A projection differential needs >= ${PROJECTION_MIN_ARMS['privileged']} entities.`,
      )
    const [, , ...rest] = privileged
    return {
      kind: 'claim',
      exposures,
      spec: {
        mode: PROJECTION,
        privilegedSite: {
          entityPath: pathParam(args, 'privilegedEntityPath'),
          fieldPath: pathParam(args, 'privilegedFieldPath'),
        },
        exposureSite: {
          entityPath: pathParam(args, 'exposureEntityPath'),
          fieldPath: pathParam(args, 'exposureFieldPath'),
        },
        targets: [target(0), target(1), ...rest.map((_, i) => target(i + 2))],
      },
    }
  } catch (err) {
    if (!(err instanceof ClaimGap)) throw err
    core.onCounter?.(`coding_prove.sensitive_disclosure.claim_gap.${err.reasonCode}`)
    return { kind: 'gap', reasonCode: err.reasonCode, hint: err.message }
  }
}

/** `sensitive_disclosure` -> `settleSensitiveDisclosureCausal` -> `kernel.evaluateCausalProof`, relayed verbatim. */
export async function settleSensitiveDisclosureRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode = input.mode ?? SECRET_MINT
  if (mode !== SECRET_MINT && mode !== PROJECTION)
    return rejectedSettlement(
      pathTemplate,
      'missing_disclosure_claim',
      `Name the mode: ${SECRET_MINT} or ${PROJECTION}.`,
    )
  const claim = claimOf(core, state, mode)
  if (claim.kind === 'gap')
    return withRejectFacts(
      rejectedSettlement(pathTemplate, claim.reasonCode, claim.hint),
      claim.reasonCode === 'missing_witness_role'
        ? contractRoleSlotGap(
            core.personaMap.keys(),
            state.exchanges,
            oracleModeContractsOf(ORACLE, mode),
            mode === PROJECTION ? PROJECTION_MIN_ARMS : {},
          )
        : null,
    )
  // The producer cites each exposure's latest anonymous replay after the victim arm (the host records it here).
  for (const exposure of claim.exposures) await armPlannedAnonReplay(core, state, input, exposure)
  const settled = await settleSensitiveDisclosureCausal(core, state, claim.spec)
  const probePath = normalizePathTemplate(claim.exposures[0]!.path)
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
  return confirmedSettlement(result.verdict.confirmed, probePath, result.verdict.reason, {
    oracle: ORACLE,
    mode,
    vulnClass: resolveOracleRoute(ORACLE)?.kernelVulnClass,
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
type SensitiveDisclosureCausalSettlement =
  | { readonly kind: 'unarmed'; readonly reason: SensitiveDisclosureUnarmedReason }
  | {
      readonly kind: 'evaluated'
      readonly request: SensitiveDisclosureCausalRequest
      readonly result: CausalProofFacadeResult
    }

/**
 * PGT-E2: settle an authorized-read `sensitive_disclosure` (`secret_mint` / `projection_differential` across an
 * `outranked_peer_denied` or, C101 M2, a 2-role `role_withheld_projection` boundary; or, canary-less custody W2, a
 * cross-tenant `secret_mint` under a third-tenant `peer_denied` control) on `kernel.evaluateCausalProof`. The host only binds the citation to its custody
 * and cites the round's raw ledger (`prove-causal-disclosure-producer.ts`); the kernel seals, mints every arm, decides.
 */
export async function settleSensitiveDisclosureCausal(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureCausalSettlement> {
  const bound = await bindSensitiveDisclosureSpec(core, state, spec)
  if (bound.kind === 'unarmed') {
    core.onCounter?.(
      `coding_prove.sensitive_disclosure.causal_unarmed.${unarmedReasonLabel(bound.reason)}`,
    )
    return bound
  }
  const request = buildSensitiveDisclosureCausalRequest(
    bound.binding,
    roundFactExchanges(core, state),
  )
  const result = evaluateCausalProofWithKis(core, request)
  core.onCounter?.(
    result.ok
      ? 'coding_prove.sensitive_disclosure.causal_confirmed'
      : `coding_prove.sensitive_disclosure.causal_rejected.${result.rejectCode}`,
  )
  return { kind: 'evaluated', request, result }
}
