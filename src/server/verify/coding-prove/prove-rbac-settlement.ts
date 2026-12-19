/**
 * `intra_tenant_rbac` settlement for `CodingProveHost` proof rounds (`layer: verify`, selection only).
 *
 * Privilege is RELATIVE and behavioral (`core/auth/persona-rank.ts`): persona A outranks persona B in a tenant when
 *   - the operator-declared roles order them (ascending kernel-parity `rankRole`, both ranked), or
 *   - a host-recorded same-tenant denial witness (bound `roleWitnesses` ledger: A's request 2xx where B was denied) shows
 *     it and the declared roles do not order them the other way.
 * The probe is the `probe` slot (`role:` tag / `kovo.bind`), else the first same-tenant authenticated exchange some
 * configured persona outranks; the privileged control is the bound `privilegedControl` slot, else `control`, else the
 * latest earlier same-tenant 2xx call of the probe's own operation + path whose persona outranks the probe's. Exactly one
 * host-verified premise reaches the kernel, in cascade order: a live-ledger wire denial witness, else the ADVISORY
 * `--guard-anchor` / `kovo.bind({ guardAnchor })` (one failing host AST verification falls through, its
 * `guard_anchor_<reason>` stage kept as telemetry), else the mounted source repo's auto-resolved route guard of the
 * probe operation, or the verified guard of the same-file sibling handlers the policy model attests the unguarded route
 * against (same AST verification: a resolved deny-exit body only). The untouched kernel judges premise, control and
 * probe.
 */
import { isDenialWitness } from '../../core/auth/persona-rank.ts'
import * as rolePolicy from '../../boundary/policy/declared-role-policy.ts'
import type {
  ProofScriptGuardAnchor,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import type {
  BoundKernel,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../kernel/index.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import { recordIntentReviewCell, type IntentReviewOutcome } from './prove-rbac-intent-sink.ts'
import { afterPreRound, preRoundShift, type HostOrderFields } from './prove-host-order.ts'
import { tenancyRouteForOperation } from './prove-oracle-routing.ts'
import { decodedRequestOf, isHttp2xx, stepOf } from './prove-request-targets.ts'
import {
  interveningIdOf,
  kernelSubReasonNote,
  type RbacTypedReject,
} from './prove-rbac-subreason-hints.ts'
import {
  completeRbacCausalArms,
  selectPrivilegedControl,
  type ProveRbacPersona,
  type RbacArmBrokerDeps,
} from './prove-rbac-arm-broker.ts'
import { controlExchangesFor, markerReadbackFieldOf } from './prove-rbac-cutover-wiring.ts'
import type { ProveGuardAnchorPort, ProveKernelSnapshotPort } from './prove-host-core.ts'
import {
  adviseNamedAnchor,
  anchorFallthroughNote,
  autoGuardMissNote,
  autoResolvedGuardPremise,
} from './prove-rbac-premise-source.ts'
import { probeDeclaredPolicy, settlementPersonaOrder } from './prove-rbac-premise-query.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { CausalDeltaClaim, RbacSmallDomainK6 } from './prove-causal-authz-settlement.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import {
  refusalFactOf,
  refusedBesideProbe,
  refusedRerouteNote,
  refusedThenDoneNote,
  settleRefusedThenDone,
  type RbacRefusedThenDone,
} from './prove-rbac-refused-then-done.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import type { TenancyTopologyGapFacts, TopologyPivot } from './prove-reject-facts-types.ts'
import { tenancyTopologyGapOf } from './prove-tenancy-reject-facts.ts'
import type {
  RolePremiseGapFacts,
  RolePremisePeerPivot,
  RoundExecutionResult,
} from './prove-round-state.ts'
import {
  missingProbeTagHint,
  proveOperationKeyOf,
  selectSettlementProbe,
} from './prove-tenant-choreography.ts'
import { machineCode } from './prove-terminal-evidence.ts'

export type { ProveRbacPersona }

/** The run's live role-denial ledger / `memberAlive` seam (`unavailable` => only a declared / anchored premise). */
export interface ProveRbacSettlementDeps extends RbacArmBrokerDeps {
  readonly kernel: BoundKernel
  readonly ensureAnonControl: (probe: RecordedProveExchange) => Promise<void>
  /** Host source guard-anchor verifier `input.guardAnchor` binds through (per round, re-validated by the kernel). */
  readonly guardAnchors: ProveGuardAnchorPort
  /** The round's `kovo.bind({ guardAnchor, guardScope })`, else null (`input.guardAnchor` is the CLI spelling). */
  readonly scriptGuardAnchor: ProofScriptGuardAnchor | null
  /** KIS tap on the kernel evaluation (the lead tap's `premise_gap` admission replays a rejected round from it). */
  readonly kernelSnapshots: ProveKernelSnapshotPort
  /**
   * C47 W1-S3b: origin quiescence over the proof window (privileged control / readbacks / probe) off the run fact log.
   * The RBAC kernel takes no quiesce proof, so the host fails a minted proof closed with the tenancy window-soundness rule.
   */
  readonly originQuiesce: (
    window: readonly RecordedProveExchange[],
    mode: 'read' | 'write',
  ) => ProveQuiesceWindow
  /** BH83: the round's host event-order stamps of an exchange (kernel readback windows / chronology compare them). */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  /**
   * Gap 2A W2 (M4c): the round's K6 `small_domain_transition` of a served write, settled by the causal kernel on its
   * outranked-peer `bound_denial` role-differential custody (`settleRbacSmallDomainK6`).
   */
  readonly smallDomainK6: (claim: CausalDeltaClaim) => Promise<RbacSmallDomainK6>
}

/** One settled `intra_tenant_rbac` verdict (`retargetPeerTenancy` closes it into the outcome ADT). */
export interface ProveRbacSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly hint?: string | undefined
  /**
   * Typed facts carried as the rejection witness: the premise gap a `missing_role_restriction_premise` hint renders,
   * or the tenancy pivot of a `cross_tenant_denial_not_role_premise` reject.
   */
  readonly facts?: RolePremiseGapFacts | TenancyTopologyGapFacts | undefined
  readonly citations?: RoundExecutionResult['citations']
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  /** c88 W0-C: a premise gap's observed allow as an `inconclusive` access review cell (never a finding). */
  readonly intentReview?: IntentReviewOutcome | undefined
}

const MISSING_ROLE_PREMISE_CODE = 'missing_role_restriction_premise'
const CROSS_TENANT_DENIAL_CODE = 'cross_tenant_denial_not_role_premise'

/** The tenancy route + mode of a probe whose only denial witness was cross-tenant (decoded read, DELETE, else write). */
function crossTenantPivotOf(probe: {
  readonly method: string
  readonly isReadOperation: boolean
}): TopologyPivot {
  const gap = CROSS_TENANT_DENIAL_CODE
  if (probe.isReadOperation) return { gap, oracle: 'cross_tenant_read', mode: 'read' }
  const mode = probe.method.toUpperCase() === 'DELETE' ? 'delete' : 'write'
  return { gap, oracle: 'cross_tenant_write', mode }
}

/**
 * The privileged control a script bound by tag: the `privilegedControl` slot, else `kovo.diff`'s `control` arm (the SDK
 * v2 differential binds its control arm to `control`). Never a host-inferred exchange.
 */
export function boundPrivilegedControlOf<E extends { readonly roleTag?: string }>(
  exchanges: readonly E[],
): E | undefined {
  return (
    exchanges.find(e => e.roleTag === 'privilegedControl') ??
    exchanges.find(e => e.roleTag === 'control')
  )
}

/** Raw facts of the settled probe: `probe=<METHOD> <template> status=<n> typedDenial=<bool>`. */
const probeFacts = (
  method: string,
  template: string,
  status: number,
  typedDenial: boolean,
): string => `probe=${method.toUpperCase()} ${template} status=${status} typedDenial=${typedDenial}`

/**
 * The target refused the probe itself: the kernel's own fact view of the probe is an auth denial (HTTP 401 / 403 or a
 * typed structured denial) and not a semantic success, so the kernel's probe gate rejects it whatever premise, control
 * or replay follows. Settling here never changes a verdict; it only skips the anonymous-control replay, the live
 * premise resolution and the downstream premise-gap re-check (`missing_role_restriction_premise` is never reported).
 */
function probeDeniedByTarget(
  probe: RecordedProveExchange,
  pathTemplate: string,
): ProveRbacSettlementResult | null {
  const fact = refusalFactOf(probe)
  if (!fact) return null
  return {
    confirmed: false,
    pathTemplate,
    failedStage: 'probe_denied_by_target',
    reasonCode: 'probe_not_ok',
    hint: `veto=probe_denied_by_target ${probeFacts(probe.method, pathTemplate, probe.status, fact.hasTypedDenialError)}`,
  }
}

/**
 * A kernel-confirmed refused-then-done attempt as the round's settled verdict, labelled with the judged refusal's own
 * route (a premise-gap reroute's refusal may sit on another route than the allowed probe that routed it).
 */
const refusedThenDoneConfirmed = (
  rtd: Extract<RbacRefusedThenDone, { kind: 'confirmed' }>,
): ProveRbacSettlementResult => ({
  confirmed: rtd.confirmed,
  pathTemplate: rtd.pathTemplate,
  reasonCode: rtd.reasonCode,
  receipt: rtd.receipt,
})

/** A 3xx answer's `Location` resolved against its origin (absolute / relative spellings compare equal), else null. */
function resolvedLocationOf(ex: RecordedProveExchange): string | null {
  const raw = Object.entries(ex.responseHeaders).find(([k]) => k.toLowerCase() === 'location')?.[1]
  return raw !== undefined && URL.canParse(raw, ex.origin) ? new URL(raw, ex.origin).href : null
}

/**
 * The target answered the probe exactly as it answered the anonymous control of the probe's own operation (the same
 * 3xx with the same resolved `Location` — a login bounce — or the same 404 / 410 masking) while the privileged control
 * got 2xx — the privileged control, else any earlier same-tenant authenticated 2xx of the probe's operation by another
 * persona: the probe persona was denied like an unauthenticated caller. Rejection-only (a probe the target cannot tell
 * from anonymous never confirms), settled before any guard-anchor binding or premise resolution.
 */
function probeMatchesAnonDenial(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  privControl: RecordedProveExchange | undefined,
  pathTemplate: string,
): ProveRbacSettlementResult | null {
  const redirect = probe.status >= 300 && probe.status < 400
  if (!redirect && probe.status !== 404 && probe.status !== 410) return null
  const operation = proveOperationKeyOf(probe)
  const control =
    privControl ??
    exchanges.findLast(
      e =>
        e.actorPersona !== 'anonymous' &&
        e.actorPersona !== probe.actorPersona &&
        e.actorTenant === probe.actorTenant &&
        e.seq < probe.seq &&
        e.pathAndQuery === probe.pathAndQuery &&
        proveOperationKeyOf(e) === operation,
    )
  if (!control || !isHttp2xx(control.status)) return null
  const location = redirect ? resolvedLocationOf(probe) : null
  if (redirect && location === null) return null
  const anon = exchanges.find(
    e =>
      e.actorPersona === 'anonymous' &&
      e.status === probe.status &&
      e.method.toUpperCase() === probe.method.toUpperCase() &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === operation &&
      (!redirect || resolvedLocationOf(e) === location),
  )
  if (!anon) return null
  return {
    confirmed: false,
    pathTemplate,
    failedStage: 'probe_denied_by_target',
    reasonCode: 'probe_not_ok',
    hint:
      `veto=probe_denied_by_target ${probeFacts(probe.method, pathTemplate, probe.status, false)} ` +
      `matchesAnonControl=${stepOf(exchanges, anon)}${redirect ? ' sameLocation=true' : ''} ` +
      `authorizedControl=${stepOf(exchanges, control)}`,
  }
}

/**
 * A CLI `--guard-anchor` that contradicts the round's `kovo.bind({ guardAnchor })` (the one anchor rejection that still
 * aborts the round: the worker named two premises) settles under the reject-lattice-registered malformed whitebox-guard
 * citation code (`premise_gap`), never the lattice's unknown-code `refuted` fallback. An anchor that merely fails host
 * verification is advisory (`adviseNamedAnchor`). The dynamic stage rides `failedStage` and the hint.
 */
const GUARD_ANCHOR_REJECT_CODE = 'invalid_whitebox_guard_premise'

const guardAnchorRejection = (
  failedStage: string,
  pathTemplate: string,
  hint: string,
): ProveRbacSettlementResult => ({
  confirmed: false,
  pathTemplate,
  failedStage,
  reasonCode: GUARD_ANCHOR_REJECT_CODE,
  hint: `${hint} (${failedStage})`,
})

/** The settled probe as the missing-premise hint reports it (method, path template, recorded status). */
export interface PremiseHintProbe {
  readonly method: string
  readonly template: string
  readonly status: number
}

/**
 * `missing_role_restriction_premise` diagnostic as raw host facts: the veto key, the settled probe
 * (`probe=<METHOD> <template> status=<n> typedDenial=false` — a typed denial settles earlier as
 * `probe_denied_by_target`), the host-recorded denial witness count for the probe's origin + tenant, and the first
 * structural check the live premise resolver failed (`unresolved=`).
 */
export function missingPremiseHint(
  reason: string,
  probe: PremiseHintProbe,
  denialWitnessCount: number,
  unresolved: DynamicPremiseUnresolvedReason | null,
): string {
  return (
    `${reason} veto=${MISSING_ROLE_PREMISE_CODE} ${probeFacts(probe.method, probe.template, probe.status, false)} ` +
    `denialWitnessCount=${denialWitnessCount}${unresolved ? ` unresolved=${unresolved}` : ''}`
  )
}

const normId = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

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

/** The paired equal-rank peers of the probe persona plus the typed pivot (route + mode) they settle through. */
export interface PeerWritePivot extends RolePremisePeerPivot {
  readonly probePersona: string
  readonly role: string | null
}

/**
 * Peer pivot of a `missing_role_restriction_premise` gap: the same-tenant personas paired against the probe at the
 * kernel's own equal non-elevated peer tier (`assessPeerTier`). Read vs write comes from the shared protocol decoder's
 * decoded operation (`isReadOperation`: a POST-carried GraphQL query / RPC read is a read), never the raw HTTP verb.
 * `null` when no peer qualifies.
 */
export function peerWritePivotOf(
  probe: {
    readonly method: string
    readonly actorPersona: string | null
    readonly isReadOperation: boolean
  },
  pairedPersonas: readonly (string | null | undefined)[],
  tenant: string | null,
  personaInfoOf: (persona: string) => ProveRbacPersona,
): PeerWritePivot | null {
  if (!probe.actorPersona || !tenant) return null
  const self = personaInfoOf(probe.actorPersona)
  const peers = [...new Set(pairedPersonas)].flatMap(id => {
    if (!id || normId(id) === normId(probe.actorPersona)) return []
    const p = personaInfoOf(id)
    return normId(p.tenant) === normId(tenant) && assessPeerTier(p.role, self.role) ? [p.id] : []
  })
  if (peers.length === 0) return null
  const mode = probe.isReadOperation
    ? 'read'
    : probe.method.toUpperCase() === 'DELETE'
      ? 'delete'
      : 'write'
  const route = tenancyRouteForOperation(probe).canonical
  return { route, mode, probePersona: probe.actorPersona, role: self.role, peers }
}

/** Kernel code: a non-probe write in the readback (cited `intervening`) or witness->probe (`windowMutation`) window. */
const INTERVENING_ROLE_MUTATION_CODE = 'intervening_role_mutation'
const WITNESS_WINDOW_NOTE = ` rewitness_denial_window: a write (any persona, the actor included) may lie between the denial witnesses \
and the probe; re-witness in ONE round: every setup / role write first, then owner sibling -> member sibling -> probe, no write between`

/**
 * Re-witness guidance for an `intervening_role_mutation` rejection: a write other than the probe landed inside the
 * readback window, so the round's before/after state no longer isolates the probe (setup contamination, not a target
 * refutation). The kernel verdict and code stay untouched (nothing is admitted); the note only names the in-round
 * re-witness the next script needs. `''` for any other code.
 */
export function interveningRoleMutationNote(code: string): string {
  if (code !== INTERVENING_ROLE_MUTATION_CODE) return ''
  return (
    ' rewitness_in_round: a state-changing request other than the probe (the kernel-named intervening exchange) ' +
    'may lie inside the readback window (sent after beforeRead was sent, before afterRead completed), so this round ' +
    'does not isolate the probe (setup contamination, not ' +
    'a target refutation); re-witness in ONE round: every setup / role write BEFORE the privilegedControl, then ' +
    'privilegedControl -> beforeRead -> probe -> afterRead with no other write in between'
  )
}

/** Sorted top-level JSON body field names of a recorded request (`none` for a non-object / absent body). */
const bodyFieldsOf = (e: RecordedProveExchange): string =>
  e.requestJson !== null && typeof e.requestJson === 'object' && !Array.isArray(e.requestJson)
    ? Object.keys(e.requestJson).sort().join(',') || 'none'
    : 'none'

/**
 * Names the kernel's typed intervening citation (`<exchangeId>[#seq]`) as recorded
 * METHOD / path / persona, and — when it is another persona's write on the probe's own operation (a higher-role control
 * the round could not isolate) — that the control must replay the probe's EXACT request body / shape, differing only
 * in the minted canary, sent before beforeRead. Advisory text only; `''` for any other code.
 */
export function interveningExchangeNote(
  code: string,
  kernel: RbacTypedReject,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): string {
  if (code !== INTERVENING_ROLE_MUTATION_CODE) return ''
  const id = interveningIdOf(kernel)
  if (!id) return kernel.windowMutation === true ? WITNESS_WINDOW_NOTE : ''
  const mid =
    exchanges.find(e => e.exchangeId === id) ??
    exchanges.find(e => id.startsWith(`${e.exchangeId}#`))
  if (!mid) return ` intervening_exchange=${id}`
  const head =
    ` intervening_exchange=${mid.exchangeId} ${mid.method.toUpperCase()} ${mid.path} persona=${mid.actorPersona}` +
    (mid.roleTag ? ` role=${mid.roleTag}` : '')
  if (
    proveOperationKeyOf(mid) !== proveOperationKeyOf(probe) ||
    mid.actorPersona === probe.actorPersona
  )
    return `${head}: send this write before the privilegedControl, or drop it`
  const [fields, probeFields] = [bodyFieldsOf(mid), bodyFieldsOf(probe)]
  return (
    `${head}: another persona's write on the probe's own operation inside the readback window` +
    (fields !== probeFields ? ` (body fields [${fields}] vs the probe's [${probeFields}])` : '') +
    "; the higher-role privilegedControl must send the probe's EXACT request body / shape (same method, path and " +
    'fields), differing ONLY in the minted canary value, exactly once, BEFORE beforeRead'
  )
}

/**
 * Gap 2A W2 (M4c): a served write's K6 claim, the UNIQUE pre-probe non-read `victimSetup` of another persona with the
 * tagged owner `beforeRead` / `afterRead`, settled by the causal kernel on its `bound_denial` role-differential custody
 * (`deps.smallDomainK6`). The kernel's verdict is the claim's verdict, relayed verbatim (a miss through
 * `causalMissRejection`, its UNSAT witness kept). `null`: no K6 claim, or a producer miss (counted), so the
 * role-premise kernel settles the probe.
 */
async function smallDomainK6Verdict(
  deps: ProveRbacSettlementDeps,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  beforeRead: RecordedProveExchange | undefined,
  afterRead: RecordedProveExchange | undefined,
): Promise<ProveRbacSettlementResult | null> {
  if (decodedRequestOf(probe).isReadOperation || !beforeRead || !afterRead) return null
  const setups = exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      !decodedRequestOf(e).isReadOperation,
  )
  const [create] = setups
  if (create === undefined || setups.length > 1) return null
  const k6 = await deps.smallDomainK6({ probe, create, baseline: beforeRead, readback: afterRead })
  if (k6.kind === 'unarmed')
    deps.onCounter(`coding_prove.rbac.small_domain_k6_unarmed.${k6.reason}`)
  if (k6.kind !== 'settled') return null
  const pathTemplate = normalizePathTemplate(probe.path)
  const { result } = k6
  if (result.ok)
    return {
      confirmed: result.verdict.confirmed,
      pathTemplate,
      reasonCode: machineCode('kernel_confirmed', result.verdict.reason),
      receipt: {
        oracle: 'intra_tenant_rbac',
        causalFamily: result.family,
        exchangeIds: k6.exchangeIds,
      },
    }
  return causalMissRejection(pathTemplate, result)
}

/** The tenant-wide RBAC verdict (`retargetPeerTenancy` closes it into the settlement outcome ADT). */
export async function settleProveIntraTenantRbac(
  deps: ProveRbacSettlementDeps,
  exchanges: RecordedProveExchange[],
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  mutationMarker: string | undefined,
): Promise<ProveRbacSettlementResult> {
  const order = settlementPersonaOrder(deps)
  const outranked = (e: RecordedProveExchange): boolean =>
    e.actorPersona !== 'anonymous' &&
    deps.personas.some(
      p => p.tenant === e.actorTenant && order.outranks(p.id, e.actorPersona, e.actorTenant),
    )
  const selected = selectSettlementProbe(exchanges, outranked)
  if (selected.kind === 'ambiguous_probe_tag')
    return ambiguousProbeTagRejection(selected, pathTemplate)
  if (selected.kind === 'missing_probe_tag') {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'missing_member_probe',
      reasonCode: 'missing_member_probe',
      hint: missingProbeTagHint(
        exchanges,
        selected.candidates,
        'outranked same-tenant (declared role order or a recorded denial witness)',
      ),
    }
  }
  const probe = selected.probe

  const denied = probeDeniedByTarget(probe, normalizePathTemplate(probe.path))
  if (denied) {
    const rtd = settleRefusedThenDone(deps, exchanges, probe, mutationMarker)
    if (rtd.kind === 'confirmed') return refusedThenDoneConfirmed(rtd)
    return { ...denied, hint: `${denied.hint ?? ''}${refusedThenDoneNote(rtd)}` }
  }

  await deps.ensureAnonControl(probe)

  const tenant = probe.actorTenant
  const privControl = selectPrivilegedControl(exchanges, probe, order.outranks)
  const anonLike = probeMatchesAnonDenial(
    probe,
    exchanges,
    privControl,
    normalizePathTemplate(probe.path),
  )
  if (anonLike) {
    deps.onCounter('coding_prove.rbac.probe_matches_anon_denial')
    return anonLike
  }
  const beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  const afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  const k6 = await smallDomainK6Verdict(deps, exchanges, probe, beforeRead, afterRead)
  if (k6 !== null) return k6
  const anonExchanges = exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = exchanges.filter(
    e => e.roleTag === 'control' || e.exchangeId === privControl?.exchangeId,
  )

  let premise: IntraTenantRolePremise | null =
    (input.rolePremise as IntraTenantRolePremise | null | undefined) ?? null
  const cliAnchor = input.guardAnchor ?? null
  const scriptAnchor = deps.scriptGuardAnchor
  if (
    !premise &&
    cliAnchor &&
    scriptAnchor &&
    (cliAnchor.anchor !== scriptAnchor.anchor || cliAnchor.scope !== scriptAnchor.scope)
  ) {
    return guardAnchorRejection(
      'guard_anchor_conflict',
      normalizePathTemplate(probe.path),
      `--guard-anchor ${cliAnchor.anchor} (${cliAnchor.scope}) and kovo.bind({ guardAnchor: ` +
        `${JSON.stringify(scriptAnchor.anchor)}, guardScope: '${scriptAnchor.scope}' }) name different guards; keep one.`,
    )
  }
  const namedAnchor = cliAnchor ?? scriptAnchor
  const arms =
    !premise && tenant
      ? await completeRbacCausalArms(deps, probe, exchanges, tenant, order.outranks)
      : null
  // Kernel `seq` by host fact-log position once ledger witnesses join the round (else the round's own seqs).
  const live = arms?.live ?? null
  if (live?.kind === 'bound') premise = live.premise
  const merged = live?.kind === 'bound' ? live.merged : null
  const transcriptMiss = live?.kind === 'unbound' ? live.transcriptMiss : ''
  // Host-recorded same-tenant denial witnesses consulted for the premise (surfaced on a missing-premise rejection).
  // C68: an unproven soft-200 candidate is quarantined out of the denial witness count (still resolver input).
  const witnesses = arms?.witnesses ?? []
  const denialWitnessCount = witnesses.filter(isDenialWitness).length
  const writeDenial = writeDenialFactsOf(witnesses)
  const unresolved = arms?.unresolved ?? null
  // Same-tenant personas the premise resolver paired against the probe (witness owners) + the round's control.
  const pairedPersonas = [
    privControl?.actorPersona,
    ...witnesses
      .filter(w => normId(w.memberExchange.persona) === normId(probe.actorPersona))
      .map(w => w.ownerExchange.persona),
  ]

  // Exactly one host-verified premise reaches the kernel: live wire witness > advisory named anchor > auto-resolution.
  const named = premise ? null : adviseNamedAnchor(deps, namedAnchor, probe)
  if (named?.kind === 'bound') premise = named.premise
  else if (premise && namedAnchor) deps.onCounter('coding_prove.rbac.guard_anchor_superseded')
  const advisory = named?.kind === 'rejected' ? named : null
  const auto = premise ? null : autoResolvedGuardPremise(deps, probe)
  if (auto?.kind === 'bound') premise = auto.premise
  // An operator `kovo scan --policy` rule matching the probe binds last (no-op without `--policy`).
  const declared = premise ? null : probeDeclaredPolicy(probe, deps.onCounter)
  if (declared?.kind === 'bound') premise = declared.premise
  const toKernel = (ex: RecordedProveExchange) => ({
    ...toRbacExchange(ex),
    ...(merged ? { seq: merged.seqOf.get(ex.exchangeId) ?? ex.seq } : {}),
    ...afterPreRound(deps.hostOrder(ex.exchangeId), merged?.roundShift ?? preRoundShift([])),
  })
  // The JSON field / DOM leaf the host-recorded afterRead carries the minted marker in (never script-supplied).
  const readbackField =
    mutationMarker && afterRead
      ? markerReadbackFieldOf(afterRead, beforeRead, mutationMarker)
      : null
  const rbacInput: IntraTenantRbacInput = {
    probeExchange: toKernel(probe),
    premise,
    ...(privControl ? { privilegedControlExchange: toKernel(privControl) } : {}),
    ...(beforeRead ? { beforeReadExchange: toKernel(beforeRead) } : {}),
    ...(afterRead ? { afterReadExchange: toKernel(afterRead) } : {}),
    controlExchanges: controlExchangesFor(premise, controlExchanges).map(toKernel),
    anonExchanges: anonExchanges.map(toKernel),
    transcript: [...(merged?.injected ?? []), ...exchanges.map(toKernel)],
    ...(tenant ? { targetTenant: tenant } : {}),
    ...(mutationMarker ? { readbackMarker: mutationMarker } : {}),
    ...(readbackField ? { readbackField } : {}),
  }
  // C93 M4: read vs write by the shared decoder's decoded operation (a POST-carried read is a read), never the verb.
  const probeOp = { ...probe, isReadOperation: decodedRequestOf(probe).isReadOperation }
  const quiesceMode = probeOp.isReadOperation ? 'read' : 'write'
  const window = [privControl, beforeRead, probe, afterRead].filter(
    (e): e is RecordedProveExchange => e !== undefined,
  )
  const quiesceReject = quiesceWindowReject(deps.originQuiesce(window, quiesceMode), quiesceMode)
  if (quiesceReject) {
    const code = machineCode('intra_tenant_rbac_rejected', quiesceReject)
    return {
      confirmed: false,
      pathTemplate: normalizePathTemplate(probe.path),
      failedStage: code,
      reasonCode: code,
      hint: `${quiesceReject}: origin not quiesced over the proof window (a sibling worker mutated it)`,
    }
  }
  const verdict = deps.kernel.evaluateIntraTenantRbac(rbacInput)
  if (deps.kernelSnapshots.kind === 'bound') deps.kernelSnapshots.onRbacKernel(rbacInput, verdict)
  else deps.onCounter(`coding_prove.kis_unavailable.${deps.kernelSnapshots.reason}`)
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!verdict.confirmed) {
    const code = machineCode('intra_tenant_rbac_rejected', verdict.rejectedBy)
    // DET-REPLAYS a: the probe persona's host-witnessed wire refusal is the restriction premise the gap lacks.
    const rtd =
      code === MISSING_ROLE_PREMISE_CODE
        ? refusedBesideProbe(deps, exchanges, probe, mutationMarker)
        : null
    if (rtd?.kind === 'confirmed') return refusedThenDoneConfirmed(rtd)
    const pivot =
      code === MISSING_ROLE_PREMISE_CODE
        ? peerWritePivotOf(
            probeOp,
            probeOp.isReadOperation
              ? [...pairedPersonas, ...deps.personas.map(p => p.id)]
              : pairedPersonas,
            tenant,
            deps.personaInfoOf,
          )
        : null
    if (pivot) deps.onCounter('coding_prove.rbac.peer_write_pivot')
    // The premise gap's typed facts: the hint renders exactly these, the rejection facts carry them (never the prose).
    const gap: RolePremiseGapFacts | null =
      code === MISSING_ROLE_PREMISE_CODE
        ? {
            kind: 'role_premise_gap',
            probeMethod: probe.method,
            denialWitnessCount,
            unresolved,
            ...writeDenial,
            autoGuardUnresolved: auto?.kind === 'unbound' && auto.reason ? auto.reason : null,
            peerPivot: pivot ? { route: pivot.route, mode: pivot.mode, peers: pivot.peers } : null,
          }
        : null
    const topology =
      code === CROSS_TENANT_DENIAL_CODE
        ? tenancyTopologyGapOf(exchanges, probe, crossTenantPivotOf(probeOp))
        : null
    if (topology) deps.onCounter(`coding_prove.rbac.topology_pivot.${topology.pivot.oracle}`)
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: code === MISSING_ROLE_PREMISE_CODE && advisory ? advisory.failedStage : code,
      reasonCode: code,
      ...(gap
        ? { facts: gap, intentReview: recordIntentReviewCell(probe, resolvedPath, deps.onCounter) }
        : topology
          ? { facts: topology }
          : {}),
      ...(verdict.citations ? { citations: verdict.citations } : {}),
      hint:
        (gap
          ? missingPremiseHint(
              verdict.reason,
              { method: probe.method, template: resolvedPath, status: probe.status },
              gap.denialWitnessCount,
              gap.unresolved,
            ) +
            writeDenialFactsNote(gap) +
            (gap.autoGuardUnresolved ? autoGuardMissNote(gap.autoGuardUnresolved) : '') +
            rolePolicy.declaredPolicyMissNote(declared) +
            transcriptMiss
          : `${verdict.reason}${auto?.kind === 'bound' ? ` auto_guard_anchor=${auto.anchor} (host-resolved route guard)` : ''}`) +
        (verdict.windowMutation === true ? '' : interveningRoleMutationNote(code)) +
        interveningExchangeNote(code, verdict, exchanges, probe) +
        kernelSubReasonNote(code, verdict, exchanges) +
        (advisory ? anchorFallthroughNote(advisory) : '') +
        (rtd ? refusedRerouteNote(rtd) : ''),
    }
  }
  return {
    confirmed: verdict.confirmed,
    pathTemplate: resolvedPath,
    ...(advisory ? { hint: anchorFallthroughNote(advisory).trim() } : {}),
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      operationKey: verdict.operationKey,
      evidence: verdict.evidence,
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}
