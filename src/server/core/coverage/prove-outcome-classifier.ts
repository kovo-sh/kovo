/**
 * C39-W0-A — pure, fail-closed classifier from a host prove verdict (`kernel.runProofScript`)
 * to the outcome the run's surface ledger records on the proved operation.
 *
 * Classification is an exact lookup over host-minted reason codes and the typed `errorClass` union — never
 * substring / prefix / regex matching (the one namespace read, the host `guard_anchor_` stage, only demotes to
 * `open`). Anything not in the closed table, or reason codes that disagree, stays
 * `open`: an unrecognised rejection can never settle an operation. `confirmed` additionally requires a
 * host-minted `receiptId` (a bare `confirmed: true` is not trusted).
 *
 * Pure, synchronous, zero I/O, zero module-level mutable state.
 */
import {
  PROVE_DRY_RUN_STAGE,
  type ObligationOutcome,
  type ProofDecisiveProbe,
  type ProofScriptErrorClass,
  type ProofScriptTimelineExchange,
} from '../ports/kovo-scan-runtime.ts'
import {
  EFFECT_POLICY_OPEN,
  isRejectReasonCode,
  type HostRolePremiseGapKind,
  type KernelReasonToken,
  type RejectReasonCode,
  type RolePremiseGap,
} from '../ports/reject-reason-codes.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { circuitOutcomeOfFact, type BrokerCircuitOutcome } from './broker-circuit-outcome.ts'
import type { NonceReflection } from './nonce-reflection.ts'
import type { ProofSettlementState, SealedClaims } from './surface-ledger-types.ts'

/** Structural subset of `ProofScriptOutcome` the classifier reads. */
export interface ProveOutcomeEvidence {
  readonly confirmed: boolean
  readonly receiptId?: string | undefined
  readonly reasonCode?: string | undefined
  readonly failedStage?: string | undefined
  readonly errorClass?: ProofScriptErrorClass | undefined
  /** The transport's own code of a failed host settlement send, whose `reasonCode` names only the settlement stage. */
  readonly sendCode?: string | undefined
  /** The prove host's preflight refusal: no round ran and zero requests were sent. */
  readonly preflightRefused?: true | undefined
  /**
   * The settled round's structured rejection facts (`ProveRejectionFactsWire`; `verify` owns the full witness union).
   * Read to keep a kernel role-premise miss `open` when its `role_premise_gap` fact shows the restriction was never
   * checked, and to tell a sealed open policy from an unsealed one (`isPolicySealed`). The outcome is `open` either way.
   */
  readonly rejectionFacts?: { readonly witness: { readonly kind: string } | null } | undefined
  /**
   * The rejecting round's decisive probe. Read ONLY to keep a probe refusal `open` when the target's answer decided no
   * access, so this read can never retire an obligation.
   */
  readonly decisive?:
    | { readonly probe: Pick<ProofDecisiveProbe, 'accessDecision'> | null }
    | undefined
  /** The rejecting round's exchanges: they name a sealed round, and settle nothing. */
  readonly timeline?: readonly ProofScriptTimelineExchange[] | undefined
}

/**
 * Structural codes of a brokered send an open circuit refused or cut (an origin's or one route's breaker, a timeout
 * quarantine; `ws_` = the same over `kovo.ws`): never a target answer the kernel could judge. The code does not say
 * which circuit it was: `circuitOutcomeOfProve` does.
 */
const CIRCUIT_REFUSAL_REASON_CODES: Readonly<Record<string, true>> = {
  BROKER_CIRCUIT_OPEN: true,
  HOST_QUARANTINED: true,
  ws_BROKER_CIRCUIT_OPEN: true,
  ws_HOST_QUARANTINED: true,
}

/**
 * `node:sqlite`'s structural error `code`: a brokered send failed because the HOST's own store faulted mid-hop (disk
 * full, database locked, I/O error) and `transportReasonCodeOf` carried that code through. The target never answered
 * the kernel, so the round is host-indeterminate, never a proof rejection.
 */
const HOST_STORE_FAULT_CODE = 'ERR_SQLITE_ERROR'

/** A brokered-send `code` without its `kovo.ws` channel prefix (`ws_` = the same failure over `kovo.ws`). */
export const sendCodeOf = (code: string): string => (code.startsWith('ws_') ? code.slice(3) : code)

/**
 * Wire phase of a socket loss, keyed by the structural `code` the node / undici transport raised (never message
 * text): `unconnected` = the connect was refused, so zero bytes of the exchange reached the target; `mid_flight` =
 * the connection dropped (reset, broken pipe, socket closed) after the request may already have been written. Both
 * are transport-indeterminate (a target restart cut the exchange), never a target answer the kernel could judge.
 */
export type SocketLossPhase = 'unconnected' | 'mid_flight'

const SOCKET_LOSS_PHASE: ReadonlyMap<string, SocketLossPhase> = new Map([
  ['ECONNREFUSED', 'unconnected'],
  ['ECONNRESET', 'mid_flight'],
  ['EPIPE', 'mid_flight'],
  ['UND_ERR_SOCKET', 'mid_flight'],
])

/** Socket-loss phase of a transport `code` (`ws_` prefix = the same over `kovo.ws`), else `null`. */
export function socketLossPhaseOf(code: string): SocketLossPhase | null {
  return SOCKET_LOSS_PHASE.get(sendCodeOf(code)) ?? null
}

/**
 * The error's own non-empty string `code`, else the first one on its `cause` chain (cycle-guarded): `fetch`'s
 * `TypeError('fetch failed', { cause })` carries the socket code on its cause. `null` when none carries one.
 */
export function errorCodeOf(err: unknown): string | null {
  const seen = new Set<unknown>()
  for (let cur: unknown = err; cur !== null && typeof cur === 'object' && !seen.has(cur);) {
    const { code, cause } = cur as { code?: unknown; cause?: unknown }
    if (typeof code === 'string' && code.length > 0) return code
    seen.add(cur)
    cur = cause
  }
  return null
}

/** Socket-loss phase of a raw transport error (its own or its cause chain's `code`), else `null`. */
export function socketLossOf(err: unknown): SocketLossPhase | null {
  const code = errorCodeOf(err)
  return code === null ? null : socketLossPhaseOf(code)
}

/**
 * A verdict no kernel round produced — a `dryRun` registry contract (`PROVE_DRY_RUN_STAGE`: `dry_run_ready` /
 * `dry_run_contract_gaps`), a preflight refusal, or a round cut short by an open circuit, a socket loss (a
 * transient target restart the seam's recovery wait did not outlast: transport-indeterminate) or a host store fault on
 * a brokered send (host-indeterminate) — is never an
 * attempt: recording one would count a round the kernel never ran on the operation. A send the host's settlement made
 * names its failure in `sendCode`; one the script made, in `reasonCode`.
 */
export function reachedNoProveRound(evidence: ProveOutcomeEvidence): boolean {
  if (evidence.preflightRefused === true || evidence.failedStage === PROVE_DRY_RUN_STAGE)
    return true
  const code = evidence.sendCode ?? evidence.reasonCode
  return (
    evidence.errorClass === 'http_error' &&
    typeof code === 'string' &&
    (Object.hasOwn(CIRCUIT_REFUSAL_REASON_CODES, code) ||
      sendCodeOf(code) === HOST_STORE_FAULT_CODE ||
      socketLossPhaseOf(code) !== null)
  )
}

type SettledClass = Exclude<ObligationOutcome, 'confirmed' | 'open'>

/**
 * A code's class. `probe_refusal`: a kernel's one code for ANY non-ok decisive probe, an `enforced_control` unless the
 * host saw the probe's answer decide no access (`probeRefusalUndecided`).
 */
type ReasonClass = SettledClass | 'open' | 'host_unarmed' | 'probe_refusal'

/**
 * Closed table of host-minted rejection codes with a settled meaning. `enforced_control` rows are the host's
 * negative-edge settle reasons (`NegativeEdgeReason`) plus the confirmation kernel's decisive-probe denials, which
 * the kernel only reaches AFTER its control stage passed (tenancy: owner anchor / setup verified; RBAC: host-verified
 * role premise) — so the host itself observed the target refusing this exact actor / operation; a probe refusal whose
 * answer decided no access (`probeRefusalUndecided`: a `5xx`, a `429`) is demoted to `open` first. `not_applicable`
 * rows are structural kernel verdicts that the oracle cannot apply to this signature (actor already holds the required
 * role, no role restriction exists on the operation); a tenancy premise gap of the chosen actor pair is `open`. Owner
 * setup / canary choreography gaps are `host_unarmed`. `sandbox_api_misuse` and script errors are deliberately absent —
 * the worker can fix its script, so the obligation stays `open`. The table is exhaustive over `RejectReasonCode`: host settle / fallback codes
 * map to an explicit `open`, or `host_unarmed` when the host minted them for a round no kernel verdict judged (neither
 * contributes a settled class: `proveGapKindOf` reads the split), and a new code fails to compile until classified.
 */
export const REASON_CLASS = Object.freeze({
  invariant_enforced_hardened: 'enforced_control',
  control_blocked_cleanly: 'enforced_control',
  decoy_guard_verified: 'enforced_control',
  control_denied_or_enforced: 'enforced_control',
  enforced_control: 'enforced_control',
  probe_not_ok_or_empty_data: 'probe_refusal',
  probe_not_ok: 'probe_refusal',
  probe_not_2xx: 'probe_refusal',
  probe_empty_data: 'enforced_control',
  capability_unlock_after_not_ok: 'enforced_control',
  cross_tenant_denial_not_role_premise: 'enforced_control',

  not_applicable: 'not_applicable',
  // Tenancy premise gaps: the chosen actor pair (same tenant, asymmetric peer tier, platform-scoped or ancestor
  // prober) cannot witness the flaw, but another persona pair still can, so the obligation stays `open`.
  same_tenant_not_cross_tenant: 'open',
  peer_tier_asymmetric: 'open',
  prober_platform_scope: 'open',
  prober_tenant_ancestor: 'open',
  // DJ6-S3: a host planner refusal / an owner-side readback the worker can still bind: never settled.
  same_tenant_non_peer_probe: 'host_unarmed',
  peer_attach_not_owner_side: 'open',
  // The kernel-settled `premise_absent` arm; retryable host gaps are demoted to `open` first (`rolePremiseGapOf`).
  missing_role_restriction_premise: 'not_applicable',
  actor_role_not_below_required: 'not_applicable',
  oracle_not_routable: 'not_applicable',
  counterfactual_unsupported: 'not_applicable',
  protocol_not_allowed: 'not_applicable',
  origin_out_of_scope: 'not_applicable',
  out_of_scope: 'not_applicable',

  no_attacker_tenant: 'blocked_missing_prereq',
  entity_factory_unavailable: 'blocked_missing_prereq',
  binding_unavailable: 'blocked_missing_prereq',
  no_isolated_id: 'blocked_missing_prereq',
  tier_insufficient: 'blocked_missing_prereq',

  sandbox_timeout: 'transient_error',
  http_error: 'transient_error',
  transport_timeout: 'transient_error',
  timeout: 'transient_error',
  rate_limited: 'transient_error',
  verify_backend_unavailable: 'transient_error',
  script_verifier_unavailable: 'transient_error',
  infra_unavailable: 'transient_error',

  kernel_confirmed: 'open',
  evidence_not_in_fact_log: 'host_unarmed',
  fact_log_unbound: 'host_unarmed',
  terminal_oracle_rejected: 'open',
  tenancy_canary_rejected: 'open',
  intra_tenant_rbac_rejected: 'open',
  rbac_probe_not_served: 'open',
  custody_oracle_rejected: 'open',
  premise_conflict: 'open',
  round2_divergence: 'open',
  universal_no_candidate: 'host_unarmed',

  // Pre-kernel host glue (`verify/leads/reject-codes/host.ts`): no kernel judged the round's claim.
  victim_canary_handle_not_transmitted: 'host_unarmed',
  setup_rejected_non2xx: 'host_unarmed',
  setup_prg_readback_missing: 'host_unarmed',
  victim_owner_not_tenant_attributed: 'host_unarmed',
  victim_canary_not_owner_sent: 'host_unarmed',
  missing_host_victim_canary: 'host_unarmed',
  settlement_transport_error: 'host_unarmed',
  quiesce_lease_contested: 'host_unarmed',
  selector_undecodable: 'host_unarmed',
  throttled_429: 'host_unarmed',
  throttled_503: 'host_unarmed',

  // `HostReceiptRefusalCode`: a kernel-confirmed proof the host failed to persist says nothing against the operation.
  host_receipt_sink_unbound: 'host_unarmed',
  host_receipt_target_unrecorded: 'host_unarmed',
  oracle_not_settled_identity: 'host_unarmed',
  finding_sink_persist_failed: 'host_unarmed',
} as const satisfies Readonly<Record<RejectReasonCode, ReasonClass>>)

/** `script_error` is the worker's own script defect: retry with a fixed script, so it stays `open`. */
const ERROR_CLASS: Readonly<Record<ProofScriptErrorClass, ObligationOutcome>> = Object.freeze({
  sandbox_timeout: 'transient_error',
  http_error: 'transient_error',
  script_error: 'open',
})

const reasonClassOf = (code: unknown): ReasonClass =>
  typeof code === 'string' && isRejectReasonCode(code) ? REASON_CLASS[code] : 'open'

function codeClass(code: unknown): SettledClass | null {
  const cls = reasonClassOf(code)
  switch (cls) {
    case 'probe_refusal':
      return 'enforced_control'
    case 'enforced_control':
    case 'not_applicable':
    case 'blocked_missing_prereq':
    case 'transient_error':
      return cls
    case 'open':
    case 'host_unarmed':
      return null
    default:
      return assertNever(cls, 'ReasonClass')
  }
}

/**
 * The prove host's guard-anchor binding stage namespace (`guard_anchor_<verifier reason>`, an open-ended verifier
 * suffix; the same namespace `verify/leads/reject-lattice.ts` classifies as a premise gap). Read ONLY to demote a
 * missing-premise `not_applicable` to `open`, so this one namespace read can never retire an obligation.
 */
const GUARD_ANCHOR_STAGE_NAMESPACE = 'guard_anchor_'
const ROLE_PREMISE_GAP_CODE: RejectReasonCode = 'missing_role_restriction_premise'
const RBAC_PROBE_NOT_SERVED: RejectReasonCode = 'rbac_probe_not_served'

/**
 * A white-box guard-anchor premise candidate the host rejected (`failedStage` = `guard_anchor_<reason>`): the route's
 * role restriction is unresolved, not absent. No live settlement mints the stage any more; only recorded rounds carry it.
 */
function anchorCandidateRejected(outcome: ProveOutcomeEvidence): boolean {
  return (
    outcome.reasonCode === ROLE_PREMISE_GAP_CODE &&
    typeof outcome.failedStage === 'string' &&
    outcome.failedStage.startsWith(GUARD_ANCHOR_STAGE_NAMESPACE)
  )
}

/**
 * c88 W0-A: the host settlement stages that refuse a round BEFORE the kernel with the overloaded
 * `missing_role_restriction_premise` code, keyed by the exact `failedStage` the settlement mints (`<settlement>.<stage>`;
 * exact-match tokens, never a prefix) -> the gap's typed `RolePremiseGap` kind. The kernel's own verdict never carries
 * one of these stages.
 */
const ROLE_PREMISE_GAP_STAGES = Object.freeze({
  'resource_scoped_rbac.resource_scope_ambiguous': 'slot_unbound',
  'resource_scoped_rbac.resource_custody_unbound': 'slot_unbound',
  'resource_scoped_rbac.readback_unbound': 'slot_unbound',
  'resource_scoped_rbac.premise_unbound': 'slot_unbound',
  'self_role_grant.premise_unbound': 'slot_unbound',
  'self_role_grant.premise_twin_not_host_minted': 'slot_unbound',
  'self_role_grant.premise_writer_unverified': 'slot_unbound',
  'self_role_grant.premise_whitebox_malformed': 'citation_unresolved',
  'self_role_grant.premise_restriction_unresolved': 'citation_unresolved',
  'self_role_grant.premise_kind_mismatch': 'citation_unresolved',
  'self_role_grant.premise_subject_not_writer': 'citation_unresolved',
  'self_role_grant.premise_restriction_not_authority': 'citation_unresolved',
  'self_role_grant.premise_writer_elevated': 'writer_elevated',
} as const satisfies Readonly<Record<string, HostRolePremiseGapKind>>)

type RolePremiseGapStage = keyof typeof ROLE_PREMISE_GAP_STAGES

/** The `<stage>` suffixes one settlement (`resource_scoped_rbac`, `self_role_grant`) may mint a premise gap under. */
export type RolePremiseGapStageOf<S extends string> = RolePremiseGapStage extends infer K
  ? K extends `${S}.${infer T}`
    ? T
    : never
  : never

/**
 * The denial witness count of the round's `role_premise_gap` rejection fact. `not_attached`: the round carries no such
 * fact; `probe_unserved`: the target served no probe (a `500`, a `429`, a refusal), so there is no observed allow to hold a
 * restriction against; `malformed`: the fact's count is no count, so how much restriction evidence was checked is unknown.
 * A recorded fact without `probeServed` predates the field, when only a served probe carried the fact.
 */
type DenialWitnessReading =
  | { readonly kind: 'not_attached' }
  | { readonly kind: 'probe_unserved' }
  | { readonly kind: 'counted'; readonly count: number }
  | { readonly kind: 'malformed' }

function denialWitnessReadingOf(outcome: ProveOutcomeEvidence): DenialWitnessReading {
  const fact = witnessFactOf(outcome)
  if (fact?.['kind'] !== 'role_premise_gap') return { kind: 'not_attached' }
  if (fact['probeServed'] === false) return { kind: 'probe_unserved' }
  const count = fact['denialWitnessCount']
  return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0
    ? { kind: 'counted', count }
    : { kind: 'malformed' }
}

/** The typed fact a rejection's witness carries, its fields unread (`null`: none). */
export function witnessFactOf(
  outcome: ProveOutcomeEvidence,
): Readonly<Record<string, unknown>> | null {
  const witness: unknown = outcome.rejectionFacts?.witness
  if (typeof witness !== 'object' || witness === null || !('fact' in witness)) return null
  const { fact } = witness
  return typeof fact === 'object' ? (fact as Readonly<Record<string, unknown>> | null) : null
}

/** The open circuit that cut the prove, read from its typed fact (`null`: none did, or the verdict predates the fact). */
export const circuitOutcomeOfProve = (outcome: ProveOutcomeEvidence): BrokerCircuitOutcome | null =>
  circuitOutcomeOfFact(witnessFactOf(outcome))

/**
 * The `probe_silence` fact of a browser round whose binding nobody called; a missing or malformed one is `unattested`. It
 * never changes the outcome (`open`): only whether the shared reject lattice may read the code as a safe target.
 */
export function nonceReflectionOf(outcome: ProveOutcomeEvidence): NonceReflection {
  const fact = witnessFactOf(outcome)
  if (fact?.['kind'] !== 'probe_silence') return 'unattested'
  switch (fact['renderedMarkupCarriesNonce']) {
    case true:
      return 'live_markup'
    case false:
      return 'absent'
    default:
      return 'unattested'
  }
}

/**
 * The kernel's own premise miss: `premise_absent` only when the host actually checked restriction evidence (>= 1
 * denial witness) against a served probe; zero witnesses, an unserved probe or no attached fact leave it
 * `premise_unobserved`, an unreadable count `premise_evidence_malformed`.
 */
function kernelPremiseMissOf(outcome: ProveOutcomeEvidence): RolePremiseGap {
  const reading = denialWitnessReadingOf(outcome)
  switch (reading.kind) {
    case 'not_attached':
    case 'probe_unserved':
      return { kind: 'premise_unobserved' }
    case 'counted':
      return { kind: reading.count > 0 ? 'premise_absent' : 'premise_unobserved' }
    case 'malformed':
      return { kind: 'premise_evidence_malformed' }
    default:
      return assertNever(reading, 'DenialWitnessReading')
  }
}

/**
 * c88 W0-A: the typed split of a `missing_role_restriction_premise` verdict (`null` for any other verdict). Host
 * pre-kernel stages resolve by exact `failedStage` lookup; any other stage is the kernel's own miss, settled only when
 * its restriction evidence was observed (`kernelPremiseMissOf`).
 */
function rolePremiseGapOf(outcome: ProveOutcomeEvidence): RolePremiseGap | null {
  if (outcome.confirmed !== false || outcome.reasonCode !== ROLE_PREMISE_GAP_CODE) return null
  const stage = outcome.failedStage
  if (typeof stage !== 'string') return kernelPremiseMissOf(outcome)
  if (anchorCandidateRejected(outcome)) return { kind: 'anchor_candidate_rejected', stage }
  if (!Object.hasOwn(ROLE_PREMISE_GAP_STAGES, stage)) return kernelPremiseMissOf(outcome)
  return { kind: ROLE_PREMISE_GAP_STAGES[stage as RolePremiseGapStage], stage }
}

/**
 * Total class of each role-premise gap kind. `premise_absent` is `not_applicable` only for a genuinely unguarded route
 * (the kernel judged it over checked evidence; `premise_unobserved` stays `open`). An elevated writer has nothing to
 * grant itself, which says nothing about a low-privilege persona. A retryable slot gap or an unresolved citation
 * leaves the restriction unresolved, not absent. Each keeps the obligation `open` for a lower-privileged writer, a
 * re-supplied slot, a corrected citation or a live denial witness.
 */
const ROLE_PREMISE_GAP_CLASS: Readonly<Record<RolePremiseGap['kind'], 'not_applicable' | 'open'>> =
  Object.freeze({
    premise_absent: 'not_applicable',
    premise_unobserved: 'open',
    premise_evidence_malformed: 'open',
    writer_elevated: 'open',
    anchor_candidate_rejected: 'open',
    slot_unbound: 'open',
    citation_unresolved: 'open',
  })

/** Telemetry counter: a role-premise gap verdict the classifier keeps `open` (never retired as `not_applicable`). */
export const PREMISE_GAP_KEPT_OPEN_COUNTER = 'coverage.rbac.premise_gap_kept_open'

/** Whether a verdict is a role-premise gap the classifier keeps `open` (the settlements' counter tap). */
export function rolePremiseGapKeptOpen(outcome: ProveOutcomeEvidence): boolean {
  const gap = rolePremiseGapOf(outcome)
  return gap !== null && ROLE_PREMISE_GAP_CLASS[gap.kind] === 'open'
}

/** A kernel's one code for a non-ok decisive probe: it says the target refused, only the recorded answer says why. */
export const isProbeRefusalCode = (code: string): boolean => reasonClassOf(code) === 'probe_refusal'

/**
 * A probe refusal whose host-recorded answer decided no access: a flaky endpoint, or a `404` / `410` on an operation the
 * round never saw served, is no enforced control.
 */
const probeRefusalUndecided = (outcome: ProveOutcomeEvidence): boolean =>
  outcome.decisive?.probe?.accessDecision === 'unobserved' &&
  [outcome.reasonCode, outcome.failedStage].some(c => reasonClassOf(c) === 'probe_refusal')

/** Map one prove verdict to its obligation outcome. Unknown, malformed, or conflicting evidence is `open`. */
export function classifyProveOutcome(outcome: ProveOutcomeEvidence): ObligationOutcome {
  if (typeof outcome !== 'object' || outcome === null) return 'open'
  if (outcome.confirmed === true) {
    return typeof outcome.receiptId === 'string' && outcome.receiptId.length > 0
      ? 'confirmed'
      : 'open'
  }
  if (outcome.confirmed !== false || rolePremiseGapKeptOpen(outcome)) return 'open'
  if (probeRefusalUndecided(outcome)) return 'open'
  const classes = new Set<ObligationOutcome>()
  if (outcome.errorClass !== undefined) {
    classes.add(
      Object.hasOwn(ERROR_CLASS, outcome.errorClass) ? ERROR_CLASS[outcome.errorClass] : 'open',
    )
  }
  for (const code of [outcome.reasonCode, outcome.failedStage]) {
    const cls = codeClass(code)
    if (cls !== null) classes.add(cls)
  }
  if (classes.size !== 1) return 'open'
  const [only] = classes
  return only ?? 'open'
}

/**
 * Why a prove that settled nothing left its operation owed (closed; telemetry and steering, never a settlement input):
 *   - `no_round`      no kernel round ran (`reachedNoProveRound`);
 *   - `host_unarmed`  a round ran but no kernel verdict judged it: the script threw, a prerequisite was missing, the
 *                     infrastructure failed transiently, a host settlement stage refused it first, or the host could not attest its
 *                     evidence (`attemptDispositionOf` names which);
 *   - `kernel_open`   every other reject, an unrecognised code included: the round was judged and its claim left open.
 */
export type ProveGapKind = 'no_round' | 'host_unarmed' | 'kernel_open'

/**
 * What ended one prove attempt (closed; telemetry only, never a verdict or a settlement input). It names the cause a
 * `host_unarmed` gap leaves unsaid:
 *   - `preflight_misuse`  the host refused the script before any request;
 *   - `runtime_misuse`    the round ran, but its script threw, broke a call shape or left a required slot unbound;
 *   - `causal_ambiguity`  the round's evidence names no single probe, slot, selector or oracle;
 *   - `setup_rejected`    the setup the round stands on was refused or cannot carry the claim;
 *   - `canary_missing`    no owner-sent, tenant-attributed canary reached the probe;
 *   - `throttled`         a rate limit cut the round;
 *   - `origin_outage`     the target origin's circuit was open: the target was down, and neither script nor setup is at fault;
 *   - `env_failure`       the host, the lab or the transport failed or lacks the capability;
 *   - `settled`           none of these: the round reached its judgement, whatever that was.
 */
export type AttemptDisposition =
  | 'preflight_misuse'
  | 'runtime_misuse'
  | 'causal_ambiguity'
  | 'setup_rejected'
  | 'canary_missing'
  | 'throttled'
  | 'origin_outage'
  | 'env_failure'
  | 'settled'

type AttemptCause = Exclude<AttemptDisposition, 'settled'>

/** The closed-table codes whose class says no kernel judged the round. */
type UnjudgedReasonCode = {
  [C in RejectReasonCode]: (typeof REASON_CLASS)[C] extends
    | 'host_unarmed'
    | 'blocked_missing_prereq'
    | 'transient_error'
    ? C
    : never
}[RejectReasonCode]

/**
 * Sandbox API refusals that name a capability the host or lab lacks, not a script defect, though both arrive as
 * `script_error`. `PROVE_SANDBOX_MISUSE_KIND` (`verify/leads/reject-lattice.ts`) is typed against this union, so the two
 * cannot drift.
 */
export type SandboxEnvironmentCode =
  | 'browser_unavailable'
  | 'fs_sentinel_unavailable'
  | 'fs_sentinel_read_only'
  | 'burst_not_quiesced'
  | 'burst_arm_unstable'
  | 'fork_unavailable'

/** Host-minted codes outside the closed table whose cause the verdict's `errorClass` does not carry. */
type HostStageCode =
  | SandboxEnvironmentCode
  | 'ambiguous_probe_tag'
  | 'ambiguous_probe_exchange'
  | 'ambiguous_witness_role'
  | 'missing_witness_role'
  | 'off_scope_origin'
  | 'BROKER_THROTTLED'
  | 'run_aborted'

/** Only a judged code or a forwarded token has no cause: a new unjudged code fails to compile until it is listed. */
const noCause = (_code: Exclude<RejectReasonCode, UnjudgedReasonCode> | KernelReasonToken): null =>
  null

/** The cause an exact machine code names (a `ws_` send code reads as its HTTP twin), else `null`. */
function codeCauseOf(raw: string | undefined): AttemptCause | null {
  if (typeof raw !== 'string') return null
  const code = sendCodeOf(raw) as RejectReasonCode | HostStageCode | KernelReasonToken
  switch (code) {
    case 'same_tenant_non_peer_probe':
    case 'setup_rejected_non2xx':
    case 'setup_prg_readback_missing':
      return 'setup_rejected'
    case 'victim_canary_handle_not_transmitted':
    case 'victim_owner_not_tenant_attributed':
    case 'victim_canary_not_owner_sent':
    case 'missing_host_victim_canary':
      return 'canary_missing'
    case 'evidence_not_in_fact_log':
    case 'universal_no_candidate':
    case 'missing_witness_role':
    case 'off_scope_origin':
      return 'runtime_misuse'
    case 'selector_undecodable':
    case 'premise_conflict':
    case 'round2_divergence':
    case 'ambiguous_probe_tag':
    case 'ambiguous_probe_exchange':
    case 'ambiguous_witness_role':
      return 'causal_ambiguity'
    case 'throttled_429':
    case 'throttled_503':
    case 'rate_limited':
    case 'BROKER_THROTTLED':
      return 'throttled'
    case 'no_attacker_tenant':
    case 'entity_factory_unavailable':
    case 'binding_unavailable':
    case 'no_isolated_id':
    case 'tier_insufficient':
    case 'sandbox_timeout':
    case 'http_error':
    case 'transport_timeout':
    case 'timeout':
    case 'verify_backend_unavailable':
    case 'script_verifier_unavailable':
    case 'fact_log_unbound':
    case 'settlement_transport_error':
    case 'quiesce_lease_contested':
    case 'host_receipt_sink_unbound':
    case 'host_receipt_target_unrecorded':
    case 'oracle_not_settled_identity':
    case 'finding_sink_persist_failed':
    case 'browser_unavailable':
    case 'fs_sentinel_unavailable':
    case 'fs_sentinel_read_only':
    case 'burst_not_quiesced':
    case 'burst_arm_unstable':
    case 'fork_unavailable':
    case 'infra_unavailable':
    case 'run_aborted':
      return 'env_failure'
    default:
      return noCause(code)
  }
}

function errorClassCauseOf(errorClass: ProofScriptErrorClass | undefined): AttemptCause | null {
  switch (errorClass) {
    case undefined:
      return null
    case 'script_error':
      return 'runtime_misuse'
    case 'sandbox_timeout':
    case 'http_error':
      return 'env_failure'
    default:
      return assertNever(errorClass, 'ProofScriptErrorClass')
  }
}

/** The cause of a role-premise gap a host settlement stage minted before the kernel ran (`ROLE_PREMISE_GAP_STAGES`). */
function hostPremiseCauseOf(evidence: ProveOutcomeEvidence): AttemptCause | null {
  const gap = rolePremiseGapOf(evidence)
  if (gap === null) return null
  switch (gap.kind) {
    case 'slot_unbound':
    case 'citation_unresolved':
      return 'runtime_misuse'
    case 'writer_elevated':
      return 'setup_rejected'
    case 'premise_absent':
    case 'premise_unobserved':
    case 'premise_evidence_malformed':
    case 'anchor_candidate_rejected':
      return null
    default:
      return assertNever(gap, 'RolePremiseGap')
  }
}

/**
 * The disposition of one attempt, read only from its typed verdict fields and exact codes, never from `hint` prose. The
 * most specific fact wins: an open origin circuit, then the reason code, the error class, the host premise stage and the
 * failed stage.
 */
export function attemptDispositionOf(evidence: ProveOutcomeEvidence): AttemptDisposition {
  if (evidence.preflightRefused === true) {
    const cause = codeCauseOf(evidence.reasonCode) ?? errorClassCauseOf(evidence.errorClass)
    return cause === 'env_failure' ? cause : 'preflight_misuse'
  }
  if (evidence.failedStage === PROVE_DRY_RUN_STAGE)
    return evidence.reasonCode === 'dry_run_contract_gaps' ? 'preflight_misuse' : 'settled'
  // A `confirmed` claim without its host receipt: the host attested nothing.
  if (evidence.confirmed)
    return classifyProveOutcome(evidence) === 'confirmed' ? 'settled' : 'env_failure'
  if (circuitOutcomeOfProve(evidence)?.scope === 'origin') return 'origin_outage'
  return (
    codeCauseOf(evidence.reasonCode) ??
    errorClassCauseOf(evidence.errorClass) ??
    hostPremiseCauseOf(evidence) ??
    codeCauseOf(evidence.failedStage) ??
    'settled'
  )
}

/** The gap kind of a verdict that settled nothing (`open` / `blocked_missing_prereq`, or no round at all). */
export function proveGapKindOf(evidence: ProveOutcomeEvidence): ProveGapKind {
  if (reachedNoProveRound(evidence)) return 'no_round'
  const settled = classifyProveOutcome(evidence)
  const unarmed =
    // A `confirmed` claim lands here only without its host receipt: the host attested nothing.
    evidence.confirmed ||
    evidence.errorClass !== undefined ||
    settled === 'blocked_missing_prereq' ||
    settled === 'transient_error' ||
    hostPremiseCauseOf(evidence) !== null ||
    // Whatever stage the round had reached: an outage relabel keeps the stage of the verdict it replaces.
    reasonClassOf(evidence.reasonCode) === 'host_unarmed' ||
    reasonClassOf(evidence.reasonCode) === 'transient_error'
  return unarmed ? 'host_unarmed' : 'kernel_open'
}

/**
 * Whether a reject is the kernel's verdict on the round's own claim (attribution only, never a settlement input): the
 * kernel judged it (`kernel_open`), the oracle applied (not `not_applicable`), its role premise was not the gap, the
 * target served the role probe (`rbac_probe_not_served` judged no allow) and the wire did not leave its policy open (`effect_policy_open`: the source decides, no kernel did). Of a
 * universal set's rejected candidates, the first verdict-bearing one is the one the rejection is attributed to (a
 * cross-tenant round's `tenancy_canary` reject, not an inapplicable `intra_tenant_rbac` twin's premise gap).
 */
export function isVerdictBearingReject(evidence: ProveOutcomeEvidence): boolean {
  return (
    evidence.confirmed === false &&
    proveGapKindOf(evidence) === 'kernel_open' &&
    rolePremiseGapOf(evidence) === null &&
    evidence.reasonCode !== EFFECT_POLICY_OPEN &&
    evidence.reasonCode !== RBAC_PROBE_NOT_SERVED &&
    classifyProveOutcome(evidence) !== 'not_applicable'
  )
}

/** One verdict's ledger settlement: outcome, recorded machine reason, and the receipt only when confirmed. */
export interface ProveSettlement {
  readonly outcome: ObligationOutcome
  readonly reasonCode: string | null
  readonly receiptId: string | null
}

/**
 * Classify one verdict and pick the machine reason the ledger records, reading each namespace explicitly in
 * precedence order: the kernel / host `reasonCode`, else the failed kernel `failedStage`, else the script-outcome
 * `errorClass`. Only a `confirmed` outcome carries the host receipt id.
 */
export function classifyProveSettlement(evidence: ProveOutcomeEvidence): ProveSettlement {
  const outcome = classifyProveOutcome(evidence)
  return {
    outcome,
    reasonCode: evidence.reasonCode ?? evidence.failedStage ?? evidence.errorClass ?? null,
    receiptId: outcome === 'confirmed' ? (evidence.receiptId ?? null) : null,
  }
}

/**
 * Whether the host attests that an open policy's live effect is sealed for the policy review. The code alone never says so:
 * a round the review refuses, or finds no effect in, carries the same one.
 */
function isPolicySealed(evidence: ProveOutcomeEvidence): boolean {
  if (evidence.reasonCode !== EFFECT_POLICY_OPEN) return false
  const fact = witnessFactOf(evidence)
  return (
    fact?.['kind'] === 'policy_effect_sealed' ||
    ((fact?.['kind'] === 'role_premise_gap' || fact?.['kind'] === 'unlisted_hop_reject') &&
      fact['wireEffectSealed'] === true)
  )
}

/**
 * The claims of a round the host attests sealed for the policy review, by the names their capsules are sealed under. `null`:
 * the round's facts name none (one recorded before they did).
 */
export function sealedClaimsOf(evidence: ProveOutcomeEvidence): readonly string[] | null {
  if (!isPolicySealed(evidence)) return null
  const claims = witnessFactOf(evidence)?.['sealedClaims']
  if (!Array.isArray(claims)) return null
  const named = claims.filter(c => typeof c === 'string')
  return named.length === 0 ? null : named
}

function sealedRoundOf(evidence: ProveOutcomeEvidence) {
  const claims = sealedClaimsOf(evidence)
  const sealed: SealedClaims = claims === null ? { kind: 'unnamed' } : { kind: 'named', claims }
  return { sealed, rounds: [(evidence.timeline ?? []).map(x => x.exchangeId)] }
}

/** How the round ended on its operation: the ledger's record of a settled round, never a verdict or a settlement input. */
export function proofSettlementStateOf(evidence: ProveOutcomeEvidence): ProofSettlementState {
  const { outcome, receiptId } = classifyProveSettlement(evidence)
  switch (outcome) {
    case 'confirmed':
      return receiptId === null
        ? { kind: 'host_unarmed', outcome: 'open' }
        : { kind: 'confirmed', receiptId }
    case 'enforced_control':
    case 'not_applicable':
      return { kind: 'kernel_judged', outcome }
    case 'transient_error':
    case 'blocked_missing_prereq':
      return { kind: 'host_unarmed', outcome }
    case 'open':
      if (proveGapKindOf(evidence) !== 'kernel_open') return { kind: 'host_unarmed', outcome }
      if (!isPolicySealed(evidence)) return { kind: 'kernel_judged', outcome }
      return { kind: 'policy_sealed', outcome, ...sealedRoundOf(evidence) }
    default:
      return assertNever(outcome, 'ObligationOutcome')
  }
}
