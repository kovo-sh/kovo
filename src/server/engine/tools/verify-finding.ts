/**
 * C17 Phase 2B — THE single unified `verify_finding` verdict tool (AuthZ + all 10 Wave 3 Non-AuthZ oracles). The
 * investigator cites WHAT it observed; the host owns every verification ceremony (canaries, controls, readbacks, fresh
 * entities, AST sibling-guard attestation, non-authz custody dispatch) and the UNTOUCHED kernel (`src/server/kernel/**`) decides:
 *   - AuthZ (`tenancy_canary`, `intra_tenant_rbac_bfla` — default when `oracle` omitted — plus `tenancy_secondary_fk`,
 *     `flow_canary`, `identity_binding`): 2x isolated `replayTraceWithHostCanaries` -> `settleKernelVerdict`, plus
 *     optional on-demand AST `attestSiblingRolePremise`. Multi-step chains cite ordered `attackerSteps` (+ optional
 *     `seals` jsonPaths, e.g. from the REPL's `ctx.seal`); `allowHeaderNames` forwards attested tenant-context
 *     headers; `entitySlot` pins the victim entity when fresh setup slots compete.
 *   - Non-AuthZ (`ssti`, `cmdi`, `code_eval`, `sqli_boolean`, `sqli_error`, `nosqli`, `ssrf`, `xxe`, `blind_oob`, `xss_stored`,
 *     `xss_reflected`, `xss_dom`, `jwt_oauth`, `csrf`, `race_condition`, `mass_assignment`, `prototype_pollution`, `blind_time_sqli`,
 *     `blind_time_cmdi`): `verifyNonAuthzFinding` -> `dispatchNonAuthzCustody` (`non-authz-dispatch.ts`; OOB over the
 *     live host `oobCollector`).
 *   - Host-claim (`step_up_bypass`, `field_scope_rls`, `signed_url_upload_policy`, `anti_abuse_parity`): the host
 *     choreographs (step-up 5-arm factor controls; field-scope canary mint + bracketing masked reads) or attests (AST
 *     signed-URL handler witness; anti-abuse burst completeness) the custody, then `settleHostClaimVerdict`.
 * One trace mode (Mode A): `exchangeIds`, the verbatim host-recorded `hostExchangeId`s of the run fact log. Classes the
 * coding prove host settles end to end (file boundary, account takeover) persist from its own 2-round receipt
 * (`coding-swarm/seam-kernel-port.ts`), never here. Rejections are structured and non-fatal (`failureCode`,
 * `rejectedBy`, `offendingKey`, `responsePreview`, `nextHint`).
 */
import { arr, num, obj, opt, str, type Static } from '@earendil-works/pi-schema'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { hasUnsafeAdmissionPath } from '../../core/scope/policy.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { isDefaultLowPrivPersona, rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'
import {
  operationBoundPremises,
  type HostRestrictedFieldPremise,
} from '../../verify/compiler/non-authz-mass-assign-premise.ts'
import {
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_IDS,
  verifyNonAuthzFinding,
} from '../../verify/compiler/non-authz-trace-verify.ts'
import { normalizeQueryDiffAlias } from '../../verify/compiler/non-authz-script-hints.ts'
import {
  HOST_CLAIM_ORACLES,
  isHostClaimOracle,
  nextHintFor,
  rejectionReason,
  settleKernelVerdict,
  WITNESS_KERNEL_ORACLES,
  type KernelEvaluationsEvent,
  type VerifyTelemetryCounterEvent,
  type KernelVerdictSettlement,
  type WitnessKernelOracleId,
} from '../../verify/compiler/trace-to-kernel.ts'
import type { ReplayTraceInput } from '../../verify/compiler/trace-witness-plan.ts'
import {
  ANON_PRINCIPAL,
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../../verify/compiler/trace-witness-replayer.ts'
import type { V11KisSink } from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import type { NonAuthzCustodyRequest } from '../../verify/inline/non-authz-dispatch.ts'
import { personaMetaOf } from './verify-finding-arms.ts'
import {
  reject,
  verifyHostClaim,
  type VerifyFindingHostClaimDeps,
} from './verify-finding-host-claim.ts'
import {
  resolveHostRolePremises,
  type HostPremisesAttestedEvent,
  type HostPremisesResolvedEvent,
  type VerifyFindingPremiseDeps,
} from './verify-finding-premises.ts'
import type { CamGuardAnchorRejectedEvent } from './verify-finding-cam-anchors.ts'

const AUTHZ_ORACLE_IDS: ReadonlySet<string> = new Set<string>(WITNESS_KERNEL_ORACLES)
export const ALL_VERIFY_FINDING_ORACLES: readonly string[] = Object.freeze([
  ...AUTHZ_ORACLE_IDS,
  ...HOST_CLAIM_ORACLES,
  ...NON_AUTHZ_ORACLE_IDS,
])
const ALL_ORACLE_SET: ReadonlySet<string> = new Set(ALL_VERIFY_FINDING_ORACLES)
/** Witness-replayed AuthZ oracle: the kernel verdict covers the `broken-access-control` cell. */
export const isAuthzVerifyFindingOracle = (oracle: string): boolean => AUTHZ_ORACLE_IDS.has(oracle)

/** `verify_finding` call arguments (the `executeVerifyFinding` input shape; not a model-facing tool schema). */
const VERIFY_FINDING_ARGS_SCHEMA = obj({
  exchangeIds: opt(arr(str())),
  terminalExchangeId: opt(str()),
  attackerSteps: opt(arr(str())),
  seals: opt(arr(obj({ exchangeId: str(), jsonPath: str() }))),
  allowHeaderNames: opt(arr(str())),
  entitySlot: opt(str()),
  factorField: opt(str()),
  statePath: opt(str()),
  fieldPath: opt(str()),
  oracle: opt(str()),
  title: opt(str()),
  handlerRef: opt(str()),
  siblingRef: opt(str()),
  timeoutMs: opt(num()),
})

export type VerifyFindingArgs = Static<typeof VERIFY_FINDING_ARGS_SCHEMA>

export type { HostPremisesAttestedEvent, HostPremisesResolvedEvent }

export type VerifyFindingSeamEvent =
  | WitnessReplaysExecutedEvent
  | HostPremisesAttestedEvent
  | HostPremisesResolvedEvent
  | CamGuardAnchorRejectedEvent
  | KernelEvaluationsEvent
  | VerifyTelemetryCounterEvent

export interface VerifyFindingDeps extends VerifyFindingHostClaimDeps {
  /** The session's broker-recorded working log (every cited `exchangeIds` entry resolves here). */
  readonly factLog: HostFactLog
  readonly runId?: string
  /** Optional host-constructed non-AuthZ custody request override (never investigator prose). */
  readonly nonAuthzCustodyRequest?: NonAuthzCustodyRequest
  readonly oobCollector?: Parameters<typeof verifyNonAuthzFinding>[0]['oobCollector'] // live host OOB collector custody
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** Host-verified restricted-field premises for the `mass_assignment` premise gate (static extractor facts). */
  readonly restrictedFieldPremises?: readonly HostRestrictedFieldPremise[] // unbound / unverified ones never bind
  /** Phase-0 live Server Actions threaded into the on-demand policy model (`autoResolvedRolePremises`). */
  readonly runtimeServerActions?: VerifyFindingPremiseDeps['runtimeServerActions']
  /** C32: dynamic RBAC premise ledger, session CAM guard anchors and the run trace counter sink (premise fallback). */
  readonly liveRoleDenialLedger?: VerifyFindingPremiseDeps['liveRoleDenialLedger']
  readonly camGuardAnchors?: VerifyFindingPremiseDeps['camGuardAnchors']
  readonly count?: (metric: string, n?: number) => void
  readonly privilegedPersona?: string
  /** Run persona ledger (observed tenant headers, back-resolved victim tenants) forwarded to witness replay. */
  readonly personaLedger?: ReplayTraceInput['personaLedger']
  /** Observed tenant-context header names forwarded on every witness arm. */
  readonly observedTenantHeaders?: readonly string[]
  /** Plane-1 captured working reads forwarded to witness replay as readback templates (re-executed live). */
  readonly capturedReadTemplates?: ReplayTraceInput['capturedReadTemplates']
  readonly emit?: (event: VerifyFindingSeamEvent) => void
  /** Fresh diagnostic KIS sink per RBAC kernel evaluation (C19 review-lead tap input); never alters a verdict. */
  readonly kisSink?: () => V11KisSink | undefined
}

/**
 * Production (live seam) deps: the run's entity factory, persona ledger, observed tenant headers, captured read
 * templates and personas are REQUIRED (explicit `null` / `[]` when absent) so no live caller can silently drop them.
 */
export type LiveVerifyFindingDeps = VerifyFindingDeps & {
  readonly entityFactory: NonNullable<VerifyFindingDeps['entityFactory']> | null
  readonly personaLedger: NonNullable<VerifyFindingDeps['personaLedger']> | null
  readonly observedTenantHeaders: readonly string[]
  readonly capturedReadTemplates: NonNullable<VerifyFindingDeps['capturedReadTemplates']>
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly liveRoleDenialLedger: NonNullable<VerifyFindingDeps['liveRoleDenialLedger']>
  readonly camGuardAnchors: NonNullable<VerifyFindingDeps['camGuardAnchors']>
  readonly count: NonNullable<VerifyFindingDeps['count']>
}

export type VerifyFindingOutcome = KernelVerdictSettlement & {
  readonly mode: 'A' | null
}

/** A title / oracle alone is never evidence: name the exact trace handle the caller must add on the retry. */
const MISSING_TRACE_HINT =
  'No trace cited: a title / oracle alone is not evidence. Retry with exchangeIds: ["<id1>", "<id2>"] ' +
  '(verbatim hostExchangeIds returned by your prior requests, setup first, probe last).'

const RAW_WIRE_REPLAY_UNSUPPORTED = 'raw_wire_replay_unsupported'
const RAW_WIRE_REPLAY_HINT =
  'The cited exchanges were sent on a host-only raw wire path (kovo.prove fileBoundary); witness replay cannot ' +
  're-send them. File-boundary findings settle (and persist) through the prove host receipt, never verify_finding.'

/** Low-privilege authenticated personas (lowest first) an anonymous authority-twin write may be re-issued under. */
function lowPrivWriterPersonas(
  personas: ReadonlyMap<string, ResolvedPersona>,
): { id: string; originAllowlist: readonly string[]; tenant: string | null }[] {
  return rankPersonasLowestPrivFirst([...personas.entries()], personaMetaOf)
    .filter(r => isDefaultLowPrivPersona(r.cls) && r.item[0] !== ANON_PRINCIPAL)
    .map(({ item: [id, p], cls }) => ({
      id,
      originAllowlist: p.originAllowlist,
      tenant: soleTenant(cls.tenants),
    }))
}

const soleTenant = (tenants: readonly string[]): string | null =>
  tenants.length === 1 ? tenants[0]! : null

/** Vault-classified writer authority for the `mass_assignment` premise gate (never LLM-supplied privilege). */
function vaultWriterAuthority(personas: ReadonlyMap<string, ResolvedPersona>) {
  const ranked = rankPersonasLowestPrivFirst([...personas.entries()], personaMetaOf)
  return (principalId: string) => {
    const hit = ranked.find(r => r.item[0] === principalId && principalId !== ANON_PRINCIPAL)
    if (!hit) return null
    const privilege = isDefaultLowPrivPersona(hit.cls)
      ? ('low_priv' as const)
      : ('elevated' as const)
    return { hostVerified: true, principalId, privilege, tenant: soleTenant(hit.cls.tenants) }
  }
}

/** Every rejection leaves the tool with a non-empty `reason` (exact detail) and an actionable `nextHint`. */
function withRejectionDetail(out: VerifyFindingOutcome): VerifyFindingOutcome {
  if (out.verified) return out
  const nextHint = out.nextHint?.trim() || nextHintFor(out.failureCode)
  const reason = rejectionReason(out.failureCode, out.reason ?? '')
  return { ...out, reason, nextHint }
}

/** Execute one `verify_finding` call: route AuthZ to 2x witness replay or Non-AuthZ to `dispatchNonAuthzCustody`. */
export async function executeVerifyFinding(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
): Promise<VerifyFindingOutcome> {
  return withRejectionDetail(await dispatchVerifyFinding(args, deps))
}

async function dispatchVerifyFinding(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
): Promise<VerifyFindingOutcome> {
  const given = args.oracle?.trim()
  const oracle =
    given && !ALL_ORACLE_SET.has(given) ? (normalizeQueryDiffAlias(given) ?? given) : given
  if (oracle && !ALL_ORACLE_SET.has(oracle))
    return reject(
      'unknown_oracle',
      `oracle must be one of ${ALL_VERIFY_FINDING_ORACLES.join(', ')} (or omitted).`,
    )
  const ids = args.exchangeIds ?? []
  if (ids.length === 0) return reject('missing_trace', MISSING_TRACE_HINT)
  if (oracle && isHostClaimOracle(oracle))
    return { ...(await verifyHostClaim(oracle, args, deps, ids)), mode: 'A' }
  if (oracle && isNonAuthzOracle(oracle)) {
    if (!deps.nonAuthzCustodyRequest && deps.factLog.orderedExchanges(ids).length === 0)
      return reject('trace_not_found', 'None of the cited exchanges exist in this session.', 'A')
    const verdict = await verifyNonAuthzFinding({
      oracle,
      factLog: deps.factLog,
      exchangeIds: ids,
      ...(args.title ? { title: args.title } : {}),
      ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
      ...(deps.runId ? { runId: deps.runId } : {}),
      ...(deps.nonAuthzCustodyRequest ? { custodyRequest: deps.nonAuthzCustodyRequest } : {}),
      ...(deps.oobCollector ? { oobCollector: deps.oobCollector } : {}),
      transport: deps.transport,
      writerPersonas: lowPrivWriterPersonas(deps.personas),
      writerAuthorityOf: vaultWriterAuthority(deps.personas),
      restrictedFieldPremises: operationBoundPremises(deps.restrictedFieldPremises),
      ...(deps.sink ? { sink: deps.sink } : {}),
      ...(deps.secrets ? { secrets: deps.secrets } : {}),
      ...(deps.emit ? { emitKernelEval: ev => deps.emit?.(ev) } : {}),
    })
    return { ...verdict, mode: 'A' }
  }
  const facts = deps.factLog.orderedExchanges(ids)
  if (facts.length === 0)
    return reject('trace_not_found', 'None of the cited exchanges exist in this session.', 'A')
  // Raw-wire (prove fileBoundary) exchanges cannot be re-sent through ordinary transport: fail closed, never replay.
  if (facts.some(f => hasUnsafeAdmissionPath(f.pathAndQuery)))
    return reject(RAW_WIRE_REPLAY_UNSUPPORTED, RAW_WIRE_REPLAY_HINT, 'A')
  return settleWitnessReplay(args, deps, ids, oracle)
}

/** AuthZ witness replay (2x isolated rounds, factory-seeded victims) settled by the untouched kernel. */
async function settleWitnessReplay(
  args: VerifyFindingArgs,
  deps: VerifyFindingDeps,
  ids: readonly string[],
  oracle: string | undefined,
): Promise<VerifyFindingOutcome> {
  const replay = await replayTraceWithHostCanaries({
    sourceLog: deps.factLog,
    exchangeIds: ids,
    personas: deps.personas,
    transport: deps.transport,
    ...(args.terminalExchangeId ? { terminalExchangeId: args.terminalExchangeId } : {}),
    ...(args.attackerSteps?.length ? { attackerSteps: args.attackerSteps } : {}),
    ...(args.seals?.length ? { seals: args.seals } : {}),
    ...(args.allowHeaderNames?.length ? { allowHeaderNames: args.allowHeaderNames } : {}),
    ...(deps.observedTenantHeaders?.length
      ? { observedTenantHeaders: deps.observedTenantHeaders }
      : {}),
    ...(deps.personaLedger ? { personaLedger: deps.personaLedger } : {}),
    ...(deps.entityFactory ? { entityFactory: deps.entityFactory } : {}),
    ...(deps.capturedReadTemplates ? { capturedReadTemplates: deps.capturedReadTemplates } : {}),
    ...(args.entitySlot?.trim() ? { entitySlot: args.entitySlot.trim() } : {}),
    ...(deps.privilegedPersona ? { privilegedPersona: deps.privilegedPersona } : {}),
    ...(oracle ? { oracle } : {}),
    ...(deps.emit
      ? { emit: ev => deps.emit?.(ev), emitTelemetryCounter: ev => deps.emit?.(ev) }
      : {}),
  })
  const resolved = replay.ok
    ? resolveHostRolePremises(args, deps, replay, oracle)
    : { premises: deps.hostRolePremises ?? [] }
  const hostRolePremises = resolved.premises
  const verdict = settleKernelVerdict({
    replay,
    personas: deps.personas,
    ...(oracle ? { oracle: oracle as WitnessKernelOracleId } : {}),
    ...(hostRolePremises.length > 0 ? { hostRolePremises } : {}),
    ...(resolved.routerSiblingGuard ? { routerSiblingGuard: resolved.routerSiblingGuard } : {}),
    ...(deps.sink ? { sink: deps.sink } : {}),
    ...(deps.secrets ? { secrets: deps.secrets } : {}),
    ...(deps.emit ? { emit: ev => deps.emit?.(ev) } : {}),
    ...(deps.kisSink ? { kisSink: deps.kisSink } : {}),
    // R305-GRANT-01: the run-wide log (sibling workers' grants) feeds the kernel's `priorRunGrants` veto.
    runLog: deps.factLog,
  })
  return { ...verdict, mode: 'A' }
}
