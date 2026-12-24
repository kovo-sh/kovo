/**
 * C13 S5: the single authoritative non-authz custody dispatcher (defensive QA differential verification).
 *
 * Every live non-authz verification seam (`prove.injection`, `prove.boolean_or_timing_diff`,
 * `prove.race`, ...) builds a typed custody request from HOST-recorded exchanges and relays the pure
 * synchronous kernel verdict unchanged. This module never decides a verdict itself: it only shapes inputs
 * (transcript record -> oracle exchange) and normalizes the six oracle verdict shapes into one outcome record.
 *
 *   compute_expr        ssti / cmdi / code_eval           (sealed `algebraic_eval` round: control, >= 2 host-minted
 *                                                         challenges, each with its separator + malformed-eval twin)
 *   query_differential  sqli_boolean / nosqli (six-arm observational quotient: base_1 = base_2 ~ true != false, ABBA)
 *   protocol_state      jwt_oauth / csrf / race_condition / mass_assignment / prototype_pollution / step_up_bypass
 *   timing_dose         blind_time_sqli / blind_time_cmdi (interleaved multi-dose trials, linear sleeps only)
 *   signed_url_policy   signed_url_upload_policy          (host-claim only: handler witness in signed-url-handler-witness.ts)
 */
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { type AlgebraicEvalRound } from '../../kernel/causal/adapters/algebraic-eval-adapter.ts'
import { type ProtocolStateOracleRequest } from '../../kernel/oracles/protocol-state.ts'
import { type QueryDiffRound } from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import { type TimingDoseInput, type TimingDoseUnsat } from '../../kernel/oracles/timing-dose.ts'
import { raceBatchStateOf, type RaceStateCustody } from './non-authz-custody-observations.ts'
import {
  raceArmRequestIdentity,
  raceArmTargetOf,
  type RaceTranscript,
} from './race-twin-request-identity.ts'
import type { KernelRelayInput, KernelWitnessRelay } from './kernel-witness-relay.ts'
import {
  stepUpFactorFields,
  stepUpFactorTwinOf,
  UNTAGGED_STEP_UP_ARM,
  type StepUpFactorTag,
} from './step-up-factor-twin.ts'
import {
  evaluateProtocolStateOracle,
  settleAlgebraicEvalRound,
  settleQueryDifferentialRound,
  evaluateTimingDose,
  type AlgebraicEvalFacadeResult,
} from '../../kernel/index.ts'

export type NonAuthzOracleFamily =
  | 'compute_expr'
  | 'query_differential'
  | 'protocol_state'
  | 'timing_dose'

export type NonAuthzCustodyRequest =
  | { readonly family: 'compute_expr'; readonly input: AlgebraicEvalRound }
  | { readonly family: 'query_differential'; readonly input: QueryDiffRound }
  | { readonly family: 'protocol_state'; readonly input: ProtocolStateOracleRequest }
  | { readonly family: 'timing_dose'; readonly input: TimingDoseInput }

/** The kernel's frozen typed UNSAT diff of the proof obligation a custody reject rests on. */
export type NonAuthzObligationUnsat = TimingDoseUnsat

/**
 * Presence-discriminated obligation relay: a verdict the kernel decided on an unmet obligation carries its typed diff
 * (required on that variant, read by the next-move coach); every other verdict carries no `obligationUnsat` key at all.
 */
export type NonAuthzObligationRelay =
  | { readonly obligationUnsat: NonAuthzObligationUnsat }
  | { readonly obligationUnsat?: never }

/** Normalized relay of one pure kernel verdict (the kernel's `confirmed` / reason code pass through verbatim). */
export type NonAuthzCustodyOutcome = NonAuthzCustodyRelayFields &
  KernelWitnessRelay &
  NonAuthzObligationRelay

interface NonAuthzCustodyRelayFields {
  readonly family: NonAuthzOracleFamily
  /** Sub-oracle id (`jwt_oauth_bypass`, `serial_twin_race`, ...) or the family id itself. */
  readonly oracle: string
  readonly reasonCode: string
  readonly reason: string
  /** Offending / confirming exchange or navigation id when the oracle names one. */
  readonly witnessId: string | null
  /** Evidence the oracle still needs (empty on confirm). */
  readonly missingEvidence: readonly string[]
}

/**
 * Relay one kernel verdict (`confirmed` / `reason` / typed obligation `unsat` pass through verbatim) into the
 * normalized outcome.
 */
const outcome = (
  family: NonAuthzCustodyOutcome['family'],
  oracle: string,
  v: KernelRelayInput & {
    readonly reason: string
    readonly unsat?: NonAuthzObligationUnsat | undefined
  },
  reasonCode: string,
  witnessId: string | null,
  missingEvidence: readonly string[] = [reasonCode],
): NonAuthzCustodyOutcome =>
  Object.freeze({
    family,
    oracle,
    ...(v.confirmed ? { confirmed: v.confirmed, witness: v } : { confirmed: v.confirmed }),
    reasonCode,
    reason: v.reason,
    witnessId,
    missingEvidence: Object.freeze(v.confirmed ? [] : [...missingEvidence]),
    ...(v.unsat === undefined ? {} : { obligationUnsat: v.unsat }),
  })

/** The `algebraic_eval` adapter's result as the host relays it: its minted verdict, or its typed miss. */
export type AlgebraicEvalRelay =
  | Extract<AlgebraicEvalFacadeResult, { readonly ok: true }>['verdict']
  | (Extract<AlgebraicEvalFacadeResult, { readonly ok: false }> & { readonly confirmed: false })

/**
 * The `algebraic_eval` relay: the adapter's typed miss gives its stage code as the reason code, its reason as the relayed
 * text (`<code>[:<id>]`) and its next move as the one missing piece of evidence; a confirmation relays its minted kernel
 * witness and witnesses the round's probe.
 */
export function algebraicEvalOutcomeOf(
  v: AlgebraicEvalRelay,
  probe: string,
): NonAuthzCustodyOutcome {
  if (v.confirmed) return outcome('compute_expr', 'algebraic_eval', v, 'confirmed', probe)
  const miss = { confirmed: false, reason: v.unsat.reason } as const
  return outcome('compute_expr', 'algebraic_eval', miss, v.rejectCode, null, [v.unsat.nextMove])
}

/** The `query_differential` relay: the adapter's own reason code and offending (or probe) exchange. */
export const queryDifferentialOutcomeOf = (
  v: ReturnType<typeof settleQueryDifferentialRound>,
): NonAuthzCustodyOutcome =>
  outcome('query_differential', v.oracleId, v, v.reasonCode, v.witnessExchangeId)

/** Route one host-built custody request to its pure kernel oracle and relay the verdict. */
export function dispatchNonAuthzCustody(req: NonAuthzCustodyRequest): NonAuthzCustodyOutcome {
  const f = req.family
  switch (req.family) {
    case 'compute_expr': {
      const r = settleAlgebraicEvalRound(req.input)
      return algebraicEvalOutcomeOf(r.ok ? r.verdict : { ...r, confirmed: false }, req.input.probe)
    }
    case 'query_differential':
      return queryDifferentialOutcomeOf(settleQueryDifferentialRound(req.input))
    case 'protocol_state': {
      const v = evaluateProtocolStateOracle(req.input)
      return outcome(f, v.oracleId, v, v.rejectedBy ?? 'confirmed', null, v.missingEvidence)
    }
    case 'timing_dose': {
      const v = evaluateTimingDose(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, null, v.needs)
    }
    default: {
      const unknown = { confirmed: false, reason: 'Unknown custody family.' } as const
      return outcome(f, 'unknown', unknown, 'unknown_family', null, ['declared_custody_family'])
    }
  }
}

// ===== Shadow custody adapters (live seams whose host evidence is still incomplete) =====
// These seams relay the kernel verdict as non-gating `kernelCustody` evidence: every field is the host-observed
// fact or explicitly absent (never synthesized), so the verdict names the first custody fact the seam still lacks.

/** Host-observed race arm (`prove.race` burst result / serial exchange): id + status, the rest comes from the host. */
export interface CustodyRaceArm {
  readonly exchangeId: string
  readonly status: number
}

/**
 * Protocol-state exchange from the host transcript (monotonic window = record start + host duration). `requestJson`
 * carries the arm's full request identity (query + media type + decoded body) for the kernel twin guard; an arm whose
 * request custody is incomplete forwards no path (kernel `missing_arm`), never an identity-free twin. Its path keeps the
 * twin's own fresh-state token as a placeholder in place (`raceArmTargetOf`), so two twins match only where each names
 * its own object.
 */
function protocolExchangeOf(
  transcript: RaceTranscript,
  arm: CustodyRaceArm,
  freshToken: string | null,
) {
  const rec = transcript.get(arm.exchangeId)
  const identity = raceArmRequestIdentity(transcript, arm.exchangeId, freshToken)
  return {
    exchangeId: arm.exchangeId,
    seq: rec?.seq ?? Number.NaN,
    origin: rec?.request?.origin ?? '',
    method: rec?.request?.method ?? '',
    pathAndQuery: identity ? (raceArmTargetOf(transcript, arm.exchangeId, freshToken) ?? '') : '',
    status: arm.status,
    requestJson: identity,
    responseJson: safeJsonParse<unknown>(transcript.body(arm.exchangeId) ?? '', undefined),
    principalId: rec?.request?.personaHandle ?? null,
    startedAtMs: rec?.startedAt ?? null,
    endedAtMs: rec ? rec.startedAt + rec.durationMs : null,
  }
}

/**
 * Shape the serial-twin race request. `fresh_twins` custody forwards each twin's own fresh-state id and the numeric
 * readbacks of its host-recorded bracketing `beforeRead` / `afterRead` exchanges; `shared_state` (a serial replay on
 * the burst-mutated state) carries one shared id and no readbacks. Missing evidence stays absent (kernel rejects).
 */
export function serialTwinRaceCustodyRequest(args: {
  readonly transcript: RaceTranscript
  readonly batchId: string
  readonly burst: readonly CustodyRaceArm[]
  readonly serial: readonly CustodyRaceArm[]
  readonly state: RaceStateCustody
}): NonAuthzCustodyRequest {
  const shared = `${args.batchId}:shared`
  const batch = (id: string, side: 'parallel' | 'serial', views: readonly CustodyRaceArm[]) => ({
    batchId: id,
    ...raceBatchStateOf(
      args.transcript,
      args.state,
      side,
      shared,
      views.map(v => v.exchangeId),
    ),
    exchanges: views.map(v =>
      protocolExchangeOf(
        args.transcript,
        v,
        args.state.kind === 'fresh_twins' ? args.state[side].freshStateToken : null,
      ),
    ),
  })
  return {
    family: 'protocol_state',
    input: {
      oracle: 'serial_twin_race',
      input: {
        allowedLimit: 1,
        parallelBatch: batch(args.batchId, 'parallel', args.burst),
        serialControlTwin: batch(`${args.batchId}:serial`, 'serial', args.serial),
      },
    },
  }
}

// ===== C21 host-claim custody: step-up factor contract violation + signed-URL upload policy =====

/**
 * Host-recorded step-up arms. The factor tags are never taken from script role tags: they are stamped only when the
 * wire attests the wrong-factor control is the probe's request plus the presented factor (`stepUpFactorTwinOf`).
 */
export interface StepUpCustodyArms {
  readonly effect: 'factor_removal' | 'resource_deletion' | 'secret_rotation' | 'identity_rebind'
  readonly statePath: readonly string[]
  readonly wrongFactorControl: Readonly<HostExchangeFact>
  readonly unauthControl: Readonly<HostExchangeFact>
  readonly beforeStateReadback: Readonly<HostExchangeFact>
  readonly factorlessProbe: Readonly<HostExchangeFact>
  readonly afterStateReadback: Readonly<HostExchangeFact>
  /** Every host-recorded exchange of the choreography window (zero-intervening-mutation veto input). */
  readonly transcript: readonly Readonly<HostExchangeFact>[]
  /** Host digest of the credential the broker presented for a persona (`null` = anonymous). */
  readonly credentialFingerprintOf: (persona: string | null) => string | null
}

function stepUpArmOf(
  f: Readonly<HostExchangeFact>,
  fingerprintOf: (persona: string | null) => string | null,
  tag: StepUpFactorTag = UNTAGGED_STEP_UP_ARM,
) {
  const requestJson = safeJsonParse<unknown>(f.rawRequestBody ?? '', undefined),
    responseJson = safeJsonParse<unknown>(f.rawResponseBody ?? '', undefined)
  return {
    exchangeId: f.exchangeId,
    seq: f.seq,
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    status: f.status,
    ...(requestJson !== undefined ? { requestJson } : {}),
    ...(responseJson !== undefined ? { responseJson } : {}),
    principalId: f.actor,
    credentialFingerprint: fingerprintOf(f.actor),
    requestHeaders: f.requestHeaders,
    responseHeaders: f.responseHeaders,
    responseBody: f.rawResponseBody ?? '',
    // Host wall-clock span: the kernel straddle veto needs it (seq is completion-ordered).
    startedAtMs: f.startedAt ?? null,
    endedAtMs: f.endedAt ?? null,
    ...stepUpFactorFields(tag),
  }
}

/**
 * Shape the 5-arm `step_up_bypass` request (protocol-state family) from host-recorded exchanges; `null` = the factor
 * tags are unattested (the wrong-factor control is not the probe's factor twin), so nothing reaches the kernel.
 */
export function stepUpContractCustodyRequest(a: StepUpCustodyArms): NonAuthzCustodyRequest | null {
  const twin = stepUpFactorTwinOf(a.wrongFactorControl, a.factorlessProbe)
  if (twin.kind === 'unattested') return null
  const fp = a.credentialFingerprintOf
  const [invalid, omitted] = [{ kind: 'invalid', twin } as const, { kind: 'omitted' } as const]
  // A cited arm's transcript copy carries the same host-attested factor tag, so no exchange has two factor readings.
  const tagOf = (f: Readonly<HostExchangeFact>): StepUpFactorTag =>
    f.exchangeId === a.wrongFactorControl.exchangeId
      ? invalid
      : f.exchangeId === a.factorlessProbe.exchangeId
        ? omitted
        : UNTAGGED_STEP_UP_ARM
  return {
    family: 'protocol_state',
    input: {
      oracle: 'step_up_bypass',
      input: {
        effect: a.effect,
        statePath: [...a.statePath],
        beforeStateReadback: stepUpArmOf(a.beforeStateReadback, fp),
        wrongFactorControl: stepUpArmOf(a.wrongFactorControl, fp, invalid),
        unauthControl: stepUpArmOf(a.unauthControl, fp),
        factorlessProbe: stepUpArmOf(a.factorlessProbe, fp, omitted),
        afterStateReadback: stepUpArmOf(a.afterStateReadback, fp),
        transcript: a.transcript.map(f => stepUpArmOf(f, fp, tagOf(f))),
      },
    },
  }
}
