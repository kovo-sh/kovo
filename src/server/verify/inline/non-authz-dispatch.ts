/**
 * C13 S5: the single authoritative non-authz custody dispatcher (defensive QA differential verification).
 *
 * Every live non-authz verification seam (`prove.injection`, `prove.boolean_or_timing_diff`, `prove.oob`,
 * `prove.race`, ...) builds a typed custody request from HOST-recorded exchanges and relays the pure
 * synchronous kernel verdict unchanged. This module never decides a verdict itself: it only shapes inputs
 * (transcript record -> oracle exchange) and normalizes the six oracle verdict shapes into one outcome record.
 *
 *   compute_expr        ssti / cmdi / code_eval           (2 host-minted math challenges + benign literal control)
 *   query_differential  sqli_boolean / sqli_error / nosqli (baseline ~ true != false over 2 independent pairs)
 *   oob_custody         ssrf / xxe / blind_oob            (HTTP-only HMAC token + inert-carrier control twin)
 *   browser_exec        xss_stored / xss_reflected / xss_dom (isolated sink binding + clean-twin navigation)
 *   protocol_state      jwt_oauth / csrf / race_condition / mass_assignment / prototype_pollution / step_up_bypass
 *   timing_dose         blind_time_sqli / blind_time_cmdi (interleaved multi-dose trials, linear sleeps only)
 *   signed_url_policy   signed_url_upload_policy          (host-claim only: handler witness in signed-url-handler-witness.ts)
 */
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { evaluateBrowserExec, type BrowserExecInput } from '../../kernel/oracles/browser-exec.ts'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprStoredInput,
  type ComputeExprUnsat,
} from '../../kernel/oracles/compute-expr.ts'
import {
  evaluateOobCustody,
  type OobBoundaryTier,
  type OobCustodyInput,
} from '../../kernel/oracles/oob-custody.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../kernel/oracles/protocol-state.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffInput,
} from '../../kernel/oracles/query-differential.ts'
import {
  evaluateTimingDose,
  type TimingDoseInput,
  type TimingDoseUnsat,
} from '../../kernel/oracles/timing-dose.ts'
import type { TranscriptStore } from '../../verify-claims.ts'
import { raceBatchStateOf, type RaceStateCustody } from './non-authz-custody-observations.ts'
import { raceArmRequestIdentity } from './race-twin-request-identity.ts'
import { stepUpFactorOmissionAttested, stepUpFactorTwinAttested } from './step-up-factor-twin.ts'

export type NonAuthzOracleFamily =
  | 'compute_expr'
  | 'query_differential'
  | 'oob_custody'
  | 'browser_exec'
  | 'protocol_state'
  | 'timing_dose'

export type NonAuthzCustodyRequest =
  | { readonly family: 'compute_expr'; readonly input: ComputeExprInput }
  | { readonly family: 'query_differential'; readonly input: QueryDiffInput }
  | { readonly family: 'oob_custody'; readonly input: OobCustodyInput }
  | { readonly family: 'browser_exec'; readonly input: BrowserExecInput }
  | { readonly family: 'protocol_state'; readonly input: ProtocolStateOracleRequest }
  | { readonly family: 'timing_dose'; readonly input: TimingDoseInput }

/**
 * C94 M6: the non-authz custody families whose kernel input the run's KIS store records (one key-safe capsule per
 * family). Widening this union is a compile error at every capture switch until the family has a capsule.
 */
export type NonAuthzSnapshotRequest = Extract<
  NonAuthzCustodyRequest,
  { readonly family: 'browser_exec' | 'oob_custody' }
>

/** The relayed kernel verdict a KIS capsule records (the custody outcome's verbatim kernel fields). */
export type NonAuthzSnapshotVerdict = Pick<
  NonAuthzCustodyOutcome,
  'confirmed' | 'reasonCode' | 'reason'
>

/** The ONE non-authz KIS tap: every recorded family's kernel evaluation (confirmed AND rejected), write-only. */
export type NonAuthzSnapshotTap = (
  request: NonAuthzSnapshotRequest,
  verdict: NonAuthzSnapshotVerdict,
) => void

/** The kernel's frozen typed UNSAT diff of the proof obligation a custody reject rests on. */
export type NonAuthzObligationUnsat = ComputeExprUnsat | TimingDoseUnsat

/**
 * Presence-discriminated obligation relay: a verdict the kernel decided on an unmet obligation carries its typed diff
 * (required on that variant, read by the next-move coach); every other verdict carries no `obligationUnsat` key at all.
 */
export type NonAuthzObligationRelay =
  | { readonly obligationUnsat: NonAuthzObligationUnsat }
  | { readonly obligationUnsat?: never }

/** Normalized relay of one pure kernel verdict (the kernel's `confirmed` / reason code pass through verbatim). */
export type NonAuthzCustodyOutcome = NonAuthzCustodyRelayFields & NonAuthzObligationRelay

interface NonAuthzCustodyRelayFields {
  readonly family: NonAuthzOracleFamily
  /** Sub-oracle id (`jwt_oauth_bypass`, `serial_twin_race`, ...) or the family id itself. */
  readonly oracle: string
  readonly confirmed: boolean
  readonly reasonCode: string
  readonly reason: string
  /** Offending / confirming exchange or navigation id when the oracle names one. */
  readonly witnessId: string | null
  /** Evidence the oracle still needs (empty on confirm). */
  readonly missingEvidence: readonly string[]
  /** `oob_custody` only: K4 boundary tier of a confirmed verdict (forwarded to the host OOB event attestation). */
  readonly boundaryTier?: OobBoundaryTier | null
}

/**
 * Relay one kernel verdict (`confirmed` / `reason` / typed obligation `unsat` pass through verbatim) into the
 * normalized outcome.
 */
const outcome = (
  family: NonAuthzCustodyOutcome['family'],
  oracle: string,
  v: {
    readonly confirmed: boolean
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
    confirmed: v.confirmed,
    reasonCode,
    reason: v.reason,
    witnessId,
    missingEvidence: Object.freeze(v.confirmed ? [] : [...missingEvidence]),
    ...(v.unsat === undefined ? {} : { obligationUnsat: v.unsat }),
  })

/** Route one host-built custody request to its pure kernel oracle and relay the verdict. */
export function dispatchNonAuthzCustody(req: NonAuthzCustodyRequest): NonAuthzCustodyOutcome {
  const f = req.family
  switch (req.family) {
    case 'compute_expr': {
      const v = evaluateComputeExprOracle(req.input)
      return outcome(f, v.oracleId, v, v.reasonCode, v.witnessExchangeId)
    }
    case 'query_differential': {
      const v = evaluateQueryDifferentialOracle(req.input)
      return outcome(f, v.oracleId, v, v.reasonCode, v.witnessExchangeId)
    }
    case 'oob_custody': {
      const v = evaluateOobCustody(req.input)
      return {
        ...outcome(f, v.oracle, v, v.reasonCode, v.probeExchangeId),
        boundaryTier: v.boundaryTier,
      }
    }
    case 'browser_exec': {
      const v = evaluateBrowserExec(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, v.navigationId)
    }
    case 'protocol_state': {
      const v = evaluateProtocolStateOracle(req.input)
      return outcome(f, v.oracleId, v, v.rejectedBy ?? 'confirmed', null, v.missingEvidence)
    }
    case 'timing_dose': {
      const v = evaluateTimingDose(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, null, v.needs)
    }
    default: {
      const unknown = { confirmed: false, reason: 'Unknown custody family.' }
      return outcome(f, 'unknown', unknown, 'unknown_family', null, ['declared_custody_family'])
    }
  }
}

/** Two-step stored / workflow `compute_expr` (`prove.injection` storeRequest + triggerRequest): same kernel, same relay. */
export function dispatchStoredComputeExprCustody(
  input: ComputeExprStoredInput,
): NonAuthzCustodyOutcome {
  const v = evaluateComputeExprOracle(input)
  return outcome('compute_expr', v.oracleId, v, v.reasonCode, v.witnessExchangeId)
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
 * request custody is incomplete forwards no path (kernel `missing_arm`), never an identity-free twin.
 */
function protocolExchangeOf(
  transcript: TranscriptStore,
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
    pathAndQuery: identity ? (rec?.request?.pathAndQuery ?? '') : '',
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
  readonly transcript: TranscriptStore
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
 * wire attests the wrong-factor control is the probe's request plus the presented factor (`stepUpFactorTwinAttested`).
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
  stepUpFactor?: 'invalid' | 'omitted',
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
    ...(stepUpFactor ? { stepUpFactor } : {}),
  }
}

/**
 * Shape the 5-arm `step_up_bypass` request (protocol-state family) from host-recorded exchanges; `null` = the factor
 * tags are unattested (the wrong-factor control is not the probe's factor twin), so nothing reaches the kernel.
 */
export function stepUpContractCustodyRequest(a: StepUpCustodyArms): NonAuthzCustodyRequest | null {
  if (!stepUpFactorTwinAttested(a.wrongFactorControl, a.factorlessProbe)) return null
  const fp = a.credentialFingerprintOf
  return {
    family: 'protocol_state',
    input: {
      oracle: 'step_up_bypass',
      input: {
        effect: a.effect,
        statePath: [...a.statePath],
        beforeStateReadback: stepUpArmOf(a.beforeStateReadback, fp),
        wrongFactorControl: stepUpArmOf(a.wrongFactorControl, fp, 'invalid'),
        unauthControl: stepUpArmOf(a.unauthControl, fp),
        factorlessProbe: stepUpArmOf(a.factorlessProbe, fp, 'omitted'),
        afterStateReadback: stepUpArmOf(a.afterStateReadback, fp),
        transcript: a.transcript.map(f => stepUpArmOf(f, fp)),
      },
    },
  }
}

/** One `kovo.jar()` arm: its host record plus the host's sealed credential facts (`prove-auth-jar-transition.ts`). */
interface JarArmFact {
  readonly fact: Readonly<HostExchangeFact>
  /** Digest of the credential this exchange's response minted (`null` = none); logins only. */
  readonly mintedCredentialFingerprint?: string | null
  /** Sealed principal and credential digest of a jar read riding the probe-minted credential. */
  readonly rides?: { readonly principalId: string | null; readonly credentialFingerprint: string }
}

/**
 * Host-recorded `factor_removal` arms judged by the two-stage `kovo.jar()` consequence (no same-op wrong factor): the
 * caller sealed `blockedReadBefore -> loginCheckAfter -> elevatedReadAfter` (`sealAuthJarTransition`) and the
 * `loginCheckBefore` precursor (`sealJarPrecursor`), so jar reads present no vault value and the minted digests are
 * host facts. `guardedFactorless` and `probe` carry the factorless tag the kernel's guard / consequence gates judge.
 */
export interface FactorRemovalJarCustodyArms {
  readonly statePath: readonly string[]
  readonly identityPath: readonly string[]
  readonly unauthControl: Readonly<HostExchangeFact>
  readonly beforeStateReadback: Readonly<HostExchangeFact>
  readonly guardedFactorless: Readonly<HostExchangeFact>
  readonly factorlessProbe: Readonly<HostExchangeFact>
  readonly afterStateReadback: Readonly<HostExchangeFact>
  readonly loginCheckBefore: JarArmFact & { readonly mintedCredentialFingerprint: string | null }
  readonly blockedReadBefore: JarArmFact
  readonly loginCheckAfter: JarArmFact & { readonly mintedCredentialFingerprint: string }
  readonly elevatedReadAfter: JarArmFact & { readonly rides: NonNullable<JarArmFact['rides']> }
  readonly transcript: readonly Readonly<HostExchangeFact>[]
  readonly credentialFingerprintOf: (persona: string | null) => string | null
}

/**
 * Shape the two-stage jar `step_up_bypass` request (protocol-state family) from host-recorded, host-sealed arms;
 * `null` = the `'omitted'` factor tags are unattested (no wrong-factor twin locates the carrier, so the probe or guard
 * wire presents a field / header that could carry a step-up factor), so nothing reaches the kernel.
 */
export function factorRemovalJarCustodyRequest(
  a: FactorRemovalJarCustodyArms,
): NonAuthzCustodyRequest | null {
  if (![a.guardedFactorless, a.factorlessProbe].every(stepUpFactorOmissionAttested)) return null
  const fp = a.credentialFingerprintOf
  const jarArm = (j: JarArmFact, vaultPresented: boolean | null) => ({
    ...stepUpArmOf(j.fact, fp),
    ...(j.mintedCredentialFingerprint !== undefined
      ? { mintedCredentialFingerprint: j.mintedCredentialFingerprint }
      : {}),
    ...(j.rides ?? {}),
    vaultPresented,
  })
  return {
    family: 'protocol_state',
    input: {
      oracle: 'step_up_bypass',
      input: {
        effect: 'factor_removal',
        statePath: [...a.statePath],
        wrongFactorControl: null,
        unauthControl: stepUpArmOf(a.unauthControl, fp),
        beforeStateReadback: stepUpArmOf(a.beforeStateReadback, fp),
        guardedFactorless: stepUpArmOf(a.guardedFactorless, fp, 'omitted'),
        factorlessProbe: stepUpArmOf(a.factorlessProbe, fp, 'omitted'),
        afterStateReadback: stepUpArmOf(a.afterStateReadback, fp),
        jarConsequence: {
          identityPath: [...a.identityPath],
          loginCheckBefore: jarArm(a.loginCheckBefore, null),
          // The transition seal attests both jar reads carry no vault persona binding or user.secret() value.
          blockedReadBefore: jarArm(a.blockedReadBefore, false),
          loginCheckAfter: jarArm(a.loginCheckAfter, null),
          elevatedReadAfter: jarArm(a.elevatedReadAfter, false),
        },
        transcript: a.transcript.map(f => stepUpArmOf(f, fp)),
      },
    },
  }
}
