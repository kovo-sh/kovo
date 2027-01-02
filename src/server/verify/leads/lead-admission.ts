/**
 * Tier 2 pre-close wire selector: kernel-REJECTED attempts -> open `verification_leads` rows (advisory, CI exit 0).
 *
 * Pure, synchronous, zero I/O over the run's already-durable sealed facts: the decoded `kernel_input_snapshots` rows
 * (both outcomes, attempt order) and the operations Tier 1 confirmed in `findings`. One operation identity:
 * `(leadOrigin, canonicalLeadOperationKey)` of a sealed fact, its decoded protocol opId (`#gql:` / `#trpc:` / ...) kept.
 * A rejected row admits iff ALL hold:
 *   1. its sealed probe is a live 2xx, or a live Post-Redirect-Get `302`/`303` mutation
 *      (`isLivePrgProbe`), and its own lattice class is an admit class (fail closed), or it lacks only a control beside a
 *      sealed effect (`selectionClassOf`). A claim that is no access-control question (`factScopeOf`) also stands on a
 *      probe answered without a 2xx once its handler was reached (`ProbeReachability`), and on an anonymous one: a
 *      pre-auth injection needs no session. An anonymous probe of an access-control question admits only where the
 *      claim is the anonymous serve itself and the capsule shows the same object denied to anonymous, a sealed
 *      readback shows that the credential-free write changed what a signed-in principal reads (`anonymousWriteEffectOf`),
 *      a sealed refusal shows that the object whose owner's mint it disclosed is kept back (`objectExposureOf`), it carried
 *      a credential nobody was handed where anonymous was refused the same object (`presentedCredentialCrossingOf`), the kernel refused
 *      an exported file only on what its source must answer, or what the probe presented took over an account or opened
 *      another user's data where a request without it was refused (`AnonCrossingProof`), or its capsule seals the open
 *      redirect of a cross-site round (`decodeKisCrossSiteRedirect`);
 *   2. no committed Tier 1 finding covers the operation (template-aware either way, opId-aware) for the question its class
 *      settles, or proved the very probe exchange under another oracle of the same contract. A kernel-confirmed capsule is
 *      one round of a proof, not a finding: alone it covers nothing;
 *   3. no row on the same (operation, persona, object: the path, plus the decoded arguments on a GraphQL / RPC endpoint)
 *      shows the target safe in the SAME oracle (`target_safe`), nor a provenance taint of an access-control claim or a
 *      write the kernel's Stage E wire-effect witness drops (e.g. the no-op decoy whose canary never persisted) in ANY
 *      oracle: a family premise refutation speaks for its family, a wire / custody fact for every family. A defect of the
 *      attempt itself (`attempt_defect`, `script_defect`) drops that attempt alone (`refutationOf`), and not even that
 *      one beside a sealed effect (`selectionClassOf`). A host setup gap (`tenancySetupGapOf`) never judged the claim: it
 *      refutes nothing. A write Stage E could not settle carries no lead itself (`leadHoldOf`), but holds back no other
 *      attempt and is no refutation (`wireVetoes`). A refutation with no admissible attempt beside it is a veto too, when
 *      it shows the target safe (`RowRefutation.alone`);
 *   4. on an access-control / tenancy capsule (`publicServeRefutes`), no sealed anonymous 2xx served substantive data
 *      (but for a probe whose object such a refusal shows is kept back) on the probe's EXACT request target (operation + concrete pathname, any row; never a template-erased sibling
 *      object): a public object never admits. A non-authz capsule (header contract, browser execution, OOB custody,
 *      protocol state, ...) is never vetoed by an anonymous 2xx;
 *   5. first admissible row per (operation, object selector, oracle) only (dedupe), a served or committed probe before one answered without
 *      a 2xx (`servedFirst`); every later same-oracle admissible row that probed a
 *      distinct `(operation, persona, object, REST arguments)` rides that lead as an alternate witness (`alternateWitnesses`),
 *      so a distinct target object is never dropped as a duplicate. So does a retry on the same object that ran in another
 *      state universe, or sealed an effect the attempts kept in its own universe lack (`addsWitness`).
 * Every admitted lead persists: no count cap exists here or in the post-loop review. A causal capsule's oracle identity
 * is its causal family (`kisOracleIdentityOf`): one family's refutation never speaks for another family the same
 * `causal_authz` capsule tag carries. The same holds for the sub-oracles of `protocol_state` and for the ways a script
 * came into a page (`ClaimOnOperation`), though all of the latter share one stored lead (`StoredLeadOnOperation`).
 * Never emits a finding, verdict, or receipt.
 */
import {
  mintVerificationLead,
  type LeadAdmitClass,
  type LeadRejectClass,
  type VerificationLead,
  type WitnessRef,
} from '../../../lead.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  canonicalLeadOperationKey,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { bindEvidence, operationRequirement } from '../../kernel/support/evidence-binding.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import { authDenialOf, foldOutcome } from '../../protocol/wire-outcome.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { decodeKisCrossSiteRedirect } from '../replay/kis-cross-site-redirect-codec.ts'
import { isActorlessKisFact } from '../replay/kis-capsule-arms.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  readRejectCode,
  type RejectCodeWitness,
} from './reject-lattice.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  isAnonymousKisFact,
  outcomeExchangeOf,
  pathAndQueryOf,
  objectExposureOf,
  publicServeRefutes,
  restWitnessArgsKeyOf,
  servesAnonymously,
  servesProbeAnonymously,
  servesWithoutCredential,
  type ProbedObject,
} from '../policy-corroboration/wire-facts.ts'
import { exactTargetOf, type ExactTarget } from '../policy-corroboration/exact-target.ts'
import {
  reachesClaim,
  wireReachabilityOf,
  type ProbeReachability,
} from '../policy-corroboration/probe-reachability.ts'
import {
  anonCrossingProofOf,
  bareRefusalIdOf,
  type AnonCrossingProof,
} from '../policy-corroboration/anon-crossing-proof.ts'
import { anonymousWriteEffectOf } from '../policy-corroboration/anonymous-write-effect.ts'
import { selectionClassOf } from './lead-admission-control-gap.ts'
import {
  claimOnOperationOf,
  isAccessControlCapsule,
  leadClaimOf,
  storedLeadOnOperationOf,
  type ClaimOnOperation,
  type LeadClaim,
  type StoredLeadOnOperation,
} from './lead-claim.ts'
import { isPromotableRejection } from './lead-promotable.ts'
import { addsWitness, objectAttemptOf, type ObjectAttempt } from './lead-object-attempts.ts'
import { isLivePrgProbe } from './lead-prg-probe.ts'
import { reviewedContractOf } from '../policy-corroboration/verdict-facts-shared.ts'
import { claimViewsOf } from '../replay/kis-sealed-claims-codec.ts'
import { vetoDisjointSelection } from './lead-admission-contracts.ts'
import { leadDecisionOf, type WireLeadDecision } from './lead-decisions.ts'
import { confirmationCovers, leadOrigin, provedOperationOf } from './confirmed-operation.ts'
import { tenancySetupGapOf } from './reject-codes/tenancy.ts'
import {
  isOwnerCanaryStillServed,
  leadHoldOf,
  refutationOf,
  type LeadHoldReach,
  type RefutationReach,
  type RowRefutation,
} from './lead-refutation.ts'
import {
  leadKeyReaderOf,
  objectSelectionOf,
  type ObjectSelection,
} from './sealed-object-selector.ts'
import { stageEReadingOf } from './stage-e-reading.ts'
import { isCrossPrincipalStoredExecution } from './stored-sink-outranked-writer.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** One decoded `kernel_input_snapshots` row (`id` = the persisted row identity, `verification_leads.kis_snapshot_id`). */
export interface SealedKisRow {
  readonly id: string
  readonly snapshot: KernelInputSnapshotV1
}
/** A canonical `(leadOrigin, canonicalLeadOperationKey)` operation identity. */
export interface LeadOperation {
  readonly origin: string
  readonly operationKey: string
}
/** A ledger entry: an operation a committed finding proved, covered for the question its `vulnClass` settles alone. */
export interface LedgerOperation extends LeadOperation {
  readonly vulnClass: string
}
/**
 * The run's Tier 1 confirmed operations, fed by the `FindingSink` after every committed confirm (`findings` rows persist
 * no protocol opId, so the sink reports the canonical opId-aware identity). Deduplicated: bounded by distinct
 * (operation, class) pairs. The class scopes the lead selectors and the post-loop review intake alike.
 */
export interface ConfirmedOperationLedger {
  /** `method`: the verb of the finding's receipt (`WS` for a conversation), as a resumed run reads it back. */
  observe(
    origin: string,
    method: string,
    path: string,
    opId: string | undefined,
    vulnClass: string,
  ): void
  operations(): readonly LedgerOperation[]
}
/** `prior`: what earlier sessions of a resumed run confirmed (`priorConfirmedOperationsOf`). */
export function createConfirmedOperationLedger(
  prior: readonly LedgerOperation[] = [],
): ConfirmedOperationLedger {
  const keyOf = (o: LedgerOperation): string =>
    JSON.stringify([o.origin, o.operationKey, o.vulnClass])
  const ops = new Map(prior.map(o => [keyOf(o), o]))
  return {
    observe(origin, method, path, opId, vulnClass) {
      const o = provedOperationOf({ origin, method, pathAndQuery: path }, opId, vulnClass)
      ops.set(keyOf(o), o)
    },
    operations: () => [...ops.values()],
  }
}
export interface WireLeadSelectionInput {
  readonly rows: readonly SealedKisRow[]
  readonly confirmed: readonly LedgerOperation[]
}
/** Why a rejected row did not become a lead (finite, secret-free). */
export type WireLeadDrop =
  | 'probe_operation_unbound'
  | 'probe_not_live_2xx'
  | 'probe_anonymous_on_access_control'
  | 'reject_class_not_admissible'
  /** The reject code is in no registry (a new or misspelled one): a drop like any unknown code, named apart. */
  | 'reject_code_unregistered'
  | 'operation_already_confirmed'
  | 'operation_kernel_refuted'
  | 'operation_anon_2xx'
  | 'duplicate_operation'
/**
 * One object of an operation the recorded wire refuted for one oracle (`vulnClass`: the class a lead of that oracle
 * carries). It says nothing about another object of the same route template.
 */
export interface WireVetoedOperation extends LeadOperation {
  readonly vulnClass: string
  readonly target: ExactTarget
}
export interface WireLeadSelection {
  readonly leads: readonly VerificationLead[]
  readonly drops: ReadonlyMap<WireLeadDrop, number>
  /** The codes behind `reject_code_unregistered`, by token. */
  readonly unregisteredRejectCodes: ReadonlyMap<string, number>
  /** Rejected capsules whose refutation, provenance taint or own Stage E gap holds a lead back (any family). */
  readonly refutingCapsules: number
  /**
   * Every object of an (operation, oracle) dropped as `operation_kernel_refuted` / `operation_anon_2xx`, or refuted by
   * a lone attempt that shows the target safe (`RowRefutation.alone`), that left no lead of its own:
   * the post-loop review never argues a source-only claim of that question there. A setup gap (a
   * Stage E one included, though it still drops the lead), an unserved probe or an inadmissible reject class is no veto.
   */
  readonly wireVetoes: readonly WireVetoedOperation[]
  /** One entry per rejected row, in the order decided. Absent when an unreadable capsule failed the selection closed. */
  readonly decisions?: readonly WireLeadDecision[]
}

/** Decoded protocol opId of a sealed fact (`''` REST); `null` when the binding layer cannot observe its operation. */
function factOpId(f: KisFact): string | null {
  const pathAndQuery = pathAndQueryOf(f)
  const recorded = {
    origin: f.origin,
    method: f.method,
    pathAndQuery,
    requestHeaders: f.requestHeaders ?? null,
    requestBody: f.requestBody,
  }
  if (!bindEvidence([operationRequirement(recorded, recorded)]).bound) return null
  const { opId } = decodeProtocolRequest({
    origin: f.origin,
    method: f.method,
    path: pathAndQuery,
    headers: f.requestHeaders,
    body: f.requestBody,
  })
  return protocolOpIdOf(opId)
}

/** `origin operationKey` of a sealed fact; the capsule's own opId stands in when the request body decodes none. */
function operationOf(f: KisFact, s: KernelInputSnapshotV1): string | null {
  const opId = factOpId(f)
  if (opId === null) return null
  return `${leadOrigin(f.origin)} ${canonicalLeadOperationKey(f.method, pathAndQueryOf(f), opId || s.opId)}`
}

/** The probe a kernel round confirmed on, its operation with the protocol opId kept (a finding's receipt has none). */
export interface ConfirmedProbe extends LeadOperation {
  readonly exchangeId: string
}

/**
 * The probe of a capsule one kernel evaluation confirmed: a single round, NOT a finding (`committedOperationsOf` decides
 * that). `null`: the evaluation confirmed nothing, or its probe names no operation.
 */
export function confirmedProbeOfCapsule(s: KernelInputSnapshotV1): ConfirmedProbe | null {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const op = s.outcome === 'confirmed' && probe ? operationOf(probe, s) : null
  if (op === null || !probe) return null
  const space = op.indexOf(' ')
  return {
    exchangeId: probe.exchangeId,
    origin: op.slice(0, space),
    operationKey: op.slice(space + 1),
  }
}

/**
 * One sealed anonymous serve. `withheld` is the decoded RPC object (`probedObjectOf` key) of the capsule's probe when
 * the serve provably never reached that probe's calls (`servesProbeAnonymously`); `null` when it did, or when no
 * narrower object than the path is named (fail closed: it vetoes every probe of its target).
 */
interface AnonServe {
  readonly target: string
  readonly exchangeId: string
  readonly withheld: string | null
}

/** The probe-bound part of a row's projection: its operation identity and the probe scalars the selector reads. */
interface BoundRowSummary {
  readonly op: string
  readonly leadClaim: LeadClaim
  /** What a rejection must share to speak about this attempt. */
  readonly claim: ClaimOnOperation
  /** The stored lead it belongs to: rows are deduplicated and vetoed under it. */
  readonly storedLead: StoredLeadOnOperation
  readonly origin: string
  /** The plain operation. What refutes, vetoes or confirms it speaks for every object selector on it. */
  readonly operationKey: LeadOperationKey
  /** Which parameter binds the probe's object: it tells apart the leads of one operation (`leadKeyReaderOf`). */
  readonly selection: ObjectSelection
  readonly probeExchangeId: string
  /** What tells this attempt from another one on the same object (`addsWitness`). */
  readonly attempt: ObjectAttempt
  /** How far the probe got (`committed_prg`: a live authenticated Post-Redirect-Get mutation, `isLivePrgProbe`). */
  readonly reached: ProbeReachability
  readonly probeIsAnon: boolean
  /** What shows that an anonymous probe crossed a boundary; `null` for a signed-in one too. */
  readonly anonCrossing: AnonCrossingProof | null
  /** The capsule seals the open redirect of a cross-site round: an anonymous probe redeemed a value the victim was issued. */
  readonly hasOpenRedirect: boolean
  readonly probeActorPersona: string | null
  /** The exact object the probe reached. */
  readonly target: ExactTarget
  /** The arguments of a REST probe (`restWitnessArgsKeyOf`): they tell witnesses apart, never what a refutation reaches. */
  readonly witnessArgsKey: string | null
  /** Every other sealed fact of the capsule on the probe's operation (the Judged pass truth table). */
  readonly sameOpExchangeIds: readonly string[]
  /** The refusal that shows the probed object is kept back (`ObjectExposure`), or `null`. */
  readonly refusalId: string | null
  /** The lattice class of the row's reject code under its own witness, or `control_gap` (`selectionClassOf`). */
  readonly cls: LeadRejectClass
  /** What this rejection refutes on its object: whose sibling attempts, and whether it vetoes alone. */
  readonly refutes: RowRefutation
  /** The claim is reviewed as an access-control question (`factScopeOf`). */
  readonly isAccessControl: boolean
  /** Which leads it holds back (`leadHoldOf`): its own alone, or those of every attempt it refutes. */
  readonly holdsLeads: LeadHoldReach
  /** The probe's exact request target (`exactTargetKey`). */
  readonly probeTarget: string
  /** Every sealed anonymous fact of the capsule served substantive data (`servesWithoutCredential`), by exact target. */
  readonly anonServedTargets: readonly AnonServe[]
  /** Anonymous exchanges whose serve never reached this probe's own calls (`servesProbeAnonymously`), or is its gated own. */
  readonly anonScopedOut: readonly string[]
  /** Whether an anonymous 2xx on the probe's exact target vetoes this capsule's claim (`publicServeRefutes`). */
  readonly publicServeRefutes: boolean
}

/**
 * The scalar projection of one decoded row: everything the selector reads, so the hydrated capsule (its `facts`) is
 * released right after `add`. `bound` is `null` when the probe is absent or its operation cannot be bound.
 */
interface WireLeadRowSummary {
  readonly id: string
  readonly outcome: KernelInputSnapshotV1['outcome']
  readonly oracle: string
  readonly reasonCode: string
  readonly missingFact: string | null
  readonly bound: BoundRowSummary | null
}

/** Asks which record format this is, not which claim, so it reads the raw stored tag (`tenancySetupGapOf`). */
const isTenancyCapsule = (s: KernelInputSnapshotV1): boolean =>
  s.causal === undefined && (s.oracle === 'tenancy_canary' || s.oracle === 'matrix_sweep')

/**
 * The row's reject code. The capsule seals the raw kernel code, which spells an input the host never supplied like a
 * refuted one, so a tenancy capsule's setup gap reads as its registered `inconclusive` host code. A causal capsule's
 * code names only the stage that failed; for a claim that is no access-control question its registered leaf reason
 * (`failedStage`) says what the sink showed.
 */
function rowCode(s: KernelInputSnapshotV1): string {
  const code = s.reasonCode ?? s.verdict.reasonCode ?? ''
  if (s.causal !== undefined && s.failedStage !== null && !isAccessControlCapsule(s))
    return isClassifiedRejectCode(s.failedStage) ? s.failedStage : code
  if (!isTenancyCapsule(s)) return code
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const gap = tenancySetupGapOf({
    rejectedBy: code,
    subReason: s.failedStage,
    mutationCanarySupplied: s.claims.mutationCanary !== undefined,
    afterReadSupplied: Boolean(s.claims.after),
    probeBodyBinary: probe?.responseBinary !== undefined,
    ownerCanaryStillServed: isOwnerCanaryStillServed(s),
  })
  return gap ?? code
}

/**
 * A complete bodyless `204` write: no response body or decoded JSON, no broker cut, and the capsule seals no
 * before/after readback (the app exposes no HTTP-readable state delta for Tier 1 to bind).
 */
function isBodyless204WriteNoReadback(s: KernelInputSnapshotV1, probe: KisFact): boolean {
  const body = probe.responseBody
  return (
    probe.status === 204 &&
    !isReplaySafeReadMethod(probe.method) &&
    !carriesBrokerCutMark(probe.responseHeaders) &&
    (body === undefined || body === null || body === '') &&
    probe.responseJson === undefined &&
    !s.claims.before &&
    !s.claims.after
  )
}

/** Every anonymous sealed fact on the row's operation: its probe, same-operation facts, or the capsule's anon arm. */
function anonFactsOf(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  sameOp: readonly KisFact[],
): readonly KisFact[] {
  const anonArm = s.facts.filter(f => s.claims.anonControls.includes(f.exchangeId))
  return [probe, ...sameOp, ...anonArm].filter(f => isAnonymousKisFact(s, f))
}

/** The wire refused the request on authentication: `401` / `403` or a login / SSO redirect (never a body's wording). */
const isWireRefused = (f: KisFact): boolean =>
  authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied'

/** An exact request target: the canonical operation, its dispatch query kept, plus the concrete probed pathname. */
const exactTargetKey = (op: string, path: string): string => JSON.stringify([op, path])

/** The probe of a capsule with every other sealed fact on its operation; `null` when no operation can be bound. */
export function probedOperationOf(s: KernelInputSnapshotV1): {
  readonly op: string
  readonly probe: KisFact
  readonly sameOp: readonly KisFact[]
} | null {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const op = probe ? operationOf(probe, s) : null
  // A probe whose sender is unrecorded is neither a live authenticated serve nor an anonymous one.
  if (!probe || !op || isActorlessKisFact(probe)) return null
  return { op, probe, sameOp: s.facts.filter(f => f !== probe && operationOf(f, s) === op) }
}

function boundSummaryOf(
  s: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[],
): BoundRowSummary | null {
  const probed = probedOperationOf(s)
  if (probed === null) return null
  const { op, probe, sameOp } = probed
  const leadClaim = leadClaimOf(s)
  const anon = anonFactsOf(s, probe, sameOp)
  const anonymousWriteEffect = anonymousWriteEffectOf(s, probe) !== null
  const exposure = objectExposureOf(s, probe)
  const refusalId = exposure.kind === 'withheld_elsewhere' ? exposure.refusalId : null
  const refusals = anon.filter(
    f => isWireRefused(f) && f.path === probe.path && operationOf(f, s) === op,
  )
  const witness: RejectCodeWitness = {
    kind: 'sealed_capsule',
    anonDeniedOnSameObject: refusals.length > 0,
    oracle: kisOracleIdentityOf(s),
    bodyless204WriteNoReadback: isBodyless204WriteNoReadback(s, probe),
    policyPremiseVerified: s.policyPremise?.hostVerified === true,
    anonymousWriteEffect,
    crossPrincipalStoredExecution: isCrossPrincipalStoredExecution(s),
  }
  const anonCrossing = anonCrossingProofOf(s, probe, {
    hasAnonymousWriteEffect: anonymousWriteEffect,
    isWithheldElsewhere: refusalId !== null,
    anonymousRefusals: refusals,
    secrets,
  })
  // The probe's own serve is no public one beside its bare request or an open redirect, nor is a new empty record that request was given.
  const bareId = bareRefusalIdOf(anonCrossing)
  const hasOpenRedirect = decodeKisCrossSiteRedirect(s).kind === 'recorded'
  const ownServe = bareId !== null || hasOpenRedirect ? [probe.exchangeId] : []
  const gatedServes = bareId === null ? ownServe : [...ownServe, bareId]
  const code = rowCode(s)
  const latticeCls = classifyKernelRejectCode(code, witness)
  const stageE = stageEReadingOf(s, code)
  const refutes = refutationOf(s, latticeCls, code, stageE)
  const isPromotable = isPromotableRejection(s, probe, refutes, code)
  const cls = isPromotable ? selectionClassOf(s, probe, latticeCls, code) : latticeCls
  const space = op.indexOf(' ')
  const target = exactTargetOf(s, probe)
  const scopedOut = [probe, ...sameOp]
    .filter(
      f => isAnonymousKisFact(s, f) && servesAnonymously(f) && !servesProbeAnonymously(s, f, probe),
    )
    .map(f => f.exchangeId)
  const withheld = target.object.kind === 'args' ? target.object.key : null
  return {
    ...{ op, leadClaim },
    claim: claimOnOperationOf(op, leadClaim),
    storedLead: storedLeadOnOperationOf(op, leadClaim),
    origin: op.slice(0, space),
    operationKey: op.slice(space + 1) as LeadOperationKey,
    selection: objectSelectionOf(s, probe),
    probeExchangeId: probe.exchangeId,
    attempt: objectAttemptOf(s, probe, cls),
    reached: isLivePrgProbe(s, probe, anon)
      ? { kind: 'committed_prg' }
      : wireReachabilityOf(probe, s),
    probeIsAnon: isAnonymousKisFact(s, probe),
    anonCrossing,
    hasOpenRedirect,
    probeActorPersona: probe.actorPersona ?? null,
    target,
    witnessArgsKey: restWitnessArgsKeyOf(s, probe),
    sameOpExchangeIds: sameOp.map(f => f.exchangeId),
    refusalId,
    cls,
    refutes,
    isAccessControl: isAccessControlCapsule(s),
    holdsLeads: leadHoldOf(s, refutes, stageE),
    probeTarget: exactTargetKey(op, probe.path),
    // Any sealed credential-free serve in the capsule marks its own exact target public, whichever operation it probed.
    anonServedTargets: s.facts.flatMap(f => {
      if (!servesWithoutCredential(s, f) || gatedServes.includes(f.exchangeId)) return []
      const fop = f === probe || sameOp.includes(f) ? op : operationOf(f, s)
      if (fop === null) return []
      const target = exactTargetKey(fop, f.path)
      const isScopedOut = scopedOut.includes(f.exchangeId)
      return [{ target, exchangeId: f.exchangeId, withheld: isScopedOut ? withheld : null }]
    }),
    anonScopedOut: [...scopedOut, ...gatedServes],
    // A decoy-gated disclosure lifts the probe's own serve alone: an open door in another capsule still vetoes it.
    publicServeRefutes:
      publicServeRefutes(s) &&
      (refusalId === null || anonCrossing?.kind === 'decoy_gated_disclosure'),
  }
}

const summaryOf = (row: SealedKisRow, secrets: readonly NamedSecret[]): WireLeadRowSummary => ({
  id: row.id,
  outcome: row.snapshot.outcome,
  oracle: kisOracleIdentityOf(row.snapshot),
  reasonCode: rowCode(row.snapshot),
  missingFact: row.snapshot.verdict.missingFact ?? null,
  bound: boundSummaryOf(row.snapshot, secrets),
})

/** `every`: a refutation of the whole path; `some`: of at least one object on it; `args`: of that RPC object only. */
type RefutedObject = ProbedObject | { readonly kind: 'every' } | { readonly kind: 'some' }

/**
 * The refutation scope of a row: its claim (`null`: every claim), operation, probing persona, concrete probed path and
 * object. A refutation (e.g. an entitled admin, or a canary absent from one object) speaks only for that persona on
 * that object, never for every other persona / object of the same route template or multiplexed endpoint.
 */
const refutationKey = (
  claim: ClaimOnOperation | null,
  b: BoundRowSummary,
  object: RefutedObject,
): string =>
  JSON.stringify([
    claim,
    b.op,
    b.probeActorPersona,
    b.target.path,
    object.kind,
    object.kind === 'args' ? object.key : null,
  ])

/** What a refuting row poisons: its own object, or every object of the path when it names no narrower one. */
const poisonedObjectsOf = ({ target: { object } }: BoundRowSummary): readonly RefutedObject[] => [
  { kind: 'some' },
  object.kind === 'args' ? object : { kind: 'every' },
]

/** Whether a refutation reaches the row; a row naming no narrower object than its path is reached by any on it. */
function isRefuted(refuted: ReadonlySet<string>, b: BoundRowSummary): boolean {
  const reaching: readonly RefutedObject[] =
    b.target.object.kind === 'args' ? [{ kind: 'every' }, b.target.object] : [{ kind: 'some' }]
  return [b.claim, null].some(claim =>
    reaching.some(object => refuted.has(refutationKey(claim, b, object))),
  )
}

/** The exchanges a lead rests on: its probe, the others on that operation, and the refusal that shows the object is kept back. */
const witnessExchangesOf = (b: BoundRowSummary): readonly string[] => [
  ...new Set([
    b.probeExchangeId,
    ...b.sameOpExchangeIds,
    ...[b.refusalId, bareRefusalIdOf(b.anonCrossing)].filter(id => id !== null),
  ]),
]

/** The probed object a row witnesses for its lead: operation, probing persona, concrete path, named object and REST arguments. */
const witnessObjectKey = ({ storedLead, target, ...b }: BoundRowSummary): string =>
  JSON.stringify([storedLead, b.probeActorPersona, target.path, target.object, b.witnessArgsKey])

/** One probe exchange read for one contract, whatever actors the oracle reads it for. */
const provedProbeKey = (oracle: string, b: BoundRowSummary): string =>
  JSON.stringify([b.op, b.probeExchangeId, reviewedContractOf(oracle)])

/** Whether a rejected row vetoes its question on its object with no admissible attempt beside it. */
type WireRowVetoEffect =
  | { readonly kind: 'refutes_alone'; readonly target: ExactTarget }
  | { readonly kind: 'none' }

/**
 * The veto of the row's own refutation, whether or not the row could carry a lead. It needs an answer that settles the
 * question: a served or committed one, or, for an access-control question alone, the target's own refusal of the
 * authenticated actor. A sink the probe never reached (`401`, `404`, `429`) or may have failed before
 * (`sink_reached_non_2xx`) was not exercised, and a throttled probe was never judged by the target at all: another
 * request on the object may still show the flaw.
 */
function wireRowVetoEffectOf(b: BoundRowSummary): WireRowVetoEffect {
  if (!b.refutes.alone || (b.probeIsAnon && b.isAccessControl)) return { kind: 'none' }
  switch (b.reached.kind) {
    case 'served_2xx':
    case 'committed_prg':
      return { kind: 'refutes_alone', target: b.target }
    case 'unreached':
      return b.isAccessControl && b.reached.reason !== 'throttled'
        ? { kind: 'refutes_alone', target: b.target }
        : { kind: 'none' }
    case 'attested_deletion':
    case 'sink_reached_non_2xx':
      return { kind: 'none' }
    default:
      return assertNever(b.reached, 'ProbeReachability')
  }
}

/** The keys a row poisons at the given reach (`[]` at `none`). */
function refutationKeysOf(b: BoundRowSummary, reach: RefutationReach): readonly string[] {
  switch (reach) {
    case 'none':
      return []
    case 'own_oracle':
      return poisonedObjectsOf(b).map(object => refutationKey(b.claim, b, object))
    case 'every_oracle':
      return poisonedObjectsOf(b).map(object => refutationKey(null, b, object))
    default:
      return assertNever(reach, 'RefutationReach')
  }
}

/**
 * The streaming form of the selector: `add` each decoded row in attempt order (the caller may release the hydrated
 * capsule right after), then `select` once. Retains only each row's scalar projection, never its `facts`.
 */
export interface WireLeadAccumulator {
  add(row: SealedKisRow): void
  select(confirmed: readonly LedgerOperation[]): WireLeadSelection
}

/** `secrets`: every value the run holds for its personas, which no anonymous probe may be credited with. */
export function createWireLeadAccumulator(secrets: readonly NamedSecret[]): WireLeadAccumulator {
  const rows: WireLeadRowSummary[] = []
  return {
    add: ({ id, snapshot: s }) =>
      void rows.push(...claimViewsOf(s).map(snapshot => summaryOf({ id, snapshot }, secrets))),
    select: confirmed => selectFromSummaries(rows, confirmed),
  }
}

/**
 * Attempt order, but every attempt answered without a 2xx comes last: it stands in for an object only when no served
 * attempt witnesses it, so a failed exchange never takes the place of the served one on the same object.
 */
const servedFirst = (rows: readonly WireLeadRowSummary[]): readonly WireLeadRowSummary[] => {
  const isUnserved = (r: WireLeadRowSummary) => r.bound?.reached.kind === 'sink_reached_non_2xx'
  return [...rows.filter(r => !isUnserved(r)), ...rows.filter(isUnserved)]
}

function selectFromSummaries(
  rows: readonly WireLeadRowSummary[],
  confirmed: readonly LedgerOperation[],
): WireLeadSelection {
  const drops = new Map<WireLeadDrop, number>()
  const decisions: WireLeadDecision[] = []
  const drop = (
    r: WireLeadRowSummary,
    dropReason: WireLeadDrop,
    unregisteredCode: string | null = null,
  ): void => {
    drops.set(dropReason, (drops.get(dropReason) ?? 0) + 1)
    decisions.push(leadDecisionOf(r, { disposition: 'dropped', dropReason, unregisteredCode }))
  }
  const unregisteredRejectCodes = new Map<string, number>()
  const dropInadmissible = (r: WireLeadRowSummary): void => {
    const reading = readRejectCode(r.reasonCode)
    if (reading.kind === 'registered') return drop(r, 'reject_class_not_admissible')
    drop(r, 'reject_code_unregistered', reading.token)
    const seen = unregisteredRejectCodes.get(reading.token) ?? 0
    unregisteredRejectCodes.set(reading.token, seen + 1)
  }
  const live = rows.flatMap(r => (r.bound ? [{ r, b: r.bound }] : []))
  const holding = live.filter(({ b }) => b.holdsLeads !== 'none')
  const refuted = new Set(holding.flatMap(({ b }) => refutationKeysOf(b, b.refutes.reach)))
  const anonPublic = new Map<string, AnonServe[]>()
  for (const serve of live.flatMap(({ b }) => b.anonServedTargets))
    anonPublic.set(serve.target, [...(anonPublic.get(serve.target) ?? []), serve])
  // An anonymous serve of the probe's exact target vetoes it unless it never reached the probe's own calls: scoped out
  // in the row's own capsule, or (any capsule) proven to withhold the very RPC object this probe names.
  const servedAnonTo = (b: BoundRowSummary): boolean =>
    (anonPublic.get(b.probeTarget) ?? []).some(
      serve =>
        !b.anonScopedOut.includes(serve.exchangeId) &&
        !(b.target.object.kind === 'args' && serve.withheld === b.target.object.key),
    )
  // A proof evaluates its probe under sibling oracles too (a cross-tenant one under the role oracle), and their rejected
  // capsules re-read an exchange a committed finding proved. Same exchange and contract: no second violation. The finding
  // must cover the confirmed capsule: one confirmed round of an unfinished proof proves nothing.
  const isCovered = (b: BoundRowSummary): boolean =>
    confirmed.some(c => confirmationCovers(c, b, b.leadClaim))
  const provedProbes = new Set(
    live
      .filter(({ r, b }) => r.outcome === 'confirmed' && isCovered(b))
      .map(({ r, b }) => provedProbeKey(r.oracle, b)),
  )
  const isProved = (r: WireLeadRowSummary, b: BoundRowSummary): boolean =>
    isCovered(b) || provedProbes.has(provedProbeKey(r.oracle, b))
  const leadKeyOf = leadKeyReaderOf(live.map(({ b }) => b))
  // One lead per (operation, object selector, oracle); further admissible rows on it that probed a distinct `(persona, object)` ride along
  // as alternate witnesses, as does a retry on a kept object that adds to it (`addsWitness`); any other is a `duplicate_operation`.
  const picks: {
    r: WireLeadRowSummary
    b: BoundRowSummary
    operationKey: LeadOperationKey
    cls: LeadAdmitClass
    alternates: WitnessRef[]
  }[] = []
  const byLead = new Map<string, (typeof picks)[number]>()
  const objects = new Map<string, readonly ObjectAttempt[]>()
  const vetoed = new Map<string, readonly [StoredLeadOnOperation, WireVetoedOperation]>()
  for (const r of servedFirst(rows)) {
    if (r.outcome !== 'rejected') continue
    const b = r.bound
    if (!b) {
      drop(r, 'probe_operation_unbound')
      continue
    }
    const { cls, storedLead } = b
    const operationKey = leadKeyOf(b)
    const lead = JSON.stringify([storedLead, operationKey])
    const pick = byLead.get(lead)
    const object = JSON.stringify([operationKey, witnessObjectKey(b)])
    const kept = objects.get(object) ?? []
    const recordVeto = (target: ExactTarget): void =>
      void vetoed.set(JSON.stringify([storedLead, target]), [
        storedLead,
        { origin: b.origin, operationKey: b.operationKey, vulnClass: r.oracle, target },
      ])
    const veto = (reason: 'operation_kernel_refuted' | 'operation_anon_2xx'): void => {
      drop(r, reason)
      // An attempt answered without a 2xx never vetoes: another request on the object may still reach the sink.
      if (b.reached.kind !== 'sink_reached_non_2xx' && b.reached.kind !== 'attested_deletion')
        recordVeto(b.target)
    }
    // Recorded apart from the admission below: whether the probe was served only decides if the row can carry a lead.
    const effect = wireRowVetoEffectOf(b)
    if (effect.kind === 'refutes_alone' && !isProved(r, b)) recordVeto(effect.target)
    if (!reachesClaim(b.reached, b.isAccessControl)) drop(r, 'probe_not_live_2xx')
    else if (b.probeIsAnon && b.isAccessControl && b.anonCrossing === null && !b.hasOpenRedirect)
      drop(r, 'probe_anonymous_on_access_control')
    else if (isHardDropRejectClass(cls)) dropInadmissible(r)
    else if (isProved(r, b)) drop(r, 'operation_already_confirmed')
    else if (isRefuted(refuted, b)) veto('operation_kernel_refuted')
    else if (b.publicServeRefutes && servedAnonTo(b)) veto('operation_anon_2xx')
    // A Stage E gap of its own: no lead rests on this attempt, but the wire refuted nothing, so it is no veto.
    else if (b.holdsLeads === 'self_only') drop(r, 'operation_kernel_refuted')
    else if (pick !== undefined && !addsWitness(kept, b.attempt)) drop(r, 'duplicate_operation')
    else if (pick !== undefined) {
      objects.set(object, [...kept, b.attempt])
      pick.alternates.push({
        kind: 'sealed',
        kisSnapshotId: r.id,
        admitClass: cls,
        rejectCode: r.reasonCode,
        missingFact: r.missingFact,
      })
      decisions.push(leadDecisionOf(r, { disposition: 'alternate' }))
    } else {
      objects.set(object, [...kept, b.attempt])
      const fresh = { r, b, operationKey, cls, alternates: [] }
      byLead.set(lead, fresh)
      picks.push(fresh)
      decisions.push(leadDecisionOf(r, { disposition: 'kept' }))
    }
  }
  const leads = picks.map(({ r, b, operationKey, cls, alternates }) =>
    mintVerificationLead({
      admitClass: cls,
      origin: b.origin,
      operationKey,
      family: r.oracle,
      oracle: r.oracle,
      reasonCode: r.reasonCode,
      probeExchangeId: b.probeExchangeId,
      witnesses: [{ kind: 'wire_probe_2xx', exchangeIds: witnessExchangesOf(b) }],
      kisSnapshotId: r.id,
      alternateWitnesses: alternates,
      missingFact: r.missingFact,
    }),
  )
  // An admitted attempt on another object or persona keeps the lead open: only a name with no lead left is vetoed.
  const open = new Set(picks.map(p => p.b.storedLead))
  const wireVetoes = [...vetoed.values()].flatMap(([lead, v]) => (open.has(lead) ? [] : [v]))
  return vetoDisjointSelection({
    ...{ leads, drops, unregisteredRejectCodes, wireVetoes, decisions },
    refutingCapsules: holding.length,
  })
}

/**
 * The selector over capsules alone, for a run that holds no persona secret: one open lead per (operation, object selector,
 * oracle) (every admitted lead, uncapped).
 */
export function selectWireLeads(input: WireLeadSelectionInput): WireLeadSelection {
  const acc = createWireLeadAccumulator([])
  for (const row of input.rows) acc.add(row)
  return acc.select(input.confirmed)
}
