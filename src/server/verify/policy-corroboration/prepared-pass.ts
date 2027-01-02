/**
 * What one review pass argues, prepared before any conversation opens (`attorney-runner.ts`): every witness read back, the
 * `$0` decisions of the intake, and one blinded brief per sealed effect. Pure over its ports. A first review started while
 * the scan still runs (`first-review.ts`) is prepared here too, so both see a case the same way.
 */
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { alternateWitnessRefsOf, ownWitnessRefOf, type StoredWitnessRef } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ReviewPacket } from '../../observability/post-loop-review.ts'
import { claimViewOf } from '../replay/kis-sealed-claims-codec.ts'
import { drained } from '../../core/async/sliced-steps.ts'
import { ContractViolationError } from '../../core/contracts/index.ts'
import { withoutAcquitted } from './acquittal-cache.ts'
import { withoutConvicted, type DecideWithout } from './conviction-cache.ts'
import type { LeadJudgedOutcome } from './attorney-outcomes.ts'
import type { AttorneyBrief, BriefedCase, Tier2JudgedPass } from './attorney-runner.ts'
import { defenseAttorneySystemPromptOf, projectDefenseCaseFile } from './case-file.ts'
import { shuffled, type HostDraw } from './host-draw.ts'
import { writtenRecordOwnerOf } from './own-record-defect.ts'
import { priorExchangeBodiesOf } from './prior-exchange-bodies.ts'
import { packetOf, sha256Of } from './review-packet.ts'
import { VERDICT_CONFIDENCES, type ConfidenceOrder } from './reviewer-reply.ts'
import { spanClaimProbeOf } from './span-claim-check.ts'
import { submitVerdictTool, type VerdictOffer } from './submit-verdict.ts'
import type { ThinWireSettlement } from './thin-wire-effect.ts'
import {
  exclusionDetailOf,
  selectUnifiedReviewCandidates,
  type LeadWitness,
  type LeadWitnesses,
  type ReviewIntake,
  type SealedEffectCase,
  type SourceReviewFactsOfRun,
  type UnifiedIntakeInput,
} from './unified-intake.ts'
import { thinWireGapOf, type AbstainAssessment } from './verdict.ts'

/** What preparing a pass reads. */
export type IntakePass = Pick<
  Tier2JudgedPass,
  | 'repo'
  | 'leads'
  | 'snapshotOf'
  | 'observedDenialsOf'
  | 'settledChoices'
  | 'effects'
  | 'authority'
  | 'secrets'
> & { readonly source: SourceReviewFactsOfRun }

export const operationOf = (
  lead: Pick<StoredVerificationLead, 'method' | 'pathTemplate'>,
): string => `${lead.method.toUpperCase()} ${lead.pathTemplate}`

const confidenceOrderOf = (draw: HostDraw): ConfidenceOrder => {
  const [a, b, c, d] = shuffled(VERDICT_CONFIDENCES, draw)
  return [a!, b!, c!, d!]
}

/** Every witness of a lead, read back; malformed evidence names no witness set that can be trusted. */
export function witnessesOf(
  { snapshotOf }: Pick<Tier2JudgedPass, 'snapshotOf'>,
  lead: StoredVerificationLead,
): LeadWitnesses {
  const read = (ref: StoredWitnessRef): LeadWitness | null => {
    const snapshot = snapshotOf(lead, ref)
    return snapshot === null ? null : { ref, snapshot: claimViewOf(snapshot, lead.oracle) }
  }
  const ownRef = ownWitnessRefOf(lead)
  const own = ownRef === null ? null : read(ownRef)
  const refs = alternateWitnessRefsOf(lead)
  if (own === null || refs === null) return { kind: 'unreadable' }
  const alternates = refs.map(ref => ({ ref, witness: read(ref) }))
  const witnesses = [own, ...alternates.flatMap(({ witness }) => witness ?? [])] as const
  const [lost, ...others] = alternates.flatMap(({ ref, witness }) =>
    witness === null ? [ref] : [],
  )
  return lost === undefined
    ? { kind: 'complete', witnesses }
    : { kind: 'partial', witnesses, unreadable: [lost, ...others] }
}

/** `read` without the witnesses that sealed one of `probeExchangeIds`; `null`: no other can be argued. */
function withoutProbes(
  read: LeadWitnesses,
  probeExchangeIds: ReadonlySet<string>,
): LeadWitnesses | null {
  if (read.kind !== 'complete') return null
  const [first, ...others] = read.witnesses.filter(
    ({ snapshot }) => !probeExchangeIds.has(snapshot.claims.probe),
  )
  return first === undefined ? null : { kind: 'complete', witnesses: [first, ...others] }
}

/** The brief of one sealed case: a function of the case and the draw alone, so nothing withheld can reach it. */
export function briefOfCase(
  { doc, effect, premise }: SealedEffectCase,
  call: {
    readonly leadId: string
    readonly confidenceOrder: ConfidenceOrder
  },
): AttorneyBrief {
  const { omittedExchanges, omittedCatalogSha256 } = doc
  const offer: VerdictOffer = {
    confidenceOrder: call.confidenceOrder,
    writtenRecordOwner: writtenRecordOwnerOf(doc.preWriteOwner, effect),
    ...premise,
  }
  return {
    leadId: call.leadId,
    system: defenseAttorneySystemPromptOf(),
    caseFile: projectDefenseCaseFile(doc),
    priorBodies: priorExchangeBodiesOf(doc),
    verdictTool: submitVerdictTool(offer),
    ...{ omittedExchanges, omittedCatalogSha256 },
    ...offer,
  }
}

export interface PreparedPass {
  readonly intake: readonly ReviewIntake[]
  /** Settled at `$0`, no conversation. */
  readonly decided: readonly LeadJudgedOutcome[]
  /** In intake order. */
  readonly briefed: readonly BriefedCase[]
  /** The level order of each case's second review, should it earn one (index-aligned with `briefed`). */
  readonly reopenOrders: readonly ConfidenceOrder[]
  readonly witnessesSettled: number
}

/** The `$0` abstain of a vetoed lead (no brief exists, so the packet hash covers the refusal itself). */
function refusedOutcome(
  lead: StoredVerificationLead,
  refusal: Extract<ThinWireSettlement, { readonly kind: 'refused' }>,
): LeadJudgedOutcome {
  const { reason, detail } = thinWireGapOf(refusal)
  const assessment: AbstainAssessment = {
    tier: 'abstain',
    ciExitPolicy: 0,
    operation: operationOf(lead),
    reason,
    detail,
    packetSha256: sha256Of([lead.id, reason, detail]),
  }
  return {
    kind: 'abstain',
    abstention: {
      ...{ lead, assessment, reply: null, acquittalKey: null },
      ...{ observedDenialCount: null, omittedExchangeCount: null, retrievedExchangeIds: null },
    },
  }
}

/** A case over recorded exchanges whose capsule holds no probe exchange: nothing a reviewer or its check could read. */
const PROBE_UNRESOLVED: LeadJudgedOutcome = { kind: 'suspected', reason: 'snapshot_unresolved' }

type BuiltPacket =
  | { readonly kind: 'built'; readonly brief: AttorneyBrief; readonly named: ReviewPacket }
  | { readonly kind: 'faulted'; readonly error: unknown }

function packetFor(
  { lead, case: sealedCase }: Extract<ReviewIntake, { readonly kind: 'review' }>,
  draw: HostDraw,
): BuiltPacket {
  try {
    const brief = briefOfCase(sealedCase, {
      leadId: lead.id,
      confidenceOrder: confidenceOrderOf(draw),
    })
    return { kind: 'built', brief, named: packetOf(brief) }
  } catch (error) {
    return { kind: 'faulted', error }
  }
}

/** How a lead whose own preparation threw leaves the pass. */
export type LeadFaultOutcome = (leadId: string, error: unknown) => LeadJudgedOutcome

/** The caller prepares one lead at a time, and isolates its fault itself. */
const rethrown: LeadFaultOutcome = (_leadId, error) => {
  throw error
}

/** {@link prepareInSteps}, all at once. */
export const prepare = (pass: IntakePass, draw: HostDraw): PreparedPass =>
  drained(prepareInSteps(pass, draw))

/**
 * Build every brief BEFORE any call (one draw sequence: a seeded replay is exact), one lead or one brief per step. A lead
 * that throws is decided by `faultedAs`, and the others go on; a broken runtime contract always ends the pass.
 */
export function* prepareInSteps(
  pass: IntakePass,
  draw: HostDraw,
  faultedAs: LeadFaultOutcome = rethrown,
): Generator<void, PreparedPass> {
  const { secrets, settledChoices, source } = pass
  let witnessesSettled = pass.leads.reduce(
    (n, lead) => n + (settledChoices.get(lead)?.witnessesRead ?? 0),
    0,
  )
  const decide = (
    leads: IntakePass['leads'],
    boardLeads: IntakePass['source']['boardLeads'],
  ): readonly ReviewIntake[] => {
    const input: UnifiedIntakeInput = {
      leads,
      witnessesOf: lead => {
        const witnesses = witnessesOf(pass, lead)
        witnessesSettled += witnesses.kind === 'unreadable' ? 0 : witnesses.witnesses.length
        return witnesses
      },
      observedDenialsOf: pass.observedDenialsOf,
      effects: pass.effects,
      authority: pass.authority,
      secrets,
      source: { ...source, boardLeads },
      settledChoices,
    }
    const decideWithout: DecideWithout = (lead, probeExchangeIds) => {
      const witnesses = withoutProbes(witnessesOf(pass, lead), probeExchangeIds)
      if (witnesses === null) return null
      const alone = { ...input, leads: [lead], witnessesOf: () => witnesses }
      // The close settled its choice over every witness.
      const [decision] = selectUnifiedReviewCandidates(
        { ...alone, settledChoices: new Map() },
        draw,
      )
      return decision ?? null
    }
    const { intakeHeadSha } = pass.repo
    const candidates = selectUnifiedReviewCandidates(input, draw)
    const open = withoutAcquitted(candidates, intakeHeadSha, source)
    return withoutConvicted(open, intakeHeadSha, source, decideWithout)
  }
  const intake: ReviewIntake[] = []
  const decided: LeadJudgedOutcome[] = []
  const fault = (leadId: string, error: unknown): void => {
    if (error instanceof ContractViolationError) throw error
    decided.push(faultedAs(leadId, error))
  }
  for (const lead of pass.leads) {
    try {
      for (const entry of decide([lead], [])) intake.push(entry)
    } catch (error) {
      fault(lead.id, error)
    }
    yield
  }
  for (const entry of decide([], source.boardLeads)) intake.push(entry)
  /** Argued, but its brief could not be built: its outcome says so, and no plan calls it reviewable. */
  const unbriefed = new Set<ReviewIntake>()
  const briefed: BriefedCase[] = []
  for (const entry of intake) {
    switch (entry.kind) {
      case 'snapshot_unresolved':
        decided.push({ kind: 'suspected', reason: 'snapshot_unresolved' })
        break
      case 'refused':
        decided.push(refusedOutcome(entry.lead, entry.refusal))
        break
      case 'excluded':
        decided.push({
          ...{ kind: 'source_excluded', reason: entry.reason, detail: exclusionDetailOf(entry) },
        })
        break
      case 'review': {
        const { lead, route, case: sealedCase, question, shownDenials, shownIdentityKeys } = entry
        const probe = spanClaimProbeOf(sealedCase.doc)
        if (probe === null) {
          decided.push(PROBE_UNRESOLVED)
          break
        }
        const packet = packetFor(entry, draw)
        if (packet.kind === 'faulted') {
          fault(lead.id, packet.error)
          unbriefed.add(entry)
          break
        }
        const { brief } = packet
        briefed.push({
          ...packet.named,
          entry,
          lead,
          route,
          question,
          shownDenials,
          shownIdentityKeys,
          shown: {
            denials: sealedCase.doc.observedDenials.length,
            identityReads: sealedCase.doc.actorIdentity.length,
            ownerReads: sealedCase.doc.ownerIdentity.length,
            suspectedGrants: sealedCase.doc.suspectedGrants.length,
            omittedExchanges: brief.omittedExchanges.length,
          },
          brief,
          probe,
          effect: sealedCase.effect,
          bearing: sealedCase.bearing,
        })
        yield
        break
      }
      default:
        return assertNever(entry, 'ReviewIntake')
    }
  }
  // Drawn after every first brief, so a second review never moves the draw of a first one.
  const reopenOrders = briefed.map(() => confidenceOrderOf(draw))
  const planned = intake.filter(entry => !unbriefed.has(entry))
  return { intake: planned, decided, briefed, reopenOrders, witnessesSettled }
}
