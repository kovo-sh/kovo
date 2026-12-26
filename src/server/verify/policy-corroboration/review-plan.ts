/** What the intake decided for every lead and board post of one review pass, as the run timeline records it. */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  PlannedLead,
  ReviewPacket,
  ReviewPlan,
} from '../../observability/post-loop-review.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { AbsorbedPost, BoardLeadPost, ReviewIntake } from './unified-intake.ts'

/** A case that got a brief, and the intake entry it came from. */
interface PlannedCase extends ReviewPacket {
  readonly entry: ReviewIntake
  readonly brief: { readonly system: string; readonly caseFile: string }
}

type LeadFacts = Omit<PlannedLead, 'decision'>
type Decision = PlannedLead['decision']

const storedLeadFacts = (lead: StoredVerificationLead): LeadFacts => ({
  ...{ leadId: lead.id, source: 'stored_lead', origin: lead.origin, vulnClass: lead.vulnClass },
  operation: `${lead.method.toUpperCase()} ${lead.pathTemplate}`,
})
const boardPostFacts = (post: BoardLeadPost): LeadFacts => ({
  ...{ leadId: post.id, source: 'board_post', origin: post.origin, vulnClass: post.oracle },
  operation: post.route,
})

const skipped = (reason: string, detail: string | null = null): Decision => ({
  ...{ kind: 'skipped', reason, detail },
})

const absorbedDecision = ({ cover }: AbsorbedPost, into: string): Decision =>
  cover === 'same_question' ? { kind: 'merged', into } : skipped(cover)

export function reviewPlanOf(
  pass: {
    readonly leads: readonly StoredVerificationLead[]
    readonly source: { readonly boardLeads: readonly BoardLeadPost[] }
  },
  intake: readonly ReviewIntake[],
  cases: readonly PlannedCase[],
): ReviewPlan {
  const facts = new Map<string, LeadFacts>([
    ...pass.source.boardLeads.map(post => [post.id, boardPostFacts(post)] as const),
    ...pass.leads.map(lead => [lead.id, storedLeadFacts(lead)] as const),
  ])
  const packets = new Map(cases.map(({ entry, packetSha256 }) => [entry, packetSha256]))
  const rowOf = (leadId: string, decision: Decision): PlannedLead => {
    const known = facts.get(leadId)
    if (known === undefined) throw new Error('The intake decided a lead the pass does not hold.')
    return { ...known, decision }
  }
  const argued = (entry: ReviewIntake, review: 'sealed_effect' | 'source_only'): Decision => {
    const packetSha256 = packets.get(entry)
    return packetSha256 === undefined
      ? skipped('snapshot_unresolved', 'The recorded case holds no probe exchange.')
      : { kind: 'reviewed', review, packetSha256 }
  }
  const absorbedRows = (posts: readonly AbsorbedPost[], into: string): PlannedLead[] =>
    posts.map(post => rowOf(post.sourceLeadRef, absorbedDecision(post, into)))
  const leads = intake.flatMap((entry): PlannedLead[] => {
    switch (entry.kind) {
      case 'review':
        return [rowOf(entry.lead.id, argued(entry, 'sealed_effect'))]
      case 'source_review': {
        const { sourceLeadRef } = entry.case.subject
        return [
          rowOf(sourceLeadRef, argued(entry, 'source_only')),
          ...absorbedRows(entry.absorbed, sourceLeadRef),
        ]
      }
      case 'refused':
        return [rowOf(entry.lead.id, skipped(entry.refusal.reason, entry.refusal.detail))]
      case 'excluded':
        return [
          rowOf(entry.sourceLeadRef, skipped(entry.reason)),
          ...absorbedRows(entry.absorbed, entry.sourceLeadRef),
        ]
      case 'snapshot_unresolved':
        return [rowOf(entry.lead.id, skipped('snapshot_unresolved'))]
      default:
        return assertNever(entry, 'ReviewIntake')
    }
  })
  return {
    leads,
    cases: cases.map(({ packetSha256, leadId, brief: { system, caseFile } }) => ({
      ...{ packetSha256, leadId, system, caseFile },
    })),
  }
}
