import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { id } from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { leadsRpc } from './server/app/rpc/leads.ts'
import { triageRpc } from './server/app/rpc/triage.ts'
import {
  operatorSeverityOverrides,
  operatorTriageStatuses,
  patchProposalReviewStatuses,
} from './server/app/rpc/triage-vocabulary.ts'

export type {
  OperatorSeverityOverride,
  OperatorTriage,
  OperatorTriageStatus,
  PatchProposalReviewStatus,
  TriagedFinding,
} from './server/app/rpc/triage-vocabulary.ts'

const findingOrProposalId = z.string().trim().min(1).max(200)

export const triageFindingAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    findingId: findingOrProposalId,
    status: z.enum(operatorTriageStatuses).exactOptional(),
    severityOverride: z.enum(operatorSeverityOverrides).nullable().exactOptional(),
    notes: z.string().max(4000).exactOptional(),
  }))
  .handler(({ data }) => triageRpc.triageFinding(actionContext(), data))

export const reviewPatchProposalAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    proposalId: findingOrProposalId,
    status: z.enum(patchProposalReviewStatuses),
    reviewNotes: z.string().max(4000).exactOptional(),
  }))
  .handler(({ data }) => triageRpc.reviewPatchProposal(actionContext(), data))

const leadText = z.string().trim().min(1).max(400)

/** A run's reviewed Tier 2 / Tier 3 rows; unreviewed internal investigation leads ship only on `includeInternal`. */
export const listVerificationLeadsAction = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    includeInternal: z.boolean().exactOptional(),
    includeSuperseded: z.boolean().exactOptional(),
    includeWriteUps: z.boolean().exactOptional(),
  }))
  .handler(({ data }) => leadsRpc.listVerificationLeads(actionContext(), data))

/** Dismiss an unverified lead (stored lead by `leadId`, or legacy finding-backed lead by `findingId`). */
export const dismissLeadAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    findingId: findingOrProposalId.exactOptional(),
    leadId: findingOrProposalId.exactOptional(),
    notes: z.string().max(4000).exactOptional(),
  }).refine(d => Boolean(d.findingId || d.leadId), { message: 'leadId or findingId is required' }))
  .handler(({ data }) => leadsRpc.dismissLead(actionContext(), data))

/** Dismiss one reviewed Tier 3 Source-Evidenced row (`source_evidenced_findings`; never a machine verdict). */
export const dismissSourceEvidencedFindingAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    sourceFindingId: findingOrProposalId,
    notes: z.string().max(4000).exactOptional(),
  }))
  .handler(({ data }) => leadsRpc.dismissSourceEvidencedFinding(actionContext(), data))

/** Ask the coordinator to re-verify an unverified lead (host-composed `inject_hint`). */
export const reverifyLeadAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    leadId: findingOrProposalId.exactOptional(),
    title: leadText,
    origin: z.string().url().max(2000).exactOptional(),
    missingFact: leadText.exactOptional(),
    rejectCode: leadText.exactOptional(),
    note: z.string().max(1000).exactOptional(),
  }))
  .handler(({ data }) => leadsRpc.reverifyLead(actionContext(), data))
