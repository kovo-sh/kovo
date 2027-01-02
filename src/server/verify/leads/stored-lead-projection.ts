/** The stored form of a wire lead, for a caller that reviews leads without a run store. */
import type { VerificationLead } from '../../../lead.ts'
import { splitLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'

/** The production `verification_leads` projection the Judged pass reads. */
export function storedLeadOf(runId: string, lead: VerificationLead): StoredVerificationLead {
  const { method, path } = splitLeadOperationKey(lead.operationKey)
  return {
    id: lead.leadId,
    runId,
    origin: lead.origin,
    method: method || '*',
    pathTemplate: path,
    operationKey: lead.operationKey,
    vulnClass: lead.family,
    oracle: lead.oracle,
    rejectCode: lead.reasonCode,
    admitClass: lead.admitClass,
    missingFact: lead.missingFact,
    witnessKind: lead.witnesses.map(w => w.kind).join(','),
    kisSnapshotId: lead.kisSnapshotId,
    exchangeIds: [
      ...new Set([lead.probeExchangeId, ...lead.witnesses.flatMap(w => w.exchangeIds)]),
    ],
    evidence: { leadId: lead.leadId },
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
  }
}
