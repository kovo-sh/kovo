/** Test inputs of the post-loop review: a lead's read-back witness, and a close's recorded evidence. */
import { ownWitnessRefOf, type StoredLeadWitnesses, type StoredWitnessRef } from '../../src/lead.ts'
import { createSeamTrace } from '../../src/server/core/ports/run-graph.ts'
import {
  readRunEvidence,
  type RunEvidence,
  type RunEvidenceStore,
} from '../../src/server/orchestration/run-evidence.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import { createConfirmedOperationLedger } from '../../src/server/verify/leads/lead-admission.ts'
import {
  settleWitnessEffect,
  type WitnessSettlement,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  LeadWitness,
  LeadWitnesses,
} from '../../src/server/verify/policy-corroboration/unified-intake.ts'

/** `snapshot` as the witness `kisSnapshotId` of `lead`, under the lead's own provenance. */
export const leadWitness = (
  lead: StoredLeadWitnesses,
  snapshot: LeadWitness['snapshot'],
  kisSnapshotId: string | null = lead.kisSnapshotId,
): LeadWitness => ({ ref: ownWitnessRefOf({ ...lead, kisSnapshotId }), snapshot })

/** The production evidence of a run that confirmed nothing. */
export const evidenceOf = (
  {
    storage,
    trace = createSeamTrace(),
  }: Partial<Parameters<typeof readRunEvidence>[0]> &
    Pick<Parameters<typeof readRunEvidence>[0], 'storage'>,
  runId: string,
): RunEvidence => readRunEvidence({ storage, trace }, runId, createConfirmedOperationLedger())

/**
 * A stored lead's own witness, read back and settled under the run's evidence. A test may hand a store holding only the
 * reads its rows need.
 */
export function reviewedWitness(
  storage: unknown,
  runId: string,
  lead: Partial<StoredVerificationLead>,
  personas: Parameters<RunEvidence['snapshotOf']>[2] = new Map(),
): WitnessSettlement & Pick<LeadWitness, 'snapshot'> {
  const evidence = evidenceOf({ storage: storage as RunEvidenceStore }, runId)
  const stored = {
    ...{ admitClass: null, rejectCode: null, kisSnapshotId: null, operationKey: '' },
    ...{ exchangeIds: [], evidence: {} },
    ...lead,
  } as unknown as StoredVerificationLead
  const snapshot = evidence.snapshotOf(stored, ownWitnessRefOf(stored), personas)
  if (snapshot === null) throw new Error('the lead witness cannot be read back')
  const effects = { runId, port: { kind: 'wire_only' as const } }
  const settled = settleWitnessEffect(snapshot, effects, evidence.authority)
  evidence.release()
  return { snapshot, ...settled }
}

/** The witness set `witnessesOf` reads back: the lead's own first, `unreadable` naming the alternates that were lost. */
export function leadWitnessesOf(
  readable: readonly LeadWitness[],
  unreadable: readonly StoredWitnessRef[] = [],
): LeadWitnesses {
  const [own, ...alternates] = readable
  if (own === undefined) return { kind: 'unreadable' }
  const [lost, ...others] = unreadable
  const witnesses = [own, ...alternates] as const
  return lost === undefined
    ? { kind: 'complete', witnesses }
    : { kind: 'partial', witnesses, unreadable: [lost, ...others] }
}
