/**
 * Tier 2 pre-close lead settlement, identical for BOTH turn sources.
 *
 *   during the run's `FindingSink` reports every committed Tier 1 confirmation into the session's
 *          `ConfirmedOperationLedger` (`run-session.ts`), and the streaming review saves the leads admitted so far
 *          (`reconcileOpenLeads`), which the close reconciles again.
 *   close  `settleRunSessionLeads` (called by `closeRunSession` after every worker settled and BEFORE the run status /
 *          report is written) takes what the run's recorded evidence selects (`run-evidence.ts`: the pure wire selector
 *          `verify/leads/lead-admission.ts` over the sealed capsules, uncapped) and reconciles the finding-free `verification_leads`
 *          store with the selection (`reconcileRunLeads`): a lead newer evidence refuted is retracted, and the
 *          reconciled rows are what the post-loop review argues.
 * One secret-free `v9.lead.settled` event closes the funnel (`evaluated -> admitted -> persisted` + drop reasons), so
 * "rejected attempts but zero `verification_leads` rows" is attributable from the run DB alone. A lead never becomes a
 * finding, never changes confirmed counts / exit codes, and nothing here is model-visible.
 */
import { WITNESS_REFS_EVIDENCE_KEY, witnessRefsOf, type VerificationLead } from '../../lead.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import {
  UNRECORDED_SETTLEMENT,
  type LeadSettlementTimeline,
} from '../observability/post-loop-timeline.ts'
import type { Run } from '../store.ts'
import type {
  ReconciledRunLeads,
  StoredVerificationLead,
  VerificationLeadInput,
} from '../storage/repos/verification-leads.ts'
import { leadOrigin, provedOperationOf } from '../verify/leads/confirmed-operation.ts'
import { committedOperationsOf } from '../verify/leads/committed-confirmations.ts'
import { confirmedProbeOfCapsule, type LedgerOperation } from '../verify/leads/lead-admission.ts'
import { readKernelInputSnapshot } from '../verify/replay/kernel-input-snapshot.ts'
import { isScriptLeadName } from '../verify/leads/lead-claim.ts'
import { claimHeldBy } from '../verify/replay/kis-oracle-claim.ts'
import type { RunEvidence } from './run-evidence.ts'

/** Durable run event; a closed store is surfaced on the `seam.lead.event_dropped` trace counter, never swallowed. */
function writeLeadEvent(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  runId: string,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  try {
    graph.storage.event(runId, kind, message, detail)
  } catch {
    graph.trace.count('seam.lead.event_dropped')
  }
}

const leadExchangeIds = (lead: VerificationLead): string[] => [
  ...new Set([lead.probeExchangeId, ...lead.witnesses.flatMap(w => w.exchangeIds)]),
]

/** The ONE lead -> `verification_leads` row mapping. */
function leadRowInput(runId: string, lead: VerificationLead): VerificationLeadInput {
  const { method, path } = splitLeadOperationKey(lead.operationKey)
  return {
    runId,
    origin: lead.origin,
    operationKey: lead.operationKey,
    vulnClass: lead.family,
    oracle: lead.oracle,
    method: method || '*',
    pathTemplate: path,
    rejectCode: lead.reasonCode,
    admitClass: lead.admitClass,
    witnessKind: lead.witnesses.map(w => w.kind).join(','),
    exchangeIds: leadExchangeIds(lead),
    kisSnapshotId: lead.kisSnapshotId,
    missingFact: lead.missingFact,
    evidence: {
      leadId: lead.leadId,
      witnesses: lead.witnesses.map(w => ({ kind: w.kind, exchangeIds: [...w.exchangeIds] })),
      [WITNESS_REFS_EVIDENCE_KEY]: witnessRefsOf(lead),
    },
  }
}

/**
 * What the close's lead settlement left for the post-loop review. Only `reconciled` knows the run's open leads (possibly
 * none); every other arm is a fault that hides them, so it must never read as an empty run.
 */
export type ReviewLeadSet =
  | { readonly kind: 'reconciled'; readonly leads: readonly StoredVerificationLead[] }
  /** A sealed capsule failed to decode: the whole selection failed closed. */
  | { readonly kind: 'selection_unreadable'; readonly unreadableSnapshots: number }
  /** The store refused the `admitted` leads. */
  | { readonly kind: 'persist_failed'; readonly admitted: number; readonly errorName: string }
  /** The settlement itself threw (the failed `settle_review_leads` close step names the error). */
  | { readonly kind: 'settle_faulted' }

export interface RunSessionLeadSettlement {
  /** Kernel-rejected attempts the selector evaluated. */
  readonly evaluated: number
  /** Selected leads handed to persistence (sealed kernel-rejected attempts). */
  readonly admitted: number
  /** Rejected attempts dropped because a Tier 1 confirmed operation covers them. */
  readonly suppressedByConfirmed: number
  /** Persisted KIS rows that failed to decode (any one fails the whole selection closed). */
  readonly unreadableSnapshots: number
  readonly persisted: number
  /** Open leads of an earlier close this selection no longer admits. */
  readonly retracted: number
  readonly failed: number
  /** The reconciled rows the post-loop review argues, or why this close has none to hand over. */
  readonly leadSet: ReviewLeadSet
}

const sortedCounts = (counts: ReadonlyMap<string, number>): Record<string, number> =>
  Object.fromEntries([...counts].sort(([a], [b]) => a.localeCompare(b)))

/**
 * What earlier sessions of a resumed run confirmed (the live ledger is in memory and ended with them): the operation of
 * every receipt committed with a finding, plus, for every lead a finding superseded, the same target under the protocol
 * opId of the lead's key, which the receipt may lack. The lead's own key may be wider than the proof, so it stands in only
 * where no receipt names a target.
 * A confirmed capsule no committed receipt cites is one round of an unfinished proof: its operation stays open. A capsule
 * that fails to decode is skipped here: it fails the close's selection closed.
 * Leads an older Kovo stored under a core's own name first take the name of their claim, so the session neither closes them
 * with a finding on another question nor stores them a second time.
 */
export function priorConfirmedOperationsOf(
  storage: LiveRunGraph['storage'],
  runId: string,
): readonly LedgerOperation[] {
  storage.renameLeadClaims(runId, claimHeldBy)
  // Only `FindingSink.confirm` writes a replay spec, in the finding's own transaction: a confirmed receipt is committed.
  const committed = storage
    .listReplaySpecs(runId)
    .flatMap(({ findingId, proofReceipt: p }) =>
      p?.verification?.confirmed === true ? [{ findingId, receipt: p.receipt }] : [],
    )
  const receipts = committed.map(c => c.receipt)
  const receiptsOf = Map.groupBy(committed, c => c.findingId)
  const superseded = storage
    .listVerificationLeadsForRun(runId, { includeSuperseded: true })
    .flatMap(({ origin, operationKey, vulnClass, supersededByFindingId }): LedgerOperation[] => {
      if (supersededByFindingId === null) return []
      const own = { origin: leadOrigin(origin), operationKey, vulnClass }
      const { opId } = splitOperationSuffix(operationKey)
      // Repeat confirms of one finding leave it several receipts.
      const proofs = receiptsOf.get(supersededByFindingId) ?? []
      if (proofs.length === 0) return [own]
      return proofs.map(({ receipt: { target, vulnClass: proved } }) => {
        const { method, pathAndQuery } = target
        return method === undefined || pathAndQuery === undefined
          ? { ...own, vulnClass: proved }
          : provedOperationOf({ origin: target.origin, method, pathAndQuery }, opId, proved)
      })
    })
  if (receipts.length === 0) return superseded
  const reader = storage.createKisExchangeReader(runId)
  try {
    const probes = storage.listKernelInputSnapshots(runId).flatMap(row => {
      if (row.outcome !== 'confirmed') return []
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      return (read.ok && confirmedProbeOfCapsule(read.snapshot)) || []
    })
    return [...receipts.flatMap(r => committedOperationsOf(r, probes)), ...superseded]
  } finally {
    reader.dispose()
  }
}

/**
 * The one way the run's stored leads follow its selection, for the early review and the close alike. All script leads of a
 * page share one row, so a row that a finding on one script replaced opens again for a script that came in another way: the
 * selection admits no script the finding covers. A verdict stored for that row was on the earlier script, so it is withdrawn.
 */
function reconcileWithSelection(
  storage: LiveRunGraph['storage'],
  runId: string,
  admitted: readonly VerificationLeadInput[],
): ReconciledRunLeads {
  return storage.transaction(
    () => {
      const reconciled = storage.reconcileRunLeads(runId, admitted, lead =>
        isScriptLeadName(lead.vulnClass),
      )
      for (const leadId of reconciled.reopened)
        storage.policyCorroborated.withdrawPolicyCorroboratedAssessment(runId, leadId)
      return reconciled
    },
    { behavior: 'immediate' },
  )
}

/**
 * The leads the run's evidence admits so far, saved like the close saves them (the same rows, so an early review and the
 * close name one lead). It only reads the funnel: the settlement's event and counters belong to the close. An unreadable
 * capsule admits none.
 */
export function reconcileOpenLeads(
  { storage }: Pick<LiveRunGraph, 'storage'>,
  run: Pick<Run, 'id'>,
  evidence: RunEvidence,
): readonly StoredVerificationLead[] {
  const { leads } = evidence.sealed().selection
  if (leads.length === 0) return []
  return reconcileWithSelection(
    storage,
    run.id,
    leads.map(lead => leadRowInput(run.id, lead)),
  ).leads
}

/**
 * Pre-close settlement: reconcile `verification_leads` with what `evidence` selects. A persistence
 * failure is reported as one structured event, never thrown. An unreadable capsule may hide a refutation or an anonymous
 * 2xx on an operation, so it fails the selection closed: `selection_unreadable` (counted on the settled event). It refutes
 * nothing either, so the stored rows are left as they are. `timeline` only observes.
 */
export function settleRunSessionLeads(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  evidence: RunEvidence,
  timeline: LeadSettlementTimeline = UNRECORDED_SETTLEMENT,
): RunSessionLeadSettlement {
  const { selection, evaluated, unreadable, hostGaps } = timeline.attempts(() => evidence.sealed())
  const recordSaved = timeline.savingLeads()
  if (unreadable > 0) graph.trace.count('seam.lead.unreadable', unreadable)
  graph.trace.count('seam.lead.evaluated', evaluated)
  graph.trace.count('seam.lead.host_gap_evaluated', hostGaps)
  graph.trace.count('seam.lead.admitted', selection.leads.length)
  graph.trace.count('seam.lead.refuted', selection.refutingCapsules)
  const admitted = selection.leads.map(lead => leadRowInput(run.id, lead))
  let leadSet: ReviewLeadSet
  let retracted = 0
  let malformedExisting: ReconciledRunLeads['malformedExisting'] = []
  let failed = 0
  let fault: unknown = null
  const before = timeline.peek(() => graph.storage.listVerificationLeadsForRun(run.id))
  if (unreadable > 0) {
    leadSet = { kind: 'selection_unreadable', unreadableSnapshots: unreadable }
  } else {
    try {
      const reconciled = reconcileWithSelection(graph.storage, run.id, admitted)
      retracted = reconciled.retracted
      malformedExisting = reconciled.malformedExisting
      leadSet = { kind: 'reconciled', leads: reconciled.leads }
    } catch (err) {
      fault = err
      failed = admitted.length
      const errorName = err instanceof Error ? err.name : typeof err
      leadSet = { kind: 'persist_failed', admitted: failed, errorName }
      writeLeadEvent(graph, run.id, 'v9.lead.persist_failed', 'Review lead persistence failed.', {
        failed,
        errorNames: [errorName],
      })
    }
  }
  recordSaved(leadSet, before, fault)
  const persisted = admitted.length - failed
  graph.trace.count('seam.lead.persisted', persisted)
  graph.trace.count('seam.lead.retracted', retracted)
  const counts: Omit<RunSessionLeadSettlement, 'leadSet'> = {
    evaluated,
    admitted: selection.leads.length,
    suppressedByConfirmed: selection.drops.get('operation_already_confirmed') ?? 0,
    unreadableSnapshots: unreadable,
    persisted,
    retracted,
    failed,
  }
  graph.trace.count('seam.lead.settled')
  writeLeadEvent(
    graph,
    run.id,
    'v9.lead.settled',
    `Review leads settled: ${evaluated} evaluated, ${counts.admitted} admitted, ${persisted} persisted, ${retracted} retracted.`,
    {
      ...counts,
      // Admitted leads whose stored row was corrupt and is now rewritten (row id and column only).
      malformedExisting,
      refutingCapsules: selection.refutingCapsules,
      dropReasons: sortedCounts(selection.drops),
      unregisteredRejectCodes: sortedCounts(selection.unregisteredRejectCodes),
    },
  )
  return { ...counts, leadSet }
}
