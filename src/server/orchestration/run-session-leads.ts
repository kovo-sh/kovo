/**
 * Tier 2 pre-close lead settlement, identical for BOTH turn sources.
 *
 *   during the run's `FindingSink` reports every committed Tier 1 confirmation into the session's
 *          `ConfirmedOperationLedger` (`run-session.ts`); nothing else about leads happens mid-run.
 *   close  `settleRunSessionLeads` (called by `closeRunSession` after every worker settled and BEFORE the run status /
 *          report is written) takes what the run's recorded evidence selects (`run-evidence.ts`: the pure wire selector
 *          `verify/leads/lead-admission.ts` over the sealed capsules, uncapped, and the explore intake) and reconciles the finding-free `verification_leads`
 *          store with the selection (`reconcileRunLeads`): a lead newer evidence refuted is retracted, and the
 *          reconciled rows are what the post-loop review argues.
 * One secret-free `v9.lead.settled` event closes the funnel (`evaluated -> admitted -> persisted` + drop reasons), so
 * "rejected attempts but zero `verification_leads` rows" is attributable from the run DB alone. A lead never becomes a
 * finding, never changes confirmed counts / exit codes, and nothing here is model-visible.
 */
import { WITNESS_REFS_EVIDENCE_KEY, witnessRefsOf, type VerificationLead } from '../../lead.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { Run } from '../store.ts'
import type {
  ReconciledRunLeads,
  StoredVerificationLead,
  VerificationLeadInput,
} from '../storage/repos/verification-leads.ts'
import { leadOrigin } from '../verify/leads/explore-lead-admission.ts'
import { committedOperationsOf } from '../verify/leads/committed-confirmations.ts'
import { confirmedProbeOfCapsule, type LedgerOperation } from '../verify/leads/lead-admission.ts'
import { readKernelInputSnapshot } from '../verify/replay/kernel-input-snapshot.ts'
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

export interface RunSessionLeadSettlement {
  /** Kernel-rejected attempts the selector evaluated. */
  readonly evaluated: number
  /** Selected leads handed to persistence (sealed kernel-rejected attempts). */
  readonly admitted: number
  /** Unproved live authenticated 2xx explore hits handed to persistence (`selectUnprovedExploreLeads`). */
  readonly exploreAdmitted: number
  /** Rejected attempts dropped because a Tier 1 confirmed operation covers them. */
  readonly suppressedByConfirmed: number
  /** Persisted KIS rows that failed to decode (any one fails the whole selection closed). */
  readonly unreadableSnapshots: number
  readonly persisted: number
  /** Open leads of an earlier close this selection no longer admits. */
  readonly retracted: number
  readonly failed: number
  /** The reconciled rows the post-loop review argues (`[]` when the selection or its persistence failed). */
  readonly leads: readonly StoredVerificationLead[]
}

const sortedCounts = (counts: ReadonlyMap<string, number>): Record<string, number> =>
  Object.fromEntries([...counts].sort(([a], [b]) => a.localeCompare(b)))

/**
 * What earlier sessions of a resumed run confirmed (the live ledger is in memory and ended with them): the operation of
 * every receipt committed with a finding, plus that of every lead a finding superseded (its key keeps a protocol opId the
 * receipt may lack), under the class that finding proved, or the lead's own when no receipt names one. A
 * confirmed capsule no committed receipt cites is one round of an unfinished proof: its operation stays open. A
 * capsule that fails to decode is skipped here: it fails the close's selection closed.
 */
export function priorConfirmedOperationsOf(
  storage: LiveRunGraph['storage'],
  runId: string,
): readonly LedgerOperation[] {
  // Only `FindingSink.confirm` writes a replay spec, in the finding's own transaction: a confirmed receipt is committed.
  const committed = storage
    .listReplaySpecs(runId)
    .flatMap(({ findingId, proofReceipt: p }) =>
      p?.verification?.confirmed === true ? [{ findingId, receipt: p.receipt }] : [],
    )
  const receipts = committed.map(c => c.receipt)
  const provedClassOf = new Map(committed.map(c => [c.findingId, c.receipt.vulnClass]))
  const superseded = storage
    .listVerificationLeadsForRun(runId, { includeSuperseded: true })
    .flatMap(({ origin, operationKey, vulnClass, supersededByFindingId }): LedgerOperation[] =>
      supersededByFindingId === null
        ? []
        : [
            {
              origin: leadOrigin(origin),
              operationKey,
              vulnClass: provedClassOf.get(supersededByFindingId) ?? vulnClass,
            },
          ],
    )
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
 * Pre-close settlement: reconcile `verification_leads` with what `evidence` selects. A persistence
 * failure is reported as one structured event, never thrown. An unreadable capsule may hide a refutation or an anonymous
 * 2xx on an operation, so it fails the selection closed: zero leads to review (counted on the settled event). It refutes
 * nothing either, so the stored rows are left as they are.
 */
export function settleRunSessionLeads(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  evidence: RunEvidence,
): RunSessionLeadSettlement {
  const { selection, evaluated, unreadable, hostGaps } = evidence.sealed()
  const explore = evidence.explore()
  if (unreadable > 0) graph.trace.count('seam.lead.unreadable', unreadable)
  graph.trace.count('seam.lead.evaluated', evaluated)
  graph.trace.count('seam.lead.host_gap_evaluated', hostGaps)
  graph.trace.count('seam.lead.admitted', selection.leads.length)
  graph.trace.count('seam.lead.refuted', selection.refutingCapsules)
  graph.trace.count('seam.lead.explore_admitted', explore.leads.length)
  const admitted = [...selection.leads, ...explore.leads].map(lead => leadRowInput(run.id, lead))
  let reconciled: ReconciledRunLeads = { leads: [], retracted: 0, malformedExisting: [] }
  let failed = 0
  if (unreadable === 0) {
    try {
      reconciled = graph.storage.reconcileRunLeads(run.id, admitted)
    } catch (err) {
      failed = admitted.length
      writeLeadEvent(graph, run.id, 'v9.lead.persist_failed', 'Review lead persistence failed.', {
        failed,
        errorNames: [err instanceof Error ? err.name : typeof err],
      })
    }
  }
  const { leads, retracted, malformedExisting } = reconciled
  const persisted = admitted.length - failed
  graph.trace.count('seam.lead.persisted', persisted)
  graph.trace.count('seam.lead.retracted', retracted)
  const counts: Omit<RunSessionLeadSettlement, 'leads'> = {
    evaluated,
    admitted: selection.leads.length,
    exploreAdmitted: explore.leads.length,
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
      exploreDropReasons: sortedCounts(explore.drops),
    },
  )
  return { ...counts, leads }
}
