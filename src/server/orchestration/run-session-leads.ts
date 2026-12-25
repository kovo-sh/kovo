/**
 * Tier 2 pre-close lead settlement, identical for BOTH turn sources.
 *
 *   during the run's `FindingSink` reports every committed Tier 1 confirmation into the session's
 *          `ConfirmedOperationLedger` (`run-session.ts`); nothing else about leads happens mid-run.
 *   close  `settleRunSessionLeads` (called by `closeRunSession` after every worker settled and BEFORE the run status /
 *          report is written) streams the run's durable `kernel_input_snapshots` (one capsule at a time) through the
 *          pure wire selector (`verify/leads/lead-admission.ts`, uncapped) and reconciles the finding-free `verification_leads`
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
import {
  leadOrigin,
  selectUnprovedExploreLeads,
  type UnprovedExploreSelection,
} from '../verify/leads/explore-lead-admission.ts'
import {
  confirmedOperationOfCapsule,
  createWireLeadAccumulator,
  type ConfirmedOperationLedger,
  type LedgerOperation,
  type WireLeadAccumulator,
  type WireLeadSelection,
  type WireVetoedOperation,
} from '../verify/leads/lead-admission.ts'
import { streamRunWireRows, type WireRowEvent } from '../verify/leads/run-wire-rows.ts'
import { readKernelInputSnapshot } from '../verify/replay/kernel-input-snapshot.ts'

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

const WIRE_ROW_COUNTER = {
  hydrated: 'seam.lead.wire_rows_decoded',
  request_unreadable: 'seam.lead.explore_request_unreadable',
} as const satisfies Record<WireRowEvent, string>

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
 * Stream the run's persisted KIS rows (attempt order) into the selector's accumulator: ONE capsule hydrated at a time
 * (released right after its scalar projection is taken) over a pass-scoped exchange reader, so every shared body is
 * fetched once and peak retained `facts` is one capsule. `unreadable` counts rows that failed to decode.
 */
function accumulateSealedRows(
  storage: LiveRunGraph['storage'],
  runId: string,
): { accumulator: WireLeadAccumulator; evaluated: number; unreadable: number; hostGaps: number } {
  const accumulator = createWireLeadAccumulator()
  let evaluated = 0
  let unreadable = 0
  let hostGaps = 0
  const reader = storage.createKisExchangeReader(runId)
  try {
    for (const row of storage.listKernelInputSnapshots(runId)) {
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      if (!read.ok) {
        unreadable += 1
        continue
      }
      if (read.snapshot.outcome === 'rejected') evaluated += 1
      if (read.snapshot.custody !== undefined) hostGaps += 1
      accumulator.add({ id: row.id, snapshot: read.snapshot })
    }
  } finally {
    reader.dispose()
  }
  return { accumulator, evaluated, unreadable, hostGaps }
}

/**
 * The strict wire vetoes of the run's sealed attempts, re-read from the durable rows (a resumed run's earlier attempts
 * included). A row that fails to decode names no operation, so it vetoes nothing.
 */
export const sealedWireVetoesOf = (
  storage: LiveRunGraph['storage'],
  runId: string,
  confirmed: Pick<ConfirmedOperationLedger, 'operations'>,
): readonly WireVetoedOperation[] =>
  accumulateSealedRows(storage, runId).accumulator.select(confirmed.operations()).wireVetoes

/**
 * What earlier sessions of a resumed run confirmed (the live ledger is in memory and ended with them): every sealed
 * capsule the kernel confirmed, for its own oracle, plus the operation of every lead a finding superseded, whose own
 * class is not the proved one. A capsule that fails to decode is skipped here: it fails the close's selection closed.
 */
export function priorConfirmedOperationsOf(
  storage: LiveRunGraph['storage'],
  runId: string,
): readonly LedgerOperation[] {
  const superseded = storage
    .listVerificationLeadsForRun(runId, { includeSuperseded: true })
    .filter(l => l.supersededByFindingId !== null)
    .map(({ origin, operationKey }): LedgerOperation => ({
      origin: leadOrigin(origin),
      operationKey,
      scope: { kind: 'any_oracle' },
      vulnClass: null,
    }))
  const reader = storage.createKisExchangeReader(runId)
  try {
    const proved = storage.listKernelInputSnapshots(runId).flatMap(row => {
      if (row.outcome !== 'confirmed') return []
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      return (read.ok && confirmedOperationOfCapsule(read.snapshot)) || []
    })
    return [...proved, ...superseded]
  } finally {
    reader.dispose()
  }
}

/**
 * Pre-close settlement: select from sealed facts and reconcile `verification_leads` with the selection. A persistence
 * failure is reported as one structured event, never thrown. An unreadable capsule may hide a refutation or an anonymous
 * 2xx on an operation, so it fails the selection closed: zero leads to review (counted on the settled event). It refutes
 * nothing either, so the stored rows are left as they are.
 */
export function settleRunSessionLeads(
  graph: Pick<LiveRunGraph, 'storage' | 'trace'>,
  run: Pick<Run, 'id'>,
  confirmed: ConfirmedOperationLedger,
): RunSessionLeadSettlement {
  const { accumulator, evaluated, unreadable, hostGaps } = accumulateSealedRows(
    graph.storage,
    run.id,
  )
  const selection: WireLeadSelection =
    unreadable > 0
      ? { leads: [], drops: new Map(), refutingCapsules: 0, wireVetoes: [] }
      : accumulator.select(confirmed.operations())
  // An unreadable capsule may hide a sealed attempt on any operation: the explore intake fails closed with it.
  const explore: UnprovedExploreSelection =
    unreadable > 0
      ? { leads: [], drops: new Map() }
      : selectUnprovedExploreLeads({
          rows: streamRunWireRows(graph.storage, run.id, event =>
            graph.trace.count(WIRE_ROW_COUNTER[event]),
          ),
          attempted: accumulator.attemptedOperations(),
          confirmed: confirmed.operations(),
        })
  if (unreadable > 0) graph.trace.count('seam.lead.unreadable', unreadable)
  graph.trace.count('seam.lead.evaluated', evaluated)
  graph.trace.count('seam.lead.host_gap_evaluated', hostGaps)
  graph.trace.count('seam.lead.admitted', selection.leads.length)
  graph.trace.count('seam.lead.refuted', selection.refutingCapsules)
  graph.trace.count('seam.lead.explore_admitted', explore.leads.length)
  const admitted = [...selection.leads, ...explore.leads].map(lead => leadRowInput(run.id, lead))
  let reconciled: ReconciledRunLeads = { leads: [], retracted: 0 }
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
  const { leads, retracted } = reconciled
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
      refutingCapsules: selection.refutingCapsules,
      dropReasons: sortedCounts(selection.drops),
      exploreDropReasons: sortedCounts(explore.drops),
    },
  )
  return { ...counts, leads }
}
