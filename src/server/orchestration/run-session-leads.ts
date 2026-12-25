/**
 * Tier 2 pre-close lead settlement, identical for BOTH turn sources.
 *
 *   during the run's `FindingSink` reports every committed Tier 1 confirmation into the session's
 *          `ConfirmedOperationLedger` (`run-session.ts`); nothing else about leads happens mid-run.
 *   close  `settleRunSessionLeads` (called by `closeRunSession` after every worker settled and BEFORE the run status /
 *          report is written) streams the run's durable `kernel_input_snapshots` (one capsule at a time) through the
 *          pure wire selector (`verify/leads/lead-admission.ts`, uncapped) and upserts every selected lead into the finding-free `verification_leads` store
 *          (idempotent: no duplicate row on a repeat close).
 * One secret-free `v9.lead.settled` event closes the funnel (`evaluated -> admitted -> persisted` + drop reasons), so
 * "rejected attempts but zero `verification_leads` rows" is attributable from the run DB alone. A lead never becomes a
 * finding, never changes confirmed counts / exit codes, and nothing here is model-visible.
 */
import type { VerificationLead } from '../../lead.ts'
import { BROKER_CUT_MARK_HEADER } from '../core/http/stream-horizon.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../protocol/wire-outcome.ts'
import type { Run } from '../store.ts'
import type { VerificationLeadInput } from '../storage/repos/verification-leads.ts'
import {
  selectUnprovedExploreLeads,
  type ExploreExchangeRow,
  type UnprovedExploreSelection,
} from '../verify/leads/explore-lead-admission.ts'
import {
  createWireLeadAccumulator,
  type ConfirmedOperationLedger,
  type WireLeadAccumulator,
  type WireLeadSelection,
  type WireVetoedOperation,
} from '../verify/leads/lead-admission.ts'
import { ALTERNATE_WITNESSES_EVIDENCE_KEY } from '../verify/policy-corroboration/attorney-runner.ts'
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
      ...(lead.kisSnapshotId === null
        ? {}
        : { [ALTERNATE_WITNESSES_EVIDENCE_KEY]: [...lead.alternateKisSnapshotIds] }),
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
  readonly failed: number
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
 * The run's served, refused or redirected broker rows with their recorded wire planes, hydrated one at a time: a bare
 * redirect status cannot tell a login bounce from any other, so the intake classifies it with its headers. A response body that
 * fails its hash check rides under the broker cut mark (served, content unknown). An unreadable request body is counted
 * and left out, so its exchange stands for the whole path: neither ever hides an anonymous serve.
 */
function* exploreRowsOf(
  { storage, trace }: Pick<LiveRunGraph, 'storage' | 'trace'>,
  runId: string,
): Generator<ExploreExchangeRow> {
  for (const r of storage.findingsRepo.listRunBrokerOriginRows(runId)) {
    const o = foldStatus(r.status)
    if (!outcomeIsOk(o) && !outcomeIsAuthDenial(o) && !outcomeIsRedirect(o)) continue
    const x = storage.getExchange(runId, r.id)
    let requestBody: string | undefined
    if (x.reqBodyArtifactId !== null) {
      try {
        requestBody = storage.readBlob(x.reqBodyArtifactId, runId)
      } catch {
        trace.count('seam.lead.explore_request_unreadable')
      }
    }
    yield {
      id: r.id,
      origin: r.origin,
      finalOrigin: r.finalOrigin ?? null,
      method: r.method,
      pathAndQuery: r.pathAndQuery,
      personaHandle: r.personaHandle ?? null,
      status: r.status,
      requestHeaders: x.reqHeaders,
      requestBody,
      ...(x.sealedBody.kind === 'complete'
        ? { responseHeaders: x.respHeaders, responseBody: x.sealedBody.text }
        : { responseHeaders: { ...x.respHeaders, [BROKER_CUT_MARK_HEADER]: '1' } }),
    }
  }
}

/**
 * Pre-close settlement: select from sealed facts and upsert every selected lead into `verification_leads`. A
 * persistence failure is reported as one structured event, never thrown. An unreadable capsule may hide a refutation or
 * an anonymous 2xx on an operation, so it fails the selection closed (zero leads, counted on the settled event).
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
          rows: exploreRowsOf(graph, run.id),
          attempted: accumulator.attemptedOperations(),
          confirmed: confirmed.operations(),
        })
  if (unreadable > 0) graph.trace.count('seam.lead.unreadable', unreadable)
  graph.trace.count('seam.lead.evaluated', evaluated)
  graph.trace.count('seam.lead.host_gap_evaluated', hostGaps)
  graph.trace.count('seam.lead.admitted', selection.leads.length)
  graph.trace.count('seam.lead.refuted', selection.refutingCapsules)
  graph.trace.count('seam.lead.explore_admitted', explore.leads.length)
  let persisted = 0
  const failures: string[] = []
  for (const lead of [...selection.leads, ...explore.leads]) {
    try {
      graph.storage.upsertVerificationLead(leadRowInput(run.id, lead))
      persisted += 1
    } catch (err) {
      failures.push(err instanceof Error ? err.name : typeof err)
    }
  }
  graph.trace.count('seam.lead.persisted', persisted)
  if (failures.length > 0) {
    writeLeadEvent(graph, run.id, 'v9.lead.persist_failed', 'Review lead persistence failed.', {
      failed: failures.length,
      errorNames: [...new Set(failures)],
    })
  }
  const settlement: RunSessionLeadSettlement = {
    evaluated,
    admitted: selection.leads.length,
    exploreAdmitted: explore.leads.length,
    suppressedByConfirmed: selection.drops.get('operation_already_confirmed') ?? 0,
    unreadableSnapshots: unreadable,
    persisted,
    failed: failures.length,
  }
  graph.trace.count('seam.lead.settled')
  writeLeadEvent(
    graph,
    run.id,
    'v9.lead.settled',
    `Review leads settled: ${evaluated} evaluated, ${settlement.admitted} admitted, ${persisted} persisted.`,
    {
      ...settlement,
      refutingCapsules: selection.refutingCapsules,
      dropReasons: sortedCounts(selection.drops),
      exploreDropReasons: sortedCounts(explore.drops),
    },
  )
  return settlement
}
