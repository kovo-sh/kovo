/** Test inputs of the post-loop review: a lead's read-back witness, and a close's recorded evidence. */
import { createHash } from 'node:crypto'
import { ownWitnessRefOf, type StoredLeadWitnesses, type StoredWitnessRef } from '../../src/lead.ts'
import { createSeamTrace } from '../../src/server/core/ports/run-graph.ts'
import { readRunEvidence, type RunEvidence } from '../../src/server/orchestration/run-evidence.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import { assignments, brokerExchanges } from '../../src/server/storage/schema.ts'
import type { Store } from '../../src/server/store.ts'
import { hydrateWireFact } from '../../src/server/verify/leads/run-wire-rows.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { createConfirmedOperationLedger } from '../../src/server/verify/leads/lead-admission.ts'
import {
  settleWitnessEffect,
  type WitnessSettlement,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  LeadWitness,
  LeadWitnesses,
} from '../../src/server/verify/policy-corroboration/unified-intake.ts'
import { realRunStore } from './real-run-store.ts'

/** `snapshot` as the witness `kisSnapshotId` of `lead`, under the lead's own provenance. */
export const leadWitness = (
  lead: StoredLeadWitnesses,
  snapshot: LeadWitness['snapshot'],
  kisSnapshotId: string | null = lead.kisSnapshotId,
): LeadWitness => {
  const ref = ownWitnessRefOf({ ...lead, kisSnapshotId })
  if (ref === null) throw new Error('the lead names no sealed capsule')
  return { ref, snapshot }
}

/** The production evidence of a run that confirmed nothing. */
export const evidenceOf = (
  {
    storage,
    trace = createSeamTrace(),
  }: Partial<Parameters<typeof readRunEvidence>[0]> &
    Pick<Parameters<typeof readRunEvidence>[0], 'storage'>,
  runId: string,
): RunEvidence => readRunEvidence({ storage, trace }, runId, createConfirmedOperationLedger())

/** A stored lead's own witness, read back and settled under the run's evidence. */
export function reviewedWitness(
  storage: Store,
  runId: string,
  lead: Partial<StoredVerificationLead>,
): WitnessSettlement & Pick<LeadWitness, 'snapshot'> {
  const evidence = evidenceOf({ storage }, runId)
  const stored = {
    ...{ admitClass: null, rejectCode: null, kisSnapshotId: null, operationKey: '' },
    ...{ exchangeIds: [], evidence: {} },
    ...lead,
  } as unknown as StoredVerificationLead
  const own = ownWitnessRefOf(stored)
  const snapshot = own === null ? null : evidence.snapshotOf(own)
  if (snapshot === null) throw new Error('the lead witness cannot be read back')
  const effects = { runId, port: { kind: 'wire_only' as const } }
  const settled = settleWitnessEffect(snapshot, effects, evidence.authority)
  evidence.release()
  return { snapshot, ...settled }
}

/** One exchange of a run, in record order. An absent `body` is an empty answer, an absent `forkId` an unattested one. */
export interface RunHit {
  readonly id: string
  readonly origin: string
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly forkId?: string | null
  readonly body?: string
}

/** `reviewedWitness` of the lead `sealed` admits, in a run whose store holds `hits` and that one capsule. */
export function reviewedAmong(hits: readonly RunHit[], sealed: KernelInputSnapshotV1) {
  using teardown = new DisposableStack()
  const runId = 'run-1'
  const { store } = realRunStore(fn => teardown.defer(fn), { runs: [runId] })
  const common = { runId, scopeRevision: 0, createdAt: Date.now() }
  const assignmentId = 'explore'
  store.db
    .insert(assignments)
    .values({
      ...common,
      ...{ id: assignmentId, phase: 'investigation', status: 'running', goalRevision: 0 },
      ...{ sessionId: 's', parentFactIds: [], sourceOrigins: [], title: 't', objective: 'o' },
    })
    .run()
  for (const { who, path, origin, forkId = null, body = '', ...hit } of hits)
    store.db
      .insert(brokerExchanges)
      .values({
        ...{ ...common, ...hit, assignmentId, origin, finalOrigin: origin, redirectOrigins: [] },
        ...{ pathAndQuery: path, personaHandle: who, forkId, reqHeaders: {} },
        ...{ mediaType: body === '' ? '' : 'application/json', bodyPreview: body },
        respHeaders: body === '' ? {} : { 'content-type': 'application/json' },
        ...{ bodySha256: createHash('sha256').update(body).digest('hex'), extent: 'whole' },
        durationMs: 1,
      })
      .run()
  const saved = saveKernelInputSnapshot(store, sealed, { runId })
  if (!saved.saved) throw new Error('the capsule was not sealed')
  return reviewedWitness(store, runId, {
    kisSnapshotId: saved.row.id,
    admitClass: 'premise_gap',
  })
}

/**
 * Seals one rejected access-control round over exchanges the run recorded, `probe` first, then the refusals it cites; the
 * id of its capsule. `personas` are the operator's configured principals, `priorRunGrants` the run's earlier grants.
 */
export function sealRecordedRound(
  storage: Store,
  runId: string,
  [probe, ...controls]: readonly [string, ...string[]],
  personas: ReadonlyMap<
    string,
    { readonly privilege?: string | null; readonly tenantRef?: string | null }
  >,
  priorRunGrants: readonly string[] = [],
): string {
  const facts = [probe, ...controls, ...priorRunGrants].map(id => {
    const fact = hydrateWireFact(storage, runId, id)
    if (fact === null) throw new Error(`exchange ${id} cannot be read back`)
    const who = personas.get(fact.actorPersona ?? '')
    return { ...fact, actorTenant: who?.tenantRef ?? null, actorRole: who?.privilege ?? null }
  })
  const reasonCode = 'missing_role_restriction_premise'
  const saved = saveKernelInputSnapshot(
    storage,
    {
      ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
      ...{ reasonCode, failedStage: null, facts, personas: [], canaries: [], policyPremise: null },
      claims: {
        probe,
        anonControls: [],
        controls,
        transcript: [probe, ...controls],
        priorRunGrants,
      },
      verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
    },
    { runId },
  )
  if (!saved.saved) throw new Error('the round was not sealed')
  return saved.row.id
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
