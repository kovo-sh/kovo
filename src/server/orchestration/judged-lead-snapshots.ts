/**
 * The Tier 2 Judged pass's lead -> snapshot source.
 *
 * - A kernel-reject lead names its persisted sealed capsule (`kisSnapshotId`, plus alternate witness ids): it is
 *   hydrated lazily over one pass-scoped `kis_exchanges` reader.
 * - An `explore_unproved` lead seals no capsule: its in-memory snapshot is built strictly from the raw host-recorded
 *   broker rows it cites (`lead.exchangeIds`: the served probe first, then the recorded refusals of the
 *   probe's own operation; a cited exchange of any other operation is left out, since a sibling refusal reaches the
 *   case file only through the run's denial index, with its object relation), with each body resolved through the one
 *   hash-verified sealed-body resolver. A body that cannot be verified rides as its clipped preview under the broker cut mark (the thin wire then shows no disclosure). No model claim, label or prior
 *   judgment enters the capsule (raw wire facts only, with the recorded request body and the earlier same-universe writes
 *   that touch the probe, `run-wire-rows.ts`); the thin wire (`thinWireEffectOf`) decides whether it
 *   can reach the attorney at all.
 * No kernel judged an `explore_unproved` read, so its capsule carries the run's own host-attested pollution as its reason
 * code (`underRunPollution`): a sealed attempt carrying a grant / role change that is not provably sent after the cited
 * reads (`authorityTaintReaches`), or an authority flip (`authorityFlipReader`) of a capsule persona on its resource;
 * a capsule whose exchanges all ran on one lab fork (their broker rows' `forkId`) takes that fork's flips alone. A
 * sealed capsule, whatever stage rejected it, takes the same flip scan over its probe and restricting peers, and its own
 * grant-window scan at the thin wire, which then keeps it out of Tier 2.
 * Either capsule also carries the run's own reads that rank a same-operation principal above the probe actor
 * (`withRunDominance`): one round rarely records them.
 * An unreadable capsule or a missing cited exchange resolves `null`: that lead stays an internal investigation lead.
 */
import { assertNever } from '../../shared/run-status.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { KisExchangeReader } from '../store.ts'
import { withRunDominance } from '../verify/leads/run-wire-dominance.ts'
import {
  hydrateWireFact,
  priorRunGrantsOf,
  sealedAuthorityTaintsOf,
  streamRunWireSummaries,
  type PriorRunGrants,
  type RunWireSummary,
} from '../verify/leads/run-wire-rows.ts'
import { alternateWitnessIdsOf } from '../verify/policy-corroboration/attorney-runner.ts'
import {
  authorityFlipReader,
  authorityTaintReaches,
  RUN_CAPSULE_UNREADABLE,
  statePollutionOf,
  withAuthorityFlip,
  type AuthorityFlipReach,
  type SealedAuthorityTaint,
} from '../verify/policy-corroboration/state-pollution.ts'
import { isSameOperation, wirePeerDenialsOf } from '../verify/policy-corroboration/wire-facts.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  type KisPersona,
} from '../verify/replay/kernel-input-snapshot.ts'
import type { RunSession } from './run-session.ts'

type SessionStorage = RunSession['graph']['storage']

/** The store reads the source needs (the run session's storage satisfies it). */
export type LeadSnapshotStore = Pick<
  SessionStorage,
  | 'listKernelInputSnapshots'
  | 'createKisExchangeReader'
  | 'getExchange'
  | 'readBlob'
  | 'findingsRepo'
>

/** The pass's lead -> sealed snapshot source; `dispose` releases its exchange reader once the pass ends. */
export interface LeadSnapshotSource {
  readonly snapshotOf: (lead: StoredVerificationLead) => KernelInputSnapshotV1 | null
  /** Probes read so far that a flip reached only across universes, so their capsule kept its own verdict. */
  readonly forkScoped: () => number
  readonly dispose: () => void
}

export interface LeadSnapshotSourceInput {
  readonly storage: LeadSnapshotStore
  readonly runId: string
  readonly leads: readonly StoredVerificationLead[]
  /** Host-configured persona facts (`privilege`, `tenantRef`) by handle; never model-authored. */
  readonly personas: RunSession['personas']
}

const EXPLORE_UNPROVED = 'explore_unproved'

/** The explore capsule under the run's own host-attested pollution code. */
const underCode = (explore: KernelInputSnapshotV1, reasonCode: string): KernelInputSnapshotV1 => ({
  ...explore,
  reasonCode,
  verdict: { ...explore.verdict, reasonCode },
})

/**
 * The in-memory capsule of an `explore_unproved` lead: the served probe (`exchangeIds[0]`) plus every cited refusal
 * of the probe's own operation as a `controls` fact. Its `opId` is the protocol operation the intake keyed the lead by (a
 * label only). The earlier writes that touch its probe ride as `claims.priorRunGrants`, attached after the run's pollution
 * settled over the cited reads alone. `null` when any cited exchange is missing or unreadable (fail closed).
 */
function exploreUnprovedSnapshotOf(
  lead: StoredVerificationLead,
  readExchange: (id: string) => KisFact | null,
  personaOf: (handle: string) => KisPersona,
  underRunPollution: (explore: KernelInputSnapshotV1) => KernelInputSnapshotV1,
  grantsBefore: (explore: KernelInputSnapshotV1) => PriorRunGrants,
): KernelInputSnapshotV1 | null {
  const [probeId, ...witnessIds] = lead.exchangeIds
  if (probeId === undefined) return null
  const opId = splitOperationSuffix(lead.operationKey).opId || null
  const facts: KisFact[] = []
  for (const id of [probeId, ...witnessIds]) {
    const fact = readExchange(id)
    if (fact === null) return null
    if (facts.length === 0 || isSameOperation(fact, facts[0]!, opId)) facts.push(fact)
  }
  const personasOf = (sent: readonly KisFact[]): KisPersona[] =>
    [...new Set(sent.flatMap(f => (f.actorPersona === null ? [] : [f.actorPersona])))].map(
      personaOf,
    )
  const explore = underRunPollution({
    schemaVersion: 1,
    oracle: EXPLORE_UNPROVED,
    opId,
    outcome: 'rejected',
    reasonCode: null,
    failedStage: null,
    facts,
    personas: personasOf(facts),
    claims: {
      probe: probeId,
      anchor: null,
      anonControls: [],
      controls: facts.slice(1).map(f => f.exchangeId),
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: null,
      rejectedBy: null,
      reason: 'explore_unproved: no prove round sealed this operation',
    },
  })
  const prior = grantsBefore(explore)
  if (prior.kind === 'unreadable')
    return explore.reasonCode === null ? underCode(explore, RUN_CAPSULE_UNREADABLE) : explore
  if (prior.facts.length === 0) return explore
  // The served probe stays the capsule's first fact, as a lead cites it.
  const all = [...explore.facts, ...prior.facts]
  return {
    ...explore,
    facts: all,
    personas: personasOf(all),
    claims: { ...explore.claims, priorRunGrants: prior.facts.map(f => f.exchangeId) },
  }
}

/**
 * Lazily hydrates ONLY the passed leads' snapshots (an unreferenced run capsule is never decoded), on demand inside the
 * pass (so a store fault settles `failed`), over one pass-scoped exchange reader.
 */
export function leadSnapshotSource(input: LeadSnapshotSourceInput): LeadSnapshotSource {
  const { storage, runId } = input
  const wanted = new Set(
    input.leads.flatMap(l =>
      l.kisSnapshotId === null ? [] : [l.kisSnapshotId, ...(alternateWitnessIdsOf(l) ?? [])],
    ),
  )
  let json: Map<string, string> | null = null
  let reader: KisExchangeReader | null = null
  const personaOf = (handle: string): KisPersona => {
    const p = input.personas.get(handle)
    return { handle, role: p?.privilege ?? null, tenantRef: p?.tenantRef ?? null }
  }
  // The run's recorded exchanges, decoded once on first use: an uncited / absent id resolves `null` (the lead stays
  // Tier 3), while a genuine store fault from `getExchange` still propagates (the pass settles `failed`).
  let summaries: readonly RunWireSummary[] | null = null
  const wireRows = (): readonly RunWireSummary[] =>
    (summaries ??= [...streamRunWireSummaries(storage, runId)])
  // The run's authority flips (every lead) and its sealed attempts' own authority taints (explore leads), each read once.
  let flipsReaching: ((facts: readonly KisFact[]) => AuthorityFlipReach) | null = null
  const forkScoped = new Set<string>()
  let sealedTaints: readonly SealedAuthorityTaint[] | null = null
  const flipReach = (facts: readonly KisFact[]): AuthorityFlipReach =>
    (flipsReaching ??= authorityFlipReader(wireRows()))(facts)
  const underFlips = (
    snapshot: KernelInputSnapshotV1,
    facts: readonly KisFact[],
  ): KernelInputSnapshotV1 => {
    const reach = flipReach(facts)
    switch (reach.kind) {
      case 'flipped':
        return withAuthorityFlip(snapshot, reach.flip)
      case 'other_universe':
        forkScoped.add(snapshot.claims.probe)
        return snapshot
      case 'none':
        return snapshot
      default:
        return assertNever(reach)
    }
  }
  const underRunPollution = (explore: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
    sealedTaints ??= sealedAuthorityTaintsOf(storage, runId)
    const taint = sealedTaints.find(t => authorityTaintReaches(t, explore))
    if (taint === undefined) return underFlips(explore, explore.facts)
    return underCode(explore, taint.code)
  }
  /** The sealed capsule, its reason code replaced by the run flip that reaches its probe or a credited peer denial. */
  const scanned = (snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
    const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
    if (probe === undefined || statePollutionOf(snapshot) !== null) return snapshot
    return underFlips(snapshot, [probe, ...wirePeerDenialsOf(snapshot, probe)])
  }
  /** The capsule beside the run's own reads that rank its principals (`dominatesOnWire`). */
  const ranked = (snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    withRunDominance(snapshot, {
      rows: wireRows(),
      readExchange,
      isFlipped: facts => flipReach(facts).kind === 'flipped',
    })
  const readExchange = (id: string): KisFact | null =>
    wireRows().some(r => r.id === id) ? hydrateWireFact(storage, runId, id) : null
  const grantsBefore = (explore: KernelInputSnapshotV1): PriorRunGrants =>
    priorRunGrantsOf(storage, runId, wireRows(), explore)
  const sealedSnapshotOf = (kisSnapshotId: string): KernelInputSnapshotV1 | null => {
    json ??= new Map(
      storage
        .listKernelInputSnapshots(runId)
        .filter(row => wanted.has(row.id))
        .map(row => [row.id, row.snapshotJson]),
    )
    const snapshotJson = json.get(kisSnapshotId)
    if (snapshotJson === undefined) return null
    reader ??= storage.createKisExchangeReader(runId)
    const read = readKernelInputSnapshot(snapshotJson, reader.read)
    return read.ok ? scanned(ranked(read.snapshot)) : null
  }
  return {
    snapshotOf: lead => {
      if (lead.kisSnapshotId !== null) return sealedSnapshotOf(lead.kisSnapshotId)
      if (lead.admitClass !== EXPLORE_UNPROVED) return null
      const explore = exploreUnprovedSnapshotOf(
        lead,
        readExchange,
        personaOf,
        underRunPollution,
        grantsBefore,
      )
      return explore === null ? null : ranked(explore)
    },
    forkScoped: () => forkScoped.size,
    dispose: () => {
      reader?.dispose()
      json = null
      summaries = null
      flipsReaching = null
      sealedTaints = null
    },
  }
}
