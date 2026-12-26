/**
 * THE recorded evidence of one run at its close: every fact the lead settlement and the post-loop review read off the
 * run store, over one listing of `kernel_input_snapshots` and one stream of `broker_exchanges`.
 *
 * Each part is read on first use and kept, so a close that reviews nothing pays for nothing, both phases of one close
 * share the same facts, and a store fault surfaces in the step that asked (the next one reads again):
 *   - `sealed`     the wire selection over the sealed attempts, one hydrated capsule at a time. A capsule that cannot be
 *                  read may hide a refutation, so it admits no lead at all; the strict vetoes of the readable ones stand;
 *   - `explore`    the unproved explore hits, over the decoded exchanges (none while a capsule is unreadable);
 *   - `wire`       every answered exchange as its decoded scalars, no body held;
 *   - `authority`  the run's authority flips and its sealed attempts' authority taints, which every witness is settled
 *                  under (`settleWitnessEffect`): the capsules themselves are never marked;
 *   - `snapshotOf` one lead witness's capsule. A sealed one is hydrated from its row. An `explore_unproved` one seals
 *                  none, so it is built strictly from the raw broker rows the lead cites (the served probe, then the
 *                  recorded refusals of the probe's own operation as its controls, or the refusals of its object on a
 *                  sibling route as plain exchanges) and the earlier writes of the same universe that touch its probe
 *                  (`claims.priorRunGrants`). No model claim, label or prior judgment enters it. Either one also carries
 *                  the run's own reads that rank a same-operation principal above the probe actor (`withRunDominance`):
 *                  one round rarely records them. Every fact names the universe its broker row ran on
 *                  (`withRowUniverses`), so another fork's grant never pollutes it.
 * `release` drops it all, the pass-scoped body reader included: the review calls it once every brief is built.
 */
import {
  EXPLORE_UNPROVED_ORACLE,
  denialIdsOf,
  type ExploreDenialWitness,
  type ExploreWitnessRef,
  type StoredWitnessRef,
} from '../../lead.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { KisExchangeReader } from '../store.ts'
import {
  selectUnprovedExploreLeads,
  type UnprovedExploreSelection,
} from '../verify/leads/explore-lead-admission.ts'
import {
  createWireLeadAccumulator,
  type ConfirmedOperationLedger,
  type AttemptedLeadOperation,
  type WireLeadSelection,
} from '../verify/leads/lead-admission.ts'
import { withRunDominance } from '../verify/leads/run-wire-dominance.ts'
import {
  hydrateWireFact,
  priorRunGrantsOf,
  sealedAuthorityTaintsOf,
  streamRunWireSummaries,
  type RunWireSummary,
  type WireRowEvent,
} from '../verify/leads/run-wire-rows.ts'
import {
  authorityFlipReader,
  RUN_CAPSULE_UNREADABLE,
  type AuthorityFlipReader,
  type RunAuthority,
  type SealedAuthorityTaint,
} from '../verify/policy-corroboration/state-pollution.ts'
import {
  withRowUniverse,
  withRowUniverses,
  type RowUniverseReader,
} from '../verify/policy-corroboration/fork-universe-scope.ts'
import { isSameOperation, operationKeyOf } from '../verify/policy-corroboration/wire-facts.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  type KisPersona,
} from '../verify/replay/kernel-input-snapshot.ts'

/** The store reads the evidence needs (the run store satisfies it). */
export type RunEvidenceStore = Pick<
  LiveRunGraph['storage'],
  | 'listKernelInputSnapshots'
  | 'createKisExchangeReader'
  | 'getExchange'
  | 'readBlob'
  | 'findingsRepo'
>

/** What the run's sealed attempts select, and how many of them the selector read. */
export interface SealedSelection {
  /** Its `wireVetoes` come from every readable attempt; its `leads` are empty while one is unreadable. */
  readonly selection: WireLeadSelection
  readonly attempted: readonly AttemptedLeadOperation[]
  /** Kernel-rejected attempts. */
  readonly evaluated: number
  /** Persisted capsules that failed to decode (any one fails the whole selection closed). */
  readonly unreadable: number
  /** Attempts a host custody gap ended before any oracle ran. */
  readonly hostGaps: number
}

/** Host-configured persona facts (`privilege`, `tenantRef`) by handle; never model-authored. */
export type EvidencePersonas = ReadonlyMap<
  string,
  { readonly privilege?: string | null; readonly tenantRef?: string | null }
>

export interface RunEvidence {
  readonly sealed: () => SealedSelection
  readonly explore: () => UnprovedExploreSelection
  readonly wire: () => readonly RunWireSummary[]
  readonly authority: RunAuthority
  /** `null`: the capsule or a cited exchange is missing or unreadable, so the lead stays an internal one. */
  readonly snapshotOf: (
    lead: StoredVerificationLead,
    witness: StoredWitnessRef,
    personas: EvidencePersonas,
  ) => KernelInputSnapshotV1 | null
  /** Probes settled so far that a flip or a grant reached only across universes, so they kept their own settlement. */
  readonly forkScoped: () => number
  readonly release: () => void
}

const WIRE_ROW_COUNTER = {
  hydrated: 'seam.lead.wire_rows_decoded',
  request_unreadable: 'seam.lead.explore_request_unreadable',
} as const satisfies Record<WireRowEvent, string>

/** `read` once, on first use; a throw is not kept. `drop` forgets the value. */
function kept<T>(read: () => T): { readonly get: () => T; readonly drop: () => void } {
  let held: { readonly value: T } | null = null
  return { get: () => (held ??= { value: read() }).value, drop: () => void (held = null) }
}

/**
 * The cited refusals an explore capsule shows, and those it claims as controls. A refusal of another operation is no
 * control: a sibling's is shown as the raw exchange it is, and any other one is left out. With no control the thin wire
 * holds no live effect (`exploreFloorHolds`), so a sibling witness can never reach Tier 2.
 */
function exploreRefusalsOf(
  denial: ExploreDenialWitness,
  cited: readonly KisFact[],
  isOfProbedOperation: (f: KisFact) => boolean,
): { readonly shown: readonly KisFact[]; readonly controls: readonly KisFact[] } {
  switch (denial.kind) {
    case 'same_operation_peer': {
      const controls = cited.filter(isOfProbedOperation)
      return { shown: controls, controls }
    }
    case 'same_object_sibling':
      return { shown: cited, controls: [] }
    default:
      return assertNever(denial, 'ExploreDenialWitness')
  }
}

/** The recorded evidence of `runId`. Nothing is read here: every part reads on first use. */
export function readRunEvidence(
  { storage, trace }: { readonly storage: RunEvidenceStore } & Pick<LiveRunGraph, 'trace'>,
  runId: string,
  confirmed: Pick<ConfirmedOperationLedger, 'operations'>,
): RunEvidence {
  const capsules = kept(() => storage.listKernelInputSnapshots(runId))
  const sealed = kept(() => sealedSelectionOf(capsules.get()))
  const wire = kept((): readonly RunWireSummary[] => {
    const rows = [
      ...streamRunWireSummaries(storage, runId, event => trace.count(WIRE_ROW_COUNTER[event])),
    ]
    trace.count('seam.evidence.index_built')
    return rows
  })
  const explore = kept((): UnprovedExploreSelection => {
    const { unreadable, attempted } = sealed.get()
    // An unreadable capsule may hide a sealed attempt on any operation.
    if (unreadable > 0) return { leads: [], drops: new Map() }
    return selectUnprovedExploreLeads({
      rows: wire.get(),
      attempted,
      confirmed: confirmed.operations(),
    })
  })
  const flips = kept(() => authorityFlipReader(wire.get()))
  const universes = kept(() => new Map(wire.get().map(r => [r.id, r.forkId])))
  const rowUniverseOf: RowUniverseReader = id => universes.get().get(id)
  const taints = kept((): readonly SealedAuthorityTaint[] =>
    sealedAuthorityTaintsOf(
      {
        listKernelInputSnapshots: () => capsules.get(),
        createKisExchangeReader: id => storage.createKisExchangeReader(id),
      },
      runId,
      rowUniverseOf,
    ),
  )
  const forkScoped = new Set<string>()
  const readFlips: AuthorityFlipReader = facts => {
    const reach = flips.get()(facts)
    const [probe] = facts
    if (reach.kind === 'other_universe' && probe !== undefined) forkScoped.add(probe.exchangeId)
    return reach
  }
  let reader: KisExchangeReader | null = null

  function sealedSelectionOf(
    rows: readonly { readonly id: string; readonly snapshotJson: string }[],
  ): SealedSelection {
    const accumulator = createWireLeadAccumulator()
    let [evaluated, unreadable, hostGaps] = [0, 0, 0]
    // Its own reader: every shared body is fetched once, and none outlives the scan.
    const bodies = storage.createKisExchangeReader(runId)
    try {
      for (const { id, snapshotJson } of rows) {
        const read = readKernelInputSnapshot(snapshotJson, bodies.read)
        if (!read.ok) {
          unreadable += 1
          continue
        }
        if (read.snapshot.outcome === 'rejected') evaluated += 1
        if (read.snapshot.custody === 'host_gap') hostGaps += 1
        accumulator.add({ id, snapshot: read.snapshot })
      }
    } finally {
      bodies.dispose()
    }
    const selected = accumulator.select(confirmed.operations())
    const { wireVetoes } = selected
    return {
      selection:
        unreadable > 0
          ? {
              leads: [],
              drops: new Map(),
              unregisteredRejectCodes: new Map(),
              refutingCapsules: 0,
              wireVetoes,
            }
          : selected,
      attempted: accumulator.attemptedOperations(),
      ...{ evaluated, unreadable, hostGaps },
    }
  }

  const readExchange = (id: string): KisFact | null => {
    const fact = wire.get().some(r => r.id === id) ? hydrateWireFact(storage, runId, id) : null
    return fact === null ? null : withRowUniverse(fact, rowUniverseOf)
  }

  /** The capsule beside the run's own reads that rank its principals (`dominatesOnWire`). */
  const ranked = (snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    withRunDominance(snapshot, {
      rows: wire.get(),
      readExchange,
      isFlipped: facts => flips.get()(facts).kind === 'flipped',
      readAlone: read =>
        exploreSnapshotOf(
          operationKeyOf(read, null),
          {
            kind: 'explore',
            probeExchangeId: read.exchangeId,
            denial: { kind: 'same_operation_peer', denialExchangeIds: [] },
          },
          new Map(),
        ),
    })

  function sealedSnapshotOf(kisSnapshotId: string): KernelInputSnapshotV1 | null {
    const row = capsules.get().find(r => r.id === kisSnapshotId)
    if (row === undefined) return null
    reader ??= storage.createKisExchangeReader(runId)
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    return read.ok ? withRowUniverses(read.snapshot, rowUniverseOf) : null
  }

  function exploreSnapshotOf(
    operationKey: string,
    { probeExchangeId, denial }: ExploreWitnessRef,
    personas: EvidencePersonas,
  ): KernelInputSnapshotV1 | null {
    const opId = splitOperationSuffix(operationKey).opId || null
    const probe = readExchange(probeExchangeId)
    if (probe === null) return null
    const cited: KisFact[] = []
    for (const id of denialIdsOf(denial)) {
      const fact = readExchange(id)
      if (fact === null) return null
      cited.push(fact)
    }
    const refusals = exploreRefusalsOf(denial, cited, f => isSameOperation(f, probe, opId))
    const facts = [probe, ...refusals.shown]
    const personasOf = (sent: readonly KisFact[]): KisPersona[] =>
      [...new Set(sent.flatMap(f => f.actorPersona ?? []))].map(handle => {
        const p = personas.get(handle)
        return { handle, role: p?.privilege ?? null, tenantRef: p?.tenantRef ?? null }
      })
    const capsuleOf = (
      prior: readonly KisFact[],
      reasonCode: string | null,
    ): KernelInputSnapshotV1 => ({
      schemaVersion: 1,
      oracle: EXPLORE_UNPROVED_ORACLE,
      opId,
      outcome: 'rejected',
      reasonCode,
      failedStage: null,
      // The served probe stays the capsule's first fact, as the lead cites it.
      facts: [...facts, ...prior],
      personas: personasOf([...facts, ...prior]),
      claims: {
        probe: probeExchangeId,
        anchor: null,
        anonControls: [],
        controls: refusals.controls.map(f => f.exchangeId),
        transcript: null,
        ...(prior.length === 0 ? {} : { priorRunGrants: prior.map(f => f.exchangeId) }),
      },
      canaries: [],
      policyPremise: null,
      verdict: {
        confirmed: false,
        reasonCode,
        rejectedBy: null,
        reason: 'no prove round sealed this operation',
      },
    })
    const grants = priorRunGrantsOf(storage, runId, wire.get(), capsuleOf([], null))
    // An earlier write that cannot be read may hide a grant.
    return grants.kind === 'unreadable'
      ? capsuleOf([], RUN_CAPSULE_UNREADABLE)
      : capsuleOf(grants.facts, null)
  }

  return {
    sealed: sealed.get,
    explore: explore.get,
    wire: wire.get,
    authority: {
      flips: readFlips,
      get sealedTaints() {
        return taints.get()
      },
      onForkScoped: probeExchangeId => void forkScoped.add(probeExchangeId),
    },
    snapshotOf: (lead, witness, personas) => {
      const snapshot =
        witness.kind === 'sealed'
          ? sealedSnapshotOf(witness.kisSnapshotId)
          : lead.admitClass === EXPLORE_UNPROVED_ORACLE
            ? exploreSnapshotOf(lead.operationKey, witness, personas)
            : null
      return snapshot === null ? null : ranked(snapshot)
    },
    forkScoped: () => forkScoped.size,
    release: () => {
      reader?.dispose()
      reader = null
      for (const part of [capsules, sealed, wire, explore, flips, universes, taints]) part.drop()
    },
  }
}
