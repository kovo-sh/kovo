/**
 * THE recorded evidence of one run at its close: every fact the lead settlement and the post-loop review read off the
 * run store, over one listing of `kernel_input_snapshots` and one stream of `broker_exchanges`.
 *
 * Each part is read on first use and kept, so a close that reviews nothing pays for nothing, both phases of one close
 * share the same facts, and a store fault surfaces in the step that asked (the next one reads again):
 *   - `sealed`     the wire selection over the sealed attempts, each capsule decoded once. A capsule that cannot be
 *                  read may hide a refutation, so it admits no lead at all; the strict vetoes of the readable ones stand;
 *   - `wire`       every answered exchange as its decoded scalars, no body held;
 *   - `authority`  the run's authority flips, which every witness is settled under (`settleWitnessEffect`): the
 *                  capsules themselves are never marked;
 *   - `readExchange` one recorded exchange with its bodies, read when first asked and kept until `release`;
 *   - `snapshotOf` one lead witness's sealed capsule, hydrated from its row and kept until `release`. It also carries the run's own reads that rank a
 *                  same-operation principal above the probe actor (`withRunDominance`): one round rarely records them.
 *                  Every fact names the universe its broker row ran on (`SharedFacts.attest`), so another fork's grant
 *                  never pollutes it.
 * `release` drops everything this reading derived (its listings, indexes, ranked capsules and body reader): the review
 * calls it once every brief is built.
 *
 * A capsule and an answered exchange never change once recorded, so what was read of them holds for every later reading of
 * the run. The review that reads the evidence at each sealed attempt keeps that in one `RunEvidenceHistory`: what the
 * selection and the wire summaries say, and one object per distinct fact (`shared-facts.ts`) for as long as something reads it.
 * Recorded bodies are in the run store alone between two readings, so what a long scan holds does not grow with them; one a
 * later reading needs is read back. Each reading takes in only what the run recorded since. The close takes the history over (`StreamingTier2Coordinator.handOverHistory`), reads the
 * rest into it and drops it with its evidence. Any other reading starts from an empty one, which `release` drops too, so
 * no body outlives it.
 */
import { alternateWitnessRefsOf, ownWitnessRefOf, type StoredWitnessRef } from '../../lead.ts'
import type { NamedSecret } from '../redact.ts'
import { drained } from '../core/async/sliced-steps.ts'
import { CANONICAL_UNIVERSE } from '../core/ids/exchange-universe.ts'
import { readSurfaceCheckpoint } from '../engine/coding-swarm/seam-surface-checkpoint.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { KisExchangeReader } from '../store.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import {
  createWireLeadAccumulator,
  type ConfirmedOperationLedger,
  type WireLeadAccumulator,
  type WireLeadSelection,
} from '../verify/leads/lead-admission.ts'
import { withRunDominance } from '../verify/leads/run-wire-dominance.ts'
import {
  hydrateWireFact,
  recordedReadsCapsuleOf,
  streamRunWireSummaries,
  type RunWireSummary,
  type WireRowEvent,
} from '../verify/leads/run-wire-rows.ts'
import {
  authorityFlipReader,
  authorityRecordOf,
} from '../verify/policy-corroboration/authority-flips.ts'
import type { RunAuthority } from '../verify/policy-corroboration/state-pollution.ts'
import {
  declaredRouteReaderOf,
  spelledRoutesOf,
  type DeclaredRouteReader,
  type HeldRoute,
} from '../verify/policy-corroboration/declared-route-words.ts'
import {
  NO_RECORDED_STATE,
  type RowUniverseReader,
} from '../verify/policy-corroboration/fork-universe-scope.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../verify/replay/kernel-input-snapshot.ts'
import { createSharedFacts, type SharedFacts } from './shared-facts.ts'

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
  /** Kernel-rejected attempts. */
  readonly evaluated: number
  /** Persisted capsules that failed to decode (any one fails the whole selection closed). */
  readonly unreadable: number
  /** Attempts a host custody gap ended before any oracle ran. */
  readonly hostGaps: number
}

export interface RunEvidence {
  /**
   * Reads `wire` and `sealed` one new row or capsule per step, so a caller can let the event loop turn in between. Both
   * tables are listed in the first step: what the run records later is left to the next reading.
   */
  readonly readInSteps: () => Generator<void>
  /** Reads `sealed` alone, one new capsule per step: all a close needs before it knows whether it reviews anything. */
  readonly readSealedInSteps: () => Generator<void>
  /** Reads `wire` alone, one new row per step: what a review reads besides the capsules of its leads. */
  readonly readWireInSteps: () => Generator<void>
  /** Reads back every witness of `leads` (`snapshotOf`), one capsule per step. */
  readonly readWitnessesInSteps: (leads: readonly StoredVerificationLead[]) => Generator<void>
  readonly sealed: () => SealedSelection
  readonly wire: () => readonly RunWireSummary[]
  readonly authority: RunAuthority
  /** One exchange `wire` lists, with both bodies and its universe; `null`: it is not listed or cannot be read. */
  readonly readExchange: (id: string) => KisFact | null
  /** `null`: the capsule is missing or unreadable, so the lead stays an internal one. */
  readonly snapshotOf: (
    witness: Pick<StoredWitnessRef, 'kisSnapshotId'>,
  ) => KernelInputSnapshotV1 | null
  /** `snapshotOf` every attempt a kernel round confirmed, in attempt order, one capsule per step. */
  readonly readConfirmedInSteps: () => Generator<void, readonly (KernelInputSnapshotV1 | null)[]>
  /** Probes settled so far that a flip or a grant reached only across universes, so they kept their own settlement. */
  readonly forkScoped: () => number
  readonly release: () => void
}

type CapsuleRow = Pick<
  ReturnType<RunEvidenceStore['listKernelInputSnapshots']>[number],
  'id' | 'attemptIndex' | 'outcome'
> & {
  /** `null`: it was read, and is in the run store. */
  snapshotJson: string | null
}

/** What the readings of one run took in so far, no recorded body among it: its owner drops it when it reads no more. */
export interface RunEvidenceHistory {
  /** In attempt order, up to the last attempt listed. */
  readonly capsules: CapsuleRow[]
  /** The selection over the first `read` of `capsules`. */
  readonly accumulator: WireLeadAccumulator
  readonly tally: { read: number } & Record<'evaluated' | 'unreadable' | 'hostGaps', number>
  /** Every answered exchange of the last reading, by id. */
  wire: ReadonlyMap<string, RunWireSummary>
  /** The capsules a reader still holds as they were sealed, by id. */
  readonly decoded: Map<string, WeakRef<KernelInputSnapshotV1>>
  /** The exchanges a reader still holds as they were recorded, by id. */
  readonly exchanges: Map<string, WeakRef<KisFact>>
  readonly facts: SharedFacts
}

/** `secrets`: every value the run holds for its personas. */
export const createRunEvidenceHistory = (secrets: readonly NamedSecret[]): RunEvidenceHistory => ({
  capsules: [],
  accumulator: createWireLeadAccumulator(secrets),
  tally: { read: 0, evaluated: 0, unreadable: 0, hostGaps: 0 },
  wire: new Map(),
  decoded: new Map(),
  exchanges: new Map(),
  facts: createSharedFacts(),
})

const WIRE_ROW_COUNTER = {
  hydrated: 'seam.lead.wire_rows_decoded',
  request_unreadable: 'seam.lead.explore_request_unreadable',
} as const satisfies Record<WireRowEvent, string>

/** `read` once, on first use; a throw is not kept. `drop` forgets the value. */
function kept<T>(read: () => T): {
  readonly get: () => T
  /** The value, if it was read. */
  readonly known: () => T | null
  readonly drop: () => void
} {
  let held: { readonly value: T } | null = null
  return {
    get: () => (held ??= { value: read() }).value,
    known: () => held?.value ?? null,
    drop: () => void (held = null),
  }
}

/** `kept` over a reading made in steps: `get` takes whatever steps are left at once. A reading cut short is not kept. */
function keptInSteps<T>(read: () => Generator<void, T>): {
  readonly get: () => T
  readonly steps: () => Generator<void>
  readonly drop: () => void
} {
  let held: { readonly value: T } | null = null
  return {
    get: () => {
      if (held !== null) return held.value
      held = { value: drained(read()) }
      return held.value
    },
    *steps() {
      if (held === null) held = { value: yield* read() }
    },
    drop: () => void (held = null),
  }
}

/** What `held` has for `id` (a `null` counts), else what `read` returns, held from then on; a throw is not held. */
function readOnce<T>(held: Map<string, T | null>, id: string, read: () => T | null): T | null {
  const known = held.get(id)
  if (known !== undefined) return known
  const value = read()
  held.set(id, value)
  return value
}

/**
 * The routes a closing session holds: those it opened with, and the routes its workers read in the source whose words the
 * host found there too (`spelledInSource`), off the surface checkpoint the seam bridge wrote before this close. An invalid
 * checkpoint adds none (the run's coverage summary reports it).
 */
export function heldRoutesOf(session: {
  readonly graph: Pick<LiveRunGraph, 'frontierStore'>
  readonly routes: readonly HeldRoute[]
}): readonly HeldRoute[] {
  const checkpoint = readSurfaceCheckpoint(session.graph.frontierStore)
  const operations = checkpoint.kind === 'loaded' ? checkpoint.surface.operations : []
  return [...session.routes, ...spelledRoutesOf(operations)]
}

/**
 * The recorded evidence of `runId`. Nothing is read here: every part reads on first use. `routes` reads the routes the
 * run holds; with none, every path segment of a read may be a token another fork leaked (fail closed). `history` is what
 * earlier readings of this run took in, asked for on first use.
 */
export function readRunEvidence(
  { storage, trace }: { readonly storage: RunEvidenceStore } & Pick<LiveRunGraph, 'trace'>,
  runId: string,
  confirmed: Pick<ConfirmedOperationLedger, 'operations'>,
  routes: () => readonly HeldRoute[] = () => [],
  history: () => RunEvidenceHistory = () => createRunEvidenceHistory([]),
): RunEvidence {
  const past = kept(history)
  const listCapsules = (after?: number, through?: number) =>
    storage.listKernelInputSnapshots(runId, after, through)
  const capsules = kept((): readonly CapsuleRow[] => {
    const held = past.get().capsules
    for (const { id, attemptIndex, outcome, snapshotJson } of listCapsules(
      held.at(-1)?.attemptIndex,
    ))
      held.push({ id, attemptIndex, outcome, snapshotJson })
    return held
  })
  const sealed = keptInSteps(() => sealedSelectionOf(capsules.get(), past.get()))
  const wire = keptInSteps(function* (): Generator<void, readonly RunWireSummary[]> {
    const known = past.get()
    const rows: RunWireSummary[] = []
    for (const row of streamRunWireSummaries(
      storage,
      runId,
      event => trace.count(WIRE_ROW_COUNTER[event]),
      known.wire,
    )) {
      rows.push(row)
      if (!known.wire.has(row.id)) yield
    }
    known.wire = new Map(rows.map(r => [r.id, r]))
    trace.count('seam.evidence.index_built')
    return rows
  })
  const record = kept(() => authorityRecordOf(wire.get()))
  const flips = kept(() => authorityFlipReader(wire.get(), record.get().flips))
  const universes = kept(() => new Map(wire.get().map(r => [r.id, r.forkId])))
  const places = kept(() => new Map(wire.get().map(r => [r.id, r.wireSeq])))
  const recordedBefore: RunAuthority['recordedBefore'] = (a, b) => {
    const [at, then] = [a, b].map(f => places.get().get(f.exchangeId))
    return at !== undefined && then !== undefined && at < then
  }
  const rowUniverseOf: RowUniverseReader = id => universes.get().get(id)
  const declared = kept(() => declaredRouteReaderOf(routes()))
  const declaredRoute: DeclaredRouteReader = request => declared.get()(request)
  const forkScoped = new Set<string>()
  let reader: KisExchangeReader | null = null

  /** The capsule as it was sealed, decoded once while a reader holds it; `null`: unreadable. */
  function decodedCapsuleOf(
    { id, attemptIndex, snapshotJson }: CapsuleRow,
    readBody: KisExchangeReader['read'],
  ): KernelInputSnapshotV1 | null {
    const { decoded, facts } = past.get()
    const known = decoded.get(id)?.deref()
    if (known !== undefined) return known
    const json = snapshotJson ?? listCapsules(attemptIndex - 1, attemptIndex)[0]?.snapshotJson
    if (json === undefined) return null
    const read = readKernelInputSnapshot(json, readBody)
    if (!read.ok) return null
    const snapshot = { ...read.snapshot, facts: facts.share(read.snapshot.facts) }
    decoded.set(id, new WeakRef(snapshot))
    return snapshot
  }

  function* sealedSelectionOf(
    rows: readonly CapsuleRow[],
    { accumulator, tally }: RunEvidenceHistory,
  ): Generator<void, SealedSelection> {
    // Its own reader: every shared body is fetched once, and none outlives the scan.
    const bodies = storage.createKisExchangeReader(runId)
    try {
      for (const row of rows.slice(tally.read)) {
        const snapshot = decodedCapsuleOf(row, bodies.read)
        if (snapshot !== null) {
          accumulator.add({ id: row.id, snapshot })
          if (snapshot.outcome === 'rejected') tally.evaluated += 1
          if (snapshot.custody === 'host_gap') tally.hostGaps += 1
        } else tally.unreadable += 1
        // Counted last: a row whose reading threw is read again.
        tally.read += 1
        trace.count('seam.evidence.capsules_decoded')
        yield
      }
    } finally {
      bodies.dispose()
    }
    const selected = accumulator.select(confirmed.operations())
    const { wireVetoes } = selected
    const { evaluated, unreadable, hostGaps } = tally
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
      ...{ evaluated, unreadable, hostGaps },
    }
  }

  // Both rest on the rows of this reading (a universe, a rank), so they live for one planning pass.
  const exchanges = kept(() => new Map<string, KisFact | null>())
  const snapshots = kept(() => new Map<string, KernelInputSnapshotV1 | null>())

  /** The exchange as it was recorded, hydrated once while a reader holds it; `null`: unreadable. */
  const recordedExchange = (id: string): KisFact | null => {
    const { exchanges: read } = past.get()
    const known = read.get(id)?.deref()
    if (known !== undefined) return known
    const recorded = hydrateWireFact(storage, runId, id)
    if (recorded !== null) read.set(id, new WeakRef(recorded))
    return recorded
  }

  const readExchange = (id: string): KisFact | null =>
    readOnce(exchanges.get(), id, () => {
      if (!universes.get().has(id)) return null
      const recorded = recordedExchange(id)
      return recorded === null
        ? null
        : (past.get().facts.attest([recorded], rowUniverseOf)[0] ?? null)
    })

  /**
   * `RunAuthority.stateHistoryOf`: a row of no attested universe may have touched any, so it is told apart. One row nobody
   * can read may have carried any value anywhere, so nothing is told beside it.
   */
  const stateHistoryOf: RunAuthority['stateHistoryOf'] = reads => {
    const forks = reads.flatMap(({ stateUniverse: at }) => (at?.kind === 'fork' ? [at.forkId] : []))
    const states = new Set<string | null>([CANONICAL_UNIVERSE, ...forks])
    const facts: KisFact[] = []
    const unattestedSenders: KisFact[] = []
    for (const { id, forkId } of wire.get()) {
      if (forkId !== null && !states.has(forkId)) continue
      const read = readExchange(id)
      if (read === null) return NO_RECORDED_STATE
      if (forkId === null) unattestedSenders.push(read)
      else facts.push(read)
    }
    return { facts, unattestedSenders }
  }

  /** The capsule beside the run's own reads that rank its principals (`dominatesOnWire`). */
  const ranked = (snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    withRunDominance(snapshot, {
      rows: wire.get(),
      readExchange,
      isFlipped: facts => flips.get()(facts).kind === 'flipped',
      readAlone: read => recordedReadsCapsuleOf(recordedExchange, wire.get(), [read]),
    })

  function sealedSnapshotOf(kisSnapshotId: string): KernelInputSnapshotV1 | null {
    const row = capsules.get().find(r => r.id === kisSnapshotId)
    if (row === undefined) return null
    reader ??= storage.createKisExchangeReader(runId)
    const snapshot = decodedCapsuleOf(row, reader.read)
    if (snapshot === null) return null
    return { ...snapshot, facts: past.get().facts.attest(snapshot.facts, rowUniverseOf) }
  }

  function* readInSteps(): Generator<void> {
    // Listed with the exchanges, which the first step of `wire` lists: one moment of the run.
    capsules.get()
    yield* wire.steps()
    yield* sealed.steps()
  }

  function* readSealedInSteps(): Generator<void> {
    capsules.get()
    yield* sealed.steps()
  }

  const snapshotOf: RunEvidence['snapshotOf'] = ({ kisSnapshotId }) =>
    readOnce(snapshots.get(), kisSnapshotId, () => {
      const snapshot = sealedSnapshotOf(kisSnapshotId)
      return snapshot === null ? null : ranked(snapshot)
    })

  function* readWitnessesInSteps(leads: readonly StoredVerificationLead[]): Generator<void> {
    for (const lead of leads)
      for (const ref of [ownWitnessRefOf(lead), ...(alternateWitnessRefsOf(lead) ?? [])]) {
        if (ref === null) continue
        snapshotOf(ref)
        yield
      }
  }

  function* readConfirmedInSteps(): ReturnType<RunEvidence['readConfirmedInSteps']> {
    const confirmed: (KernelInputSnapshotV1 | null)[] = []
    for (const { id, outcome } of capsules.get()) {
      if (outcome !== 'confirmed') continue
      confirmed.push(snapshotOf({ kisSnapshotId: id }))
      yield
    }
    return confirmed
  }

  return {
    readConfirmedInSteps,
    ...{ readInSteps, readSealedInSteps, readWireInSteps: wire.steps, readWitnessesInSteps },
    sealed: sealed.get,
    wire: wire.get,
    authority: {
      flips: facts => flips.get()(facts),
      record: record.get,
      onForkScoped: probeExchangeId => void forkScoped.add(probeExchangeId),
      declaredRoute,
      recordedBefore,
      stateHistoryOf,
      windowGrants: { kind: 'no_reviewer' },
      pollution: 'weighed',
    },
    readExchange,
    snapshotOf,
    forkScoped: () => forkScoped.size,
    release: () => {
      reader?.dispose()
      reader = null
      const read = past.known()
      for (const row of read?.capsules.slice(0, read.tally.read) ?? []) row.snapshotJson = null
      for (const part of [
        past,
        capsules,
        sealed,
        wire,
        record,
        flips,
        universes,
        places,
        declared,
        exchanges,
        snapshots,
      ])
        part.drop()
    },
  }
}
