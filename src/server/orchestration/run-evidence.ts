/**
 * THE recorded evidence of one run at its close: every fact the lead settlement and the post-loop review read off the
 * run store, over one listing of `kernel_input_snapshots` and one stream of `broker_exchanges`.
 *
 * Each part is read on first use and kept, so a close that reviews nothing pays for nothing, both phases of one close
 * share the same facts, and a store fault surfaces in the step that asked (the next one reads again):
 *   - `sealed`     the wire selection over the sealed attempts, one hydrated capsule at a time. A capsule that cannot be
 *                  read may hide a refutation, so it admits no lead at all; the strict vetoes of the readable ones stand;
 *   - `wire`       every answered exchange as its decoded scalars, no body held;
 *   - `authority`  the run's authority flips, which every witness is settled under (`settleWitnessEffect`): the
 *                  capsules themselves are never marked;
 *   - `readExchange` one recorded exchange with its bodies, read when first asked and kept until `release`;
 *   - `snapshotOf` one lead witness's sealed capsule, hydrated from its row and kept until `release`. It also carries the run's own reads that rank a
 *                  same-operation principal above the probe actor (`withRunDominance`): one round rarely records them.
 *                  Every fact names the universe its broker row ran on (`withRowUniverses`), so another fork's grant
 *                  never pollutes it.
 * `release` drops it all, every kept body and the pass-scoped body reader included: the review calls it once every brief
 * is built, so one planning pass decodes each exchange and capsule once and no body outlives it.
 *
 * A capsule and an answered exchange never change once recorded, so what was read of them holds for every later reading of
 * the run. The review that reads the evidence at each sealed attempt keeps that in one `RunEvidenceHistory`, and each
 * reading takes in only what the run recorded since. Any other reading starts from an empty one, which `release` drops too.
 */
import type { StoredWitnessRef } from '../../lead.ts'
import { readSurfaceCheckpoint } from '../engine/coding-swarm/seam-surface-checkpoint.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { KisExchangeReader } from '../store.ts'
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
  type AuthorityFlipReader,
  type RunAuthority,
} from '../verify/policy-corroboration/state-pollution.ts'
import {
  declaredRouteReaderOf,
  type DeclaredRouteReader,
  type HeldRoute,
} from '../verify/policy-corroboration/declared-route-words.ts'
import {
  withRowUniverse,
  withRowUniverses,
  type RowUniverseReader,
} from '../verify/policy-corroboration/fork-universe-scope.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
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
  /** Kernel-rejected attempts. */
  readonly evaluated: number
  /** Persisted capsules that failed to decode (any one fails the whole selection closed). */
  readonly unreadable: number
  /** Attempts a host custody gap ended before any oracle ran. */
  readonly hostGaps: number
}

export interface RunEvidence {
  readonly sealed: () => SealedSelection
  readonly wire: () => readonly RunWireSummary[]
  readonly authority: RunAuthority
  /** One exchange `wire` lists, with both bodies and its universe; `null`: it is not listed or cannot be read. */
  readonly readExchange: (id: string) => KisFact | null
  /** `null`: the capsule is missing or unreadable, so the lead stays an internal one. */
  readonly snapshotOf: (
    witness: Pick<StoredWitnessRef, 'kisSnapshotId'>,
  ) => KernelInputSnapshotV1 | null
  /** Probes settled so far that a flip or a grant reached only across universes, so they kept their own settlement. */
  readonly forkScoped: () => number
  readonly release: () => void
}

type CapsuleRow = Pick<
  ReturnType<RunEvidenceStore['listKernelInputSnapshots']>[number],
  'id' | 'attemptIndex' | 'snapshotJson'
>

/** What the readings of one run took in so far: scalars and content-addressed capsule rows, never an exchange body. */
export interface RunEvidenceHistory {
  /** In attempt order, up to the last attempt listed. */
  readonly capsules: CapsuleRow[]
  /** The selection over the first `read` of `capsules`. */
  readonly accumulator: WireLeadAccumulator
  readonly tally: { read: number } & Record<'evaluated' | 'unreadable' | 'hostGaps', number>
  /** Every answered exchange of the last reading, by id. */
  wire: ReadonlyMap<string, RunWireSummary>
}

export const createRunEvidenceHistory = (): RunEvidenceHistory => ({
  capsules: [],
  accumulator: createWireLeadAccumulator(),
  tally: { read: 0, evaluated: 0, unreadable: 0, hostGaps: 0 },
  wire: new Map(),
})

const WIRE_ROW_COUNTER = {
  hydrated: 'seam.lead.wire_rows_decoded',
  request_unreadable: 'seam.lead.explore_request_unreadable',
} as const satisfies Record<WireRowEvent, string>

/** `read` once, on first use; a throw is not kept. `drop` forgets the value. */
function kept<T>(read: () => T): { readonly get: () => T; readonly drop: () => void } {
  let held: { readonly value: T } | null = null
  return { get: () => (held ??= { value: read() }).value, drop: () => void (held = null) }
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
  const spelled = operations
    .filter(o => o.sources.includes('source_attested') && o.spelledInSource)
    .map(({ identity: { origin, operation } }) => ({
      ...{ origin, method: operation.method, pathTemplate: operation.template },
      provenance: 'source_attested' as const,
    }))
  return [...session.routes, ...spelled]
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
  history: () => RunEvidenceHistory = createRunEvidenceHistory,
): RunEvidence {
  const past = kept(history)
  const capsules = kept((): readonly CapsuleRow[] => {
    const held = past.get().capsules
    for (const { id, attemptIndex, snapshotJson } of storage.listKernelInputSnapshots(
      runId,
      held.at(-1)?.attemptIndex,
    ))
      held.push({ id, attemptIndex, snapshotJson })
    return held
  })
  const sealed = kept(() => sealedSelectionOf(capsules.get(), past.get()))
  const wire = kept((): readonly RunWireSummary[] => {
    const known = past.get()
    const rows = [
      ...streamRunWireSummaries(
        storage,
        runId,
        event => trace.count(WIRE_ROW_COUNTER[event]),
        known.wire,
      ),
    ]
    known.wire = new Map(rows.map(r => [r.id, r]))
    trace.count('seam.evidence.index_built')
    return rows
  })
  const flips = kept(() => authorityFlipReader(wire.get()))
  const universes = kept(() => new Map(wire.get().map(r => [r.id, r.forkId])))
  const rowUniverseOf: RowUniverseReader = id => universes.get().get(id)
  const declared = kept(() => declaredRouteReaderOf(routes()))
  const declaredRoute: DeclaredRouteReader = request => declared.get()(request)
  const forkScoped = new Set<string>()
  const readFlips: AuthorityFlipReader = facts => {
    const reach = flips.get()(facts)
    const [probe] = facts
    if (reach.kind === 'other_universe' && probe !== undefined) forkScoped.add(probe.exchangeId)
    return reach
  }
  let reader: KisExchangeReader | null = null

  function sealedSelectionOf(
    rows: readonly CapsuleRow[],
    { accumulator, tally }: RunEvidenceHistory,
  ): SealedSelection {
    // Its own reader: every shared body is fetched once, and none outlives the scan.
    const bodies = storage.createKisExchangeReader(runId)
    try {
      for (const { id, snapshotJson } of rows.slice(tally.read)) {
        const read = readKernelInputSnapshot(snapshotJson, bodies.read)
        if (read.ok) {
          accumulator.add({ id, snapshot: read.snapshot })
          if (read.snapshot.outcome === 'rejected') tally.evaluated += 1
          if (read.snapshot.custody === 'host_gap') tally.hostGaps += 1
        } else tally.unreadable += 1
        // Counted last: a row whose reading threw is read again.
        tally.read += 1
        trace.count('seam.evidence.capsules_decoded')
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

  // Both hold whole bodies, so they live for one planning pass: `release` drops them.
  const exchanges = kept(() => new Map<string, KisFact | null>())
  const snapshots = kept(() => new Map<string, KernelInputSnapshotV1 | null>())

  const readExchange = (id: string): KisFact | null =>
    readOnce(exchanges.get(), id, () => {
      const fact = universes.get().has(id) ? hydrateWireFact(storage, runId, id) : null
      return fact === null ? null : withRowUniverse(fact, rowUniverseOf)
    })

  /** The capsule beside the run's own reads that rank its principals (`dominatesOnWire`). */
  const ranked = (snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    withRunDominance(snapshot, {
      rows: wire.get(),
      readExchange,
      isFlipped: facts => flips.get()(facts).kind === 'flipped',
      readAlone: read => recordedReadsCapsuleOf(storage, runId, wire.get(), [read]),
    })

  function sealedSnapshotOf(kisSnapshotId: string): KernelInputSnapshotV1 | null {
    const row = capsules.get().find(r => r.id === kisSnapshotId)
    if (row === undefined) return null
    reader ??= storage.createKisExchangeReader(runId)
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    return read.ok ? withRowUniverses(read.snapshot, rowUniverseOf) : null
  }

  return {
    sealed: sealed.get,
    wire: wire.get,
    authority: {
      flips: readFlips,
      onForkScoped: probeExchangeId => void forkScoped.add(probeExchangeId),
      declaredRoute,
      windowGrants: { kind: 'pollute' },
    },
    readExchange,
    snapshotOf: ({ kisSnapshotId }) =>
      readOnce(snapshots.get(), kisSnapshotId, () => {
        const snapshot = sealedSnapshotOf(kisSnapshotId)
        return snapshot === null ? null : ranked(snapshot)
      }),
    forkScoped: () => forkScoped.size,
    release: () => {
      reader?.dispose()
      reader = null
      for (const part of [
        past,
        capsules,
        sealed,
        wire,
        flips,
        universes,
        declared,
        exchanges,
        snapshots,
      ])
        part.drop()
    },
  }
}
