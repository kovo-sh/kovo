/**
 * FUZZER-10X-RECALL (a): the unified, fail-closed seed pool for the `$0` C103 recall-killer fuzzer
 * (`scripts/c103-recall-killer-fuzzer.mts`).
 *
 * Three seed sources, each yielding plain {@link ScenarioEntry} records the real-seam twin-cell spine runs unchanged
 * (`createSeamPool` -> real `RequestBroker` -> `HostFactLog` -> `createCodingProveHost` -> the untouched kernel):
 *
 *   registry       every settled (`settledVulnOf`), runnable `tests/parity/tp-scenarios/*.json` record plus every settled, runnable
 *                  auto-discovered C103 web archetype (`web-archetypes/*.ts`).
 *   quirkDerived   the covering-array neighbours of every registry seed: the same substrate (same route, principals,
 *                  clean deltas and status) re-projected onto each other PK shape and each other wire level the
 *                  record spine serves, one axis at a time.
 *   cassetteDerived  real-OSS Proof-GT cassettes (optional, off-git): each non-decoy case is replayed through the
 *                  untouched kernel (`replayCassette`), projected onto the closed scenario vocabulary
 *                  (`projectKisToScenario`) and realized on the registry substrate serving the same flaw shape
 *                  (`realizeScenario`); only kernel-confirmed (`active`) projections become seeds.
 *
 * Fail-closed invariant: every returned seed re-enters through the sole codec authority (`decodeTpScenarioBytes` on its
 * canonical bytes under its own body hash), is settled, and has a runnable record recipe; anything else is dropped into
 * `skipped` with a closed reason. No verdict is synthesized here: the fuzzer still baselines every seed through the
 * strict twin-cell judge (vuln confirms, clean is a non-vacuous kernel rejection) and skips baseline misses.
 */
import { existsSync } from 'node:fs'
import { realizeScenario } from '../../../scripts/proof-gt-distill.mts'
import { projectKisToScenario } from '../../../scripts/lib/kis-shape.mts'
import { readProofGtCassettes, replayCassette } from '../../../scripts/lib/proof-gt-cassette.mts'
import {
  bodyHash16,
  decodeTpScenarioBytes,
  PK_SHAPES,
  serializeCanonical,
  type WireLevels,
} from '../../../scripts/lib/tp-scenario.ts'
import { scenariosOf, type Substrate } from '../quirk-kit/substrates/contract.ts'
import { passingCandidates } from './recall-killer-mutators.ts'
import { loadScenarioCatalog, recipeOf, type ScenarioEntry, settledVulnOf } from './record-cell.ts'
import { loadWebArchetypes } from './web-archetype.ts'

export interface ExpandedSeedPoolOptions {
  /** Proof-GT cassette file / directory; absent on disk => zero cassette seeds. `undefined` => no cassette source. */
  readonly cassettesPath?: string
  /** Include auto-discovered web archetypes in the registry source (default `true`). */
  readonly includeArchetypes?: boolean
  /** Include covering-array neighbours of every registry seed (default `true`). */
  readonly includeQuirkSeeds?: boolean
}

export type SeedOrigin = 'registry' | 'quirkDerived' | 'cassetteDerived'

export interface SkippedSeed {
  readonly id: string
  readonly reason: string
}

export interface ExpandedSeedPool {
  /** Deduplicated by stem; deterministic order (registry, then quirk-derived, then cassette-derived; stem within). */
  readonly seeds: readonly ScenarioEntry[]
  /** The source that first contributed each seed stem. */
  readonly origins: ReadonlyMap<string, SeedOrigin>
  readonly counts: {
    readonly registry: number
    readonly quirkDerived: number
    readonly cassetteDerived: number
    readonly total: number
    readonly skippedInvalid: number
  }
  readonly skipped: readonly SkippedSeed[]
}

/** Wire levels the record spine serves per axis (mirrors `recipeOf`'s runnable gate; anything else is skipped). */
const SPINE_WIRE_LEVELS = {
  createStyle: ['form-urlencoded', 'json'],
  denialShape: ['ok-empty', 'ok-error-envelope', 'status-403', 'status-404'],
  idEcho: ['body', 'location-header'],
  idLocation: ['canonical', 'format-suffix', 'header', 'nested-tenant', 'query'],
} as const satisfies { readonly [A in keyof WireLevels]-?: readonly NonNullable<WireLevels[A]>[] }

/** Why a candidate cannot be a seed, or `null` when it is a valid, runnable, `active` scenario record. */
export function seedRejection(entry: ScenarioEntry): string | null {
  const stem = bodyHash16(entry.scenario)
  if (stem !== entry.stem) return `stem_mismatch:${stem}`
  const decoded = decodeTpScenarioBytes(
    stem,
    new TextEncoder().encode(serializeCanonical(entry.scenario)),
  )
  if (!decoded.ok) return `codec_refused:${decoded.error.code}`
  if (settledVulnOf(decoded.scenario) === null) return `status_${decoded.scenario.status.kind}`
  const recipe = recipeOf(entry)
  return recipe.kind === 'runnable' ? null : `unsupported:${recipe.reason}`
}

const byStem = (a: ScenarioEntry, b: ScenarioEntry): number =>
  a.stem < b.stem ? -1 : a.stem > b.stem ? 1 : 0

async function registrySeeds(includeArchetypes: boolean): Promise<ScenarioEntry[]> {
  const registry = passingCandidates(loadScenarioCatalog())
  if (!includeArchetypes) return registry
  const archetypes = (await loadWebArchetypes()).map(a => a.entry)
  return [...registry, ...passingCandidates(archetypes)]
}

/** One substrate projection (single wire level set, single PK shape) as a scenario entry. */
function projectionEntry(base: Substrate, wire: WireLevels, pk: Substrate['pk'][number]) {
  const substrate: Substrate = { ...base, wire: [wire], pk: [pk] }
  const [scenario] = scenariosOf(substrate)
  if (scenario === undefined) throw new Error('recall-fuzzer-seeds: empty projection')
  return {
    stem: bodyHash16(scenario),
    scenario,
    source: { model: 'access', substrate },
  } satisfies ScenarioEntry
}

/** Single-axis covering neighbours (PK shape, then each declared wire axis) of one registry seed. */
export function quirkNeighbours(seed: ScenarioEntry): ScenarioEntry[] {
  if (seed.source.model !== 'access') return []
  const base = seed.source.substrate
  const { wire, pk } = seed.scenario
  const out: ScenarioEntry[] = []
  for (const alt of PK_SHAPES) if (alt !== pk) out.push(projectionEntry(base, wire, alt))
  for (const axis of Object.keys(SPINE_WIRE_LEVELS) as (keyof typeof SPINE_WIRE_LEVELS)[]) {
    if (wire[axis] === undefined) continue
    for (const level of SPINE_WIRE_LEVELS[axis])
      if (level !== wire[axis]) out.push(projectionEntry(base, { ...wire, [axis]: level }, pk))
  }
  return out
}

interface CassetteHarvest {
  readonly entries: ScenarioEntry[]
  readonly skipped: SkippedSeed[]
}

/** Cassette-derived seeds; ids are positional (`cassette#<n>`): case ids / app slugs never leave the private report. */
function cassetteSeeds(path: string): CassetteHarvest {
  const entries: ScenarioEntry[] = []
  const skipped: SkippedSeed[] = []
  readProofGtCassettes(path).forEach((cassette, i) => {
    if (cassette.isDecoy) return
    const id = `cassette#${i}`
    let replay
    try {
      replay = replayCassette(cassette)
    } catch (err) {
      skipped.push({ id, reason: `replay_failed:${err instanceof Error ? err.name : 'unknown'}` })
      return
    }
    if (replay.verdict.kind !== 'confirmed') {
      skipped.push({ id, reason: `replay_${replay.verdict.kind}` })
      return
    }
    const projected = projectKisToScenario(replay.snapshot, replay.verdict)
    if (projected.kind === 'unmapped') {
      skipped.push({ id, reason: `unmapped:${projected.axis}` })
      return
    }
    const realized = realizeScenario(projected.scenario)
    if (realized.kind === 'unrealized') {
      skipped.push({ id, reason: realized.outcome })
      return
    }
    entries.push(realized.entry)
  })
  return { entries, skipped }
}

/**
 * Load the expanded recall-killer seed pool. Every returned seed passed {@link seedRejection}; the fuzzer still
 * baselines each one through the strict twin-cell judge before mutating it.
 */
export async function loadExpandedRecallSeeds(
  options: ExpandedSeedPoolOptions = {},
): Promise<ExpandedSeedPool> {
  const { cassettesPath, includeArchetypes = true, includeQuirkSeeds = true } = options
  const origins = new Map<string, SeedOrigin>()
  const seeds: ScenarioEntry[] = []
  const skipped: SkippedSeed[] = []
  const counts = { registry: 0, quirkDerived: 0, cassetteDerived: 0 }
  const admit = (origin: SeedOrigin, candidates: readonly ScenarioEntry[]): void => {
    for (const entry of [...candidates].sort(byStem)) {
      if (origins.has(entry.stem)) continue
      const reason = seedRejection(entry)
      if (reason !== null) {
        if (!skipped.some(s => s.id === entry.stem)) skipped.push({ id: entry.stem, reason })
        continue
      }
      origins.set(entry.stem, origin)
      seeds.push(entry)
      counts[origin] += 1
    }
  }
  const registry = await registrySeeds(includeArchetypes)
  admit('registry', registry)
  if (includeQuirkSeeds)
    admit(
      'quirkDerived',
      registry.flatMap(seed => quirkNeighbours(seed)),
    )
  if (cassettesPath !== undefined && existsSync(cassettesPath)) {
    const harvest = cassetteSeeds(cassettesPath)
    skipped.push(...harvest.skipped)
    admit('cassetteDerived', harvest.entries)
  }
  return {
    seeds,
    origins,
    counts: { ...counts, total: seeds.length, skippedInvalid: skipped.length },
    skipped,
  }
}
