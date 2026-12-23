/**
 * Seeded clean-twin property fuzzer (`$0`, deterministic, `worker_threads`): `worlds` random worlds over the corpus
 * causal seeds (`clean-twin-corpus-seeds.mts`). World `w` draws its own `mulberry32` stream from `(seed, w)` (so a
 * verdict never depends on the worker count or partition), picks one seed that confirms on its evaluator, stacks
 * 1–3 distinct `CLEAN_TWIN_MUTATORS` entries (a parameterized mutator is one per point) that apply to that seed, and replays the stacked mutant through one
 * untouched kernel entrypoint (`evaluateCausalProof` on even worlds, `evaluateSnapshot` on odd ones). Every mutator
 * rewrites a confirming TP into a clean-twin FP shape, so a stack of them is a clean twin too: a confirming stacked
 * mutant is an FP counterexample, auto-shrunk greedily to the minimal mutator chain that still confirms.
 *
 * Pool: the main thread computes the {@link WorldTables} (per-evaluator confirming seeds, per-seed applicable mutators)
 * exactly once while the pool runs earlier jobs (`clean-twin-worker-pool.mts`), then queues contiguous world chunks, each
 * carrying the serialized seeds and the tables (0 worker disk I/O, 0 recomputed baselines or applicability probes).
 */
import { isDeepStrictEqual } from 'node:util'

import { CLEAN_TWIN_MUTATORS, type FuzzFixture, mutatorLabel } from './clean-twin-mutator.mts'
import { MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'
import { type CleanTwinPool, PoolJobThrew, shardRanges } from './clean-twin-worker-pool.mts'

/** The stack depths a world draws from: 1..STACK_DEPTHS mutators (a world-shape parameter, not a ceiling). */
const STACK_DEPTHS = 3

/** One confirming stacked mutant: the world that drew it, its chain, and the greedy minimal chain that confirms. */
interface PropertyWitness {
  readonly world: number
  readonly fixture: string
  readonly evaluator: string
  /** Registry labels (`mutatorLabel`), in stacking order. */
  readonly chain: readonly string[]
  readonly shrunk: readonly string[]
}

/** What one world range measured (a worker's reply; the merged report adds the run parameters). */
export interface PropertyShard {
  /** Worlds that replayed a stacked mutant (>= 1 mutator applied). */
  readonly applied: number
  /** Worlds that replayed no mutant: no confirming seed or applicable mutator, or a stack that restored its seed. */
  readonly vacant: number
  /** `depths[d - 1]`: worlds whose replayed chain stacked `d` mutators. */
  readonly depths: readonly number[]
  readonly counterexamples: readonly PropertyWitness[]
}

export interface PropertyReport extends PropertyShard {
  readonly worlds: number
  readonly seed: number
  readonly workers: number
}

/** The per-seed facts every world reads, computed once on the main thread and shipped to every worker. */
export interface WorldTables {
  /** `baselines[e]`: the indices of the fixtures that confirm on `MODEL_EVALUATORS[e]`, ascending. */
  readonly baselines: readonly (readonly number[])[]
  /** `applicable[i]`: the `CLEAN_TWIN_MUTATORS` indices that apply to fixture `i` alone, ascending. */
  readonly applicable: readonly (readonly number[])[]
}

/** A world chunk job: the serialized seeds, their precomputed tables and its world range `[from, to)`. */
export interface PropertyJob {
  readonly kind: 'worlds'
  readonly fixtures: readonly FuzzFixture[]
  readonly tables: WorldTables
  readonly seed: number
  readonly from: number
  readonly to: number
}

/**
 * The {@link WorldTables} of `fixtures`: each baseline verdict and each single-mutator application, exactly once. A
 * mutator that throws here is the same deterministic harness fault as a job that throws inside a pool worker, so it
 * rethrows as {@link PoolJobThrew} (CLI exit 2), never a plain error the CLI reads as a dead worker (exit 75).
 */
export function worldTables(fixtures: readonly FuzzFixture[]): WorldTables {
  const applies = (m: (typeof CLEAN_TWIN_MUTATORS)[number], f: FuzzFixture): boolean => {
    try {
      return m.mutate(f.subject).applied
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      throw new PoolJobThrew(`${why} (mutator ${mutatorLabel(m)} on ${f.fixture})`, { cause: err })
    }
  }
  return {
    baselines: MODEL_EVALUATORS.map(e =>
      fixtures.flatMap((f, i) => (e.evaluate(f.subject).confirmed ? [i] : [])),
    ),
    applicable: fixtures.map(f =>
      CLEAN_TWIN_MUTATORS.flatMap((m, k) => (applies(m, f) ? [k] : [])),
    ),
  }
}

/** `mulberry32`: a 32-bit seeded PRNG yielding uniform floats in `[0, 1)`. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** World `w`'s own stream: independent of which worker runs it. */
const worldRng = (seed: number, w: number): (() => number) =>
  mulberry32((seed ^ Math.imul(w + 1, 0x9e3779b1)) >>> 0)

/** Apply `chain` in order from `subject`; null when any link no longer applies (the chain is not replayable). */
function replayChain(subject: FuzzSubject, chain: readonly string[]): FuzzSubject | null {
  let s = subject
  for (const label of chain) {
    const m = CLEAN_TWIN_MUTATORS.find(x => mutatorLabel(x) === label)
    const r = m?.mutate(s)
    if (r === undefined || !r.applied) return null
    s = r.mutated
  }
  return s
}

/** Greedy shrink: drop each link whose removal still replays and still confirms, until no link can go. */
function shrinkChain(
  subject: FuzzSubject,
  chain: readonly string[],
  confirms: (s: FuzzSubject) => boolean,
): string[] {
  let cur = [...chain]
  for (let changed = true; changed && cur.length > 1;) {
    changed = false
    for (let i = 0; i < cur.length && cur.length > 1; i++) {
      const next = cur.filter((_, j) => j !== i)
      const mutant = replayChain(subject, next)
      if (mutant !== null && confirms(mutant)) {
        cur = next
        changed = true
        break
      }
    }
  }
  return cur
}

/**
 * Run worlds `[job.from, job.to)` in this thread (the worker body) over the job's precomputed {@link WorldTables}: a
 * worker never re-evaluates a seed baseline nor re-probes single-mutator applicability.
 */
export function runWorldRange(job: PropertyJob): PropertyShard {
  const { fixtures, tables } = job
  const depths = Array.from({ length: STACK_DEPTHS }, () => 0)
  const counterexamples: PropertyWitness[] = []
  let applied = 0
  let vacant = 0
  for (let w = job.from; w < job.to; w++) {
    const rng = worldRng(job.seed, w)
    const evaluator = MODEL_EVALUATORS[w % MODEL_EVALUATORS.length]!
    const pool = tables.baselines[w % MODEL_EVALUATORS.length]!
    const index = pool[Math.floor(rng() * pool.length)]
    const candidates = index === undefined ? [] : [...tables.applicable[index]!]
    if (index === undefined || candidates.length === 0) {
      vacant++
      continue
    }
    const k = 1 + Math.floor(rng() * STACK_DEPTHS)
    for (let i = candidates.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1))
      ;[candidates[i], candidates[j]] = [candidates[j]!, candidates[i]!]
    }
    const seed = fixtures[index]!
    let subject = seed.subject
    const chain: string[] = []
    for (const m of candidates.slice(0, k).map(c => CLEAN_TWIN_MUTATORS[c]!)) {
      const r = m.mutate(subject)
      if (!r.applied) continue // an earlier link removed this mutator's precondition: the stack is shallower
      subject = r.mutated
      chain.push(mutatorLabel(m))
    }
    // Two links may undo each other (one cookie-jar swap applied twice): the stack is then the seed itself, a true
    // positive that rightly confirms, so neither the world nor a shrink step may read it as a mutant.
    const mutant = (s: FuzzSubject): boolean => !isDeepStrictEqual(s, seed.subject)
    if (!mutant(subject)) {
      vacant++
      continue
    }
    applied++
    depths[chain.length - 1]!++
    const confirms = (s: FuzzSubject): boolean => evaluator.evaluate(s).confirmed && mutant(s)
    if (!confirms(subject)) continue
    counterexamples.push({
      world: w,
      fixture: seed.fixture,
      evaluator: evaluator.name,
      chain,
      shrunk: shrinkChain(seed.subject, chain, confirms),
    })
  }
  return { applied, vacant, depths, counterexamples }
}

/**
 * `worlds` seeded worlds over `fixtures`, split into contiguous chunks queued on `pool`; the merged report lists every
 * counterexample in world order. The tables are computed here, synchronously, while the pool runs earlier jobs. A
 * mutator throw while building them rejects as {@link PoolJobThrew} (the CLI exits 2, a blame); a dead worker rejects
 * plainly (the CLI exits 75: no verdict, never a blame).
 */
export async function runPropertyWorlds(
  pool: CleanTwinPool,
  fixtures: readonly FuzzFixture[],
  opts: { readonly worlds: number; readonly seed: number },
): Promise<PropertyReport> {
  const tables = worldTables(fixtures)
  const shards = await Promise.all(
    shardRanges(opts.worlds, pool.size).map(r =>
      pool.submit({ kind: 'worlds', fixtures, tables, seed: opts.seed, ...r }),
    ),
  )
  return {
    worlds: opts.worlds,
    seed: opts.seed,
    workers: pool.size,
    applied: shards.reduce((n, s) => n + s.applied, 0),
    vacant: shards.reduce((n, s) => n + s.vacant, 0),
    depths: Array.from({ length: STACK_DEPTHS }, (_, d) =>
      shards.reduce((n, s) => n + (s.depths[d] ?? 0), 0),
    ),
    counterexamples: shards.flatMap(s => s.counterexamples),
  }
}
