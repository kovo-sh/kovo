/**
 * Seeded clean-twin property fuzzer (`$0`, deterministic, `worker_threads`): `worlds` random worlds over the corpus
 * causal seeds (`clean-twin-corpus-seeds.mts`). World `w` draws its own `mulberry32` stream from `(seed, w)` (so a
 * verdict never depends on the worker count or partition), picks one seed that confirms on its evaluator, stacks
 * 1–3 distinct mutators from `CLEAN_TWIN_MUTATORS` that apply to that seed, and replays the stacked mutant through one
 * untouched kernel entrypoint (`evaluateCausalProof` on even worlds, `evaluateSnapshot` on odd ones). Every mutator
 * rewrites a confirming TP into a clean-twin FP shape, so a stack of them is a clean twin too: a confirming stacked
 * mutant is an FP counterexample, auto-shrunk greedily to the minimal mutator chain that still confirms.
 *
 * Workers: `W = clamp(floor(cpus / 2), 2, 8)` threads, each handed a contiguous world range and the serialized seeds
 * through `workerData` (0 worker disk I/O beyond module load); the main thread keeps running the model checker
 * meanwhile (`scripts/kernel-clean-twin-fuzzer.mts`).
 */
import { availableParallelism } from 'node:os'
import { Worker } from 'node:worker_threads'

import { CLEAN_TWIN_MUTATORS, type FuzzFixture, type MutatorName } from './clean-twin-mutator.mts'
import { MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'

/** The stack depths a world draws from: 1..STACK_DEPTHS mutators (a world-shape parameter, not a ceiling). */
const STACK_DEPTHS = 3

/** One confirming stacked mutant: the world that drew it, its chain, and the greedy minimal chain that confirms. */
interface PropertyWitness {
  readonly world: number
  readonly fixture: string
  readonly evaluator: string
  readonly chain: readonly MutatorName[]
  readonly shrunk: readonly MutatorName[]
}

/** What one world range measured (a worker's reply; the merged report adds the run parameters). */
interface PropertyShard {
  /** Worlds that replayed a stacked mutant (>= 1 mutator applied). */
  readonly applied: number
  /** Worlds with no confirming seed or no applicable mutator on their evaluator (nothing to replay). */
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

/** The worker's `workerData`: the serialized seeds and its world range `[from, to)` of the run `seed`. */
export interface PropertyJob {
  readonly fixtures: readonly FuzzFixture[]
  readonly seed: number
  readonly from: number
  readonly to: number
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

/** The pool size for `cpus` logical CPUs: half of them, at least 2, at most 8. */
const propertyWorkerCount = (cpus: number): number => Math.min(8, Math.max(2, Math.floor(cpus / 2)))

/** Apply `chain` in order from `subject`; null when any link no longer applies (the chain is not replayable). */
function replayChain(subject: FuzzSubject, chain: readonly MutatorName[]): FuzzSubject | null {
  let s = subject
  for (const name of chain) {
    const m = CLEAN_TWIN_MUTATORS.find(x => x.name === name)
    const r = m?.mutate(s)
    if (r === undefined || !r.applied) return null
    s = r.mutated
  }
  return s
}

/** Greedy shrink: drop each link whose removal still replays and still confirms, until no link can go. */
function shrinkChain(
  subject: FuzzSubject,
  chain: readonly MutatorName[],
  confirms: (s: FuzzSubject) => boolean,
): MutatorName[] {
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
 * Run worlds `[job.from, job.to)` in this thread (the worker body). Per-seed baselines and single-mutator
 * applicability are computed once per thread, lazily, and shared by every world drawing that seed.
 */
export function runWorldRange(job: PropertyJob): PropertyShard {
  const { fixtures } = job
  const baselines = MODEL_EVALUATORS.map(e =>
    fixtures.flatMap((f, i) => (e.evaluate(f.subject).confirmed ? [i] : [])),
  )
  const applicable = new Map<number, number[]>()
  const applicableOf = (i: number): number[] => {
    let hit = applicable.get(i)
    if (hit === undefined) {
      const subject = fixtures[i]!.subject
      hit = CLEAN_TWIN_MUTATORS.flatMap((m, k) => (m.mutate(subject).applied ? [k] : []))
      applicable.set(i, hit)
    }
    return hit
  }
  const depths = Array.from({ length: STACK_DEPTHS }, () => 0)
  const counterexamples: PropertyWitness[] = []
  let applied = 0
  let vacant = 0
  for (let w = job.from; w < job.to; w++) {
    const rng = worldRng(job.seed, w)
    const evaluator = MODEL_EVALUATORS[w % MODEL_EVALUATORS.length]!
    const pool = baselines[w % MODEL_EVALUATORS.length]!
    const index = pool[Math.floor(rng() * pool.length)]
    const candidates = index === undefined ? [] : [...applicableOf(index)]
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
    const chain: MutatorName[] = []
    for (const m of candidates.slice(0, k).map(c => CLEAN_TWIN_MUTATORS[c]!)) {
      const r = m.mutate(subject)
      if (!r.applied) continue // an earlier link removed this mutator's precondition: the stack is shallower
      subject = r.mutated
      chain.push(m.name)
    }
    applied++
    depths[chain.length - 1]!++
    const confirms = (s: FuzzSubject): boolean => evaluator.evaluate(s).confirmed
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

const WORKER_URL = new URL('./clean-twin-property-worker.mts', import.meta.url)

function runWorker(job: PropertyJob): Promise<PropertyShard> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(WORKER_URL, { workerData: job })
    let reply: PropertyShard | null = null
    worker.once('message', (m: PropertyShard) => (reply = m))
    worker.once('error', reject)
    worker.once('exit', code =>
      reply !== null && code === 0
        ? resolve(reply)
        : reject(
            new Error(`property worker [${job.from}, ${job.to}) exited ${code} without a report`),
          ),
    )
  })
}

/**
 * `worlds` seeded worlds over `fixtures`, split into contiguous ranges over the worker pool; the merged report lists
 * every counterexample in world order. A worker crash rejects (the CLI exits 75: no verdict, never a blame).
 */
export async function runPropertyWorlds(
  fixtures: readonly FuzzFixture[],
  opts: { readonly worlds: number; readonly seed: number },
): Promise<PropertyReport> {
  const workers = propertyWorkerCount(availableParallelism())
  const per = Math.ceil(opts.worlds / workers)
  const jobs: PropertyJob[] = []
  for (let from = 0; from < opts.worlds; from += per)
    jobs.push({ fixtures, seed: opts.seed, from, to: Math.min(opts.worlds, from + per) })
  const shards = await Promise.all(jobs.map(runWorker))
  return {
    worlds: opts.worlds,
    seed: opts.seed,
    workers: jobs.length,
    applied: shards.reduce((n, s) => n + s.applied, 0),
    vacant: shards.reduce((n, s) => n + s.vacant, 0),
    depths: Array.from({ length: STACK_DEPTHS }, (_, d) =>
      shards.reduce((n, s) => n + (s.depths[d] ?? 0), 0),
    ),
    counterexamples: shards.flatMap(s => s.counterexamples),
  }
}
