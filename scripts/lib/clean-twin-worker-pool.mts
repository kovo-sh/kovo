/**
 * The kernel fuzzers' one `worker_threads` pool. The TP-invariance fuzzer (`scripts/kernel-tp-invariance-fuzzer.mts`)
 * queues its two sides and its noise families on it; in the clean-twin fuzzer (`scripts/kernel-clean-twin-fuzzer.mts`) the bounded
 * model checker's families, the Tier-B axiom check, the single-mutator fuzz shards, the persisted-replay shards and the
 * benign-noise families all queue FIFO on the same `W =
 * clamp(floor(cpus / 2), 2, 8)` workers, so each worker loads the kernel module graph once and the lanes overlap
 * instead of running serially on the main thread. A job is plain structured-clone data (seeds, fixtures, a family id);
 * a worker never recomputes another job's inputs.
 *
 * Workers start on demand: a submit that finds no idle worker starts one more, up to `W`, so a run's thread count follows
 * its queued work (a lone `--input` case never loads the kernel graph on threads it cannot use).
 *
 * Outcomes: a job's reply resolves its promise; a job that threw inside its worker rejects with {@link PoolJobThrew}
 * (a deterministic harness / fixture fault: the CLI exits 2, exactly as when the lane ran on the main thread); a worker
 * that cannot start, errors or exits fails the whole pool, and every in-flight and queued job rejects with that infra
 * fault (the CLI exits 75: no verdict, never a blame) and every worker is terminated. `close()` (the CLI's `finally`)
 * drains instead: each worker gets a {@link PoolClose} and ends itself with `process.exit(0)`, so its `process` `exit`
 * hooks run (a terminated worker skips them: the gate unit tracer's exit handshake never lands and the unit that ran
 * the pool is uncacheable, `worker_or_child_no_handshake:exit`).
 */
import { flushCompileCache } from 'node:module'
import { availableParallelism } from 'node:os'
import { Worker } from 'node:worker_threads'

import type { BmcFamilyId, BmcSuiteReport, BmcTier } from './clean-twin-bmc.mts'
import type { CorpusPin } from './clean-twin-corpus-seeds.mts'
import type { FuzzFixture, FuzzReport } from './clean-twin-mutator.mts'
import type { NoiseLane } from './clean-twin-noise-lane.mts'
import type { PersistedPlan, PersistedReport } from './clean-twin-persisted-lane.mts'
import type { ModelSeed } from './clean-twin-model-cells.mts'
import type { TierBReport } from './clean-twin-tierb-axioms.mts'
import type { Fixture, FuzzOptions, FuzzRun } from './tp-invariance-engine.mts'

/** `tierBCheck` over one seed (`runTierBShards` in `clean-twin-tierb-axioms.mts`); a `full` plan also stores every edit. */
export interface TierBJob {
  readonly kind: 'tierb'
  readonly seeds: readonly ModelSeed[]
  readonly persisted: PersistedPlan['kind']
}

/** `fuzzCleanTwins(fixtures, evaluateFuzzSubject)` over one contiguous fixture shard, storing what `persisted` draws. */
export interface FuzzJob {
  readonly kind: 'fuzz'
  readonly fixtures: readonly FuzzFixture[]
  readonly persisted: PersistedPlan
}

/** `persistedPins` over one contiguous shard of the recorded sealer pins. */
export interface PersistedJob {
  readonly kind: 'persisted'
  readonly pins: readonly CorpusPin[]
}

/** Which readings of a capsule the noise lane joins: the in-memory entrypoints, or those and the stored capsule's. */
export type NoiseObserver = 'in_memory' | 'with_persisted'

/** `runNoiseLane` with every noise mutator over the pins of one proof family. */
export interface NoiseJob {
  readonly kind: 'noise'
  readonly observer: NoiseObserver
  readonly pins: readonly CorpusPin[]
  readonly seed: number
  readonly exhaustive: boolean
}

/** `runBmcSuite` over the one registered family `family` (its spec holds functions, so only its id is shipped). */
export interface BmcJob {
  readonly kind: 'bmc'
  readonly family: BmcFamilyId
  readonly tier: BmcTier
}

/** `runFuzz` through the untouched kernel over one side's corpus fixtures (`runFuzzOnPool`). */
export interface TpInvarianceJob {
  readonly kind: 'tp_invariance'
  readonly fixtures: readonly Fixture[]
  readonly opts: FuzzOptions
}

export type PoolJob = TierBJob | FuzzJob | PersistedJob | NoiseJob | BmcJob | TpInvarianceJob

/** The pool's last message to a worker: end the thread with `process.exit(0)` (its `exit` hooks run). */
export interface PoolClose {
  readonly kind: 'close'
}

/** Every message a pool worker receives. */
export type PoolMessage = PoolJob | PoolClose

/** One fuzz pass: its in-memory report, and what its stored capsules said. */
export interface FuzzShardReport {
  readonly fuzz: FuzzReport
  readonly persisted: PersistedReport
}

/** Each job kind's reply value. */
export interface PoolReplies {
  readonly tierb: TierBReport
  readonly fuzz: FuzzShardReport
  readonly persisted: PersistedReport
  readonly noise: NoiseLane
  readonly bmc: BmcSuiteReport
  readonly tp_invariance: FuzzRun
}

/** A worker's one message per job: the job's value, or the message of the throw that ended it. */
export type PoolReply =
  | { readonly kind: 'ok'; readonly value: PoolReplies[PoolJob['kind']] }
  | { readonly kind: 'threw'; readonly message: string }

/** A job threw inside its worker (deterministic: the same job throws again), as opposed to a dead worker. */
export class PoolJobThrew extends Error {}

export interface CleanTwinPool {
  readonly size: number
  readonly submit: <K extends PoolJob['kind']>(
    job: Extract<PoolJob, { readonly kind: K }>,
  ) => Promise<PoolReplies[K]>
  readonly close: () => Promise<void>
}

/** Jobs a lane splits into per pool worker: the queue's load-balancing granularity (a shape, not a ceiling). */
const JOBS_PER_WORKER = 4

/** The pool size for `cpus` logical CPUs: half of them, at least 2, at most 8. */
const poolSize = (cpus: number): number => Math.min(8, Math.max(2, Math.floor(cpus / 2)))

/** `count` items as contiguous `[from, to)` ranges, `JOBS_PER_WORKER` per pool worker (none when `count` is 0). */
export function shardRanges(count: number, workers: number): { from: number; to: number }[] {
  const per = Math.ceil(count / (workers * JOBS_PER_WORKER))
  const ranges: { from: number; to: number }[] = []
  for (let from = 0; from < count; from += per)
    ranges.push({ from, to: Math.min(count, from + per) })
  return ranges
}

const WORKER_URL = new URL('./clean-twin-property-worker.mts', import.meta.url)

interface Pending {
  readonly job: PoolJob
  readonly resolve: (value: PoolReplies[PoolJob['kind']]) => void
  readonly reject: (err: Error) => void
}

/** A pool of at most `size` workers, each started when a queued job finds no idle one; jobs queue FIFO. */
export function createCleanTwinPool(
  size: number = poolSize(availableParallelism()),
): CleanTwinPool {
  const workers: Worker[] = []
  const exits: Promise<void>[] = []
  const idle: Worker[] = []
  const busy = new Map<Worker, Pending>()
  const queue: Pending[] = []
  let ended: Error | null = null
  let closing = false
  const end = (err: Error): void => {
    if (ended !== null) return
    ended = err
    for (const p of [...busy.values(), ...queue.splice(0)]) p.reject(err)
    busy.clear()
    idle.length = 0
    for (const w of workers) void w.terminate()
  }
  const start = (): void => {
    // This thread already compiled the kernel graph a worker loads, but Node persists it only at exit: write it out
    // before the first worker, or every worker of a cold checkout strips and compiles the same modules again.
    if (workers.length === 0) flushCompileCache()
    const w = new Worker(WORKER_URL)
    workers.push(w)
    idle.push(w)
    w.on('message', (reply: PoolReply) => {
      const p = busy.get(w)
      if (p === undefined) return end(new Error('clean-twin pool worker replied without a job'))
      busy.delete(w)
      if (reply.kind === 'ok') p.resolve(reply.value)
      else p.reject(new PoolJobThrew(reply.message))
      idle.push(w)
      dispatch()
    })
    w.once('error', end)
    exits.push(
      new Promise(resolve =>
        w.once('exit', code => {
          // A drained worker exits on its own after `close()`; any other exit is a dead worker.
          if (!closing) end(new Error(`clean-twin pool worker exited ${code} without a report`))
          resolve()
        }),
      ),
    )
  }
  const dispatch = (): void => {
    while (queue.length > idle.length && workers.length < size) start()
    for (let w = idle.shift(); w !== undefined; w = idle.shift()) {
      const p = queue.shift()
      if (p === undefined) return void idle.unshift(w)
      try {
        w.postMessage(p.job)
        busy.set(w, p)
      } catch (err) {
        // A job that cannot be cloned never reaches a worker: a deterministic fault of that job alone.
        idle.unshift(w)
        p.reject(
          new PoolJobThrew(`unclonable job: ${err instanceof Error ? err.message : String(err)}`),
        )
      }
    }
  }
  return {
    size,
    submit: <K extends PoolJob['kind']>(job: Extract<PoolJob, { readonly kind: K }>) =>
      new Promise<PoolReplies[K]>((resolve, reject) => {
        if (ended !== null) return reject(ended)
        // The reply crossed the thread boundary as the value the worker computed for this job kind.
        queue.push({ job, resolve: v => resolve(v as PoolReplies[K]), reject })
        dispatch()
      }),
    close: async () => {
      if (ended === null) {
        closing = true
        ended = new Error('clean-twin pool closed')
        for (const p of queue.splice(0)) p.reject(ended)
        // Queued behind any in-flight job: that job still replies, then its worker drains and exits.
        for (const w of workers) w.postMessage({ kind: 'close' } satisfies PoolMessage)
      }
      await Promise.all(exits)
    },
  }
}
