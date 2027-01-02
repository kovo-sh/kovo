/**
 * `worker_threads` body of the clean-twin fuzzer's pool (`clean-twin-worker-pool.mts`): answers every `PoolJob`
 * message with exactly one `PoolReply` — the Tier-B axiom check's report over the job's seed, one bounded-model-checker
 * family's report, or a fuzz, persisted-replay, benign-noise or TP-invariance shard's report. It reads no disk but the
 * modules a `bmc` or `tp_invariance` job loads, and recomputes no other job's inputs; a job that throws replies `threw` (a deterministic fault), so only a dead worker is an infra
 * fault. Messages are handled strictly in order, so a `close` never cuts off an earlier job's reply. The pool's `close`
 * message ends the thread with `process.exit(0)`: its `process` `exit` hooks run (the gate unit tracer's exit
 * handshake), but a natural exit's `beforeExit` work does not. A worker inherits its parent's `--import` preloads, so a
 * test's leak-detector preload starts a `node:test` root in the worker too, and a worker that left its event loop to
 * drain (`port.close()`) printed that root's report into the parent test's TAP stream.
 */
import { parentPort } from 'node:worker_threads'

import { loadBmcFamilies } from './clean-twin-bmc-registry.mts'
import { runBmcSuite } from './clean-twin-bmc.mts'
import { IN_MEMORY_EVALUATORS, MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from './clean-twin-fuzz-shards.mts'
import { fuzzCleanTwins, NOISE_PRESERVE_MUTATORS } from './clean-twin-mutator.mts'
import { noiseSeedOf, runNoiseLane } from './clean-twin-noise-lane.mts'
import { type Observation, observeCapsule, observePersisted } from './clean-twin-obligation.mts'
import { persistedPins, recordPersisted } from './clean-twin-persisted-lane.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'
import { tierBCheck } from './clean-twin-tierb-axioms.mts'
import type { PoolJob, PoolMessage, PoolReplies, PoolReply } from './clean-twin-worker-pool.mts'
import { assertNever } from '../../src/shared/run-status.ts'

async function runJob(job: PoolJob): Promise<PoolReplies[PoolJob['kind']]> {
  switch (job.kind) {
    case 'tierb':
      return tierBCheck(
        job.seeds,
        job.persisted === 'full' ? MODEL_EVALUATORS : IN_MEMORY_EVALUATORS,
      )
    case 'fuzz': {
      const recorder = recordPersisted(job.persisted, evaluateFuzzSubject)
      const fuzz = fuzzCleanTwins(job.fixtures, recorder.evaluate)
      return { fuzz, persisted: recorder.report() }
    }
    case 'persisted':
      return persistedPins(job.pins)
    case 'noise': {
      const seeds = job.pins.map(p => noiseSeedOf(p.caseId, p.pin))
      const observeAll = (s: FuzzSubject, causalProof: Observation | null) => [
        ...observeCapsule(s, causalProof),
        observePersisted(s),
      ]
      const observer = job.observer === 'in_memory' ? observeCapsule : observeAll
      return runNoiseLane(seeds, NOISE_PRESERVE_MUTATORS, observer, job)
    }
    case 'bmc': {
      const specs = (await loadBmcFamilies()).filter(f => f.id === job.family)
      if (specs.length !== 1) throw new Error(`unregistered bmc family ${job.family}`)
      return runBmcSuite(specs, { tier: job.tier })
    }
    case 'tp_invariance': {
      // Loaded on demand: the clean-twin fuzzer's workers never replay a wire fixture.
      const { kernelEvaluate, runFuzz } = await import('./tp-invariance-engine.mts')
      return runFuzz(job.fixtures, kernelEvaluate, job.opts)
    }
    default:
      return assertNever(job)
  }
}

async function replyTo(job: PoolJob): Promise<PoolReply> {
  try {
    return { kind: 'ok', value: await runJob(job) }
  } catch (err) {
    return { kind: 'threw', message: err instanceof Error ? err.message : String(err) }
  }
}

const port = parentPort
if (port === null) throw new Error('clean-twin-property-worker runs only as a worker thread')
/** The previous message's handling: a `close` that arrives while a job awaits its family modules still runs after it. */
let handled: Promise<void> = Promise.resolve()
port.on('message', (m: PoolMessage) => {
  handled = handled.then(async () => {
    if (m.kind === 'close') process.exit(0)
    port.postMessage(await replyTo(m))
  })
})
