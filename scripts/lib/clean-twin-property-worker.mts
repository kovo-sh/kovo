/**
 * `worker_threads` body of the clean-twin fuzzer's pool (`clean-twin-worker-pool.mts`): answers every `PoolJob`
 * message with exactly one `PoolReply` — a world chunk's `PropertyShard` over the job's precomputed tables, the
 * relational model check's (or its Tier-B axiom check's) report over the job's seed, one bounded-model-checker
 * family's report, or a fuzz shard's report. It reads no disk but the family modules a `bmc` job loads, and recomputes
 * no other job's inputs; a job that throws replies `threw` (a deterministic fault), so only a dead worker is an infra
 * fault. Messages are handled strictly in order, so a `close` never cuts off an earlier job's reply. The pool's `close`
 * message ends the thread with `process.exit(0)`: its `process` `exit` hooks run (the gate unit tracer's exit
 * handshake), but a natural exit's `beforeExit` work does not. A worker inherits its parent's `--import` preloads, so a
 * test's leak-detector preload starts a `node:test` root in the worker too, and a worker that left its event loop to
 * drain (`port.close()`) printed that root's report into the parent test's TAP stream.
 */
import { parentPort } from 'node:worker_threads'

import { loadBmcFamilies } from './clean-twin-bmc-registry.mts'
import { runBmcSuite } from './clean-twin-bmc.mts'
import { MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from './clean-twin-fuzz-shards.mts'
import { modelCheck } from './clean-twin-model-checker.mts'
import { fuzzCleanTwins } from './clean-twin-mutator.mts'
import { runWorldRange } from './clean-twin-property-fuzzer.mts'
import { tierBCheck } from './clean-twin-tierb-axioms.mts'
import type { PoolJob, PoolMessage, PoolReplies, PoolReply } from './clean-twin-worker-pool.mts'
import { assertNever } from '../../src/shared/run-status.ts'

async function runJob(job: PoolJob): Promise<PoolReplies[PoolJob['kind']]> {
  switch (job.kind) {
    case 'worlds':
      return runWorldRange(job)
    case 'model':
      return modelCheck(job.seeds, MODEL_EVALUATORS)
    case 'tierb':
      return tierBCheck(job.seeds, MODEL_EVALUATORS)
    case 'fuzz':
      return fuzzCleanTwins(job.fixtures, evaluateFuzzSubject)
    case 'bmc': {
      const specs = (await loadBmcFamilies()).filter(f => f.id === job.family)
      if (specs.length !== 1) throw new Error(`unregistered bmc family ${job.family}`)
      return runBmcSuite(specs, { tier: job.tier })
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
