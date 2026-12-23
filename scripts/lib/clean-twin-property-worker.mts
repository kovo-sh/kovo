/**
 * `worker_threads` body of the clean-twin fuzzer's pool (`clean-twin-worker-pool.mts`): answers every `PoolJob`
 * message with exactly one `PoolReply` — a world chunk's `PropertyShard` over the job's precomputed tables, the
 * relational model check's (or its Tier-B axiom check's) report over the job's seed, one bounded-model-checker
 * family's report, or a fuzz shard's report. It reads no disk and recomputes no other job's inputs; a
 * job that throws replies `threw` (a deterministic fault), so only a dead worker is an infra fault. The pool's `close`
 * message ends the thread with `process.exit(0)`: its `process` `exit` hooks run (the gate unit tracer's exit
 * handshake), but a natural exit's `beforeExit` work does not. A worker inherits its parent's `--import` preloads, so a
 * test's leak-detector preload starts a `node:test` root in the worker too, and a worker that left its event loop to
 * drain (`port.close()`) printed that root's report into the parent test's TAP stream.
 */
import { parentPort } from 'node:worker_threads'

import { WAVE0_BMC_FAMILIES } from './clean-twin-bmc-auth.mts'
import { runBmcSuite } from './clean-twin-bmc.mts'
import { MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from './clean-twin-fuzz-shards.mts'
import { modelCheck } from './clean-twin-model-checker.mts'
import { fuzzCleanTwins } from './clean-twin-mutator.mts'
import { runWorldRange } from './clean-twin-property-fuzzer.mts'
import { tierBCheck } from './clean-twin-tierb-axioms.mts'
import type { PoolJob, PoolMessage, PoolReplies, PoolReply } from './clean-twin-worker-pool.mts'
import { assertNever } from '../../src/shared/run-status.ts'

function runJob(job: PoolJob): PoolReplies[PoolJob['kind']] {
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
      const specs = WAVE0_BMC_FAMILIES.filter(f => f.id === job.family)
      if (specs.length !== 1) throw new Error(`unregistered bmc family ${job.family}`)
      return runBmcSuite(specs, { tier: job.tier })
    }
    default:
      return assertNever(job)
  }
}

function replyTo(job: PoolJob): PoolReply {
  try {
    return { kind: 'ok', value: runJob(job) }
  } catch (err) {
    return { kind: 'threw', message: err instanceof Error ? err.message : String(err) }
  }
}

const port = parentPort
if (port === null) throw new Error('clean-twin-property-worker runs only as a worker thread')
port.on('message', (m: PoolMessage) =>
  m.kind === 'close' ? process.exit(0) : port.postMessage(replyTo(m)),
)
