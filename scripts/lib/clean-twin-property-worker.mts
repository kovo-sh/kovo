/**
 * `worker_threads` body of the clean-twin fuzzer's pool (`clean-twin-worker-pool.mts`): answers every `PoolJob`
 * message with exactly one `PoolReply` — a world chunk's `PropertyShard` over the job's precomputed tables, the
 * relational model check's report, or a fuzz shard's report. It reads no disk and recomputes no other job's inputs; a
 * job that throws replies `threw` (a deterministic fault), so only a dead worker is an infra fault. The pool's `close`
 * message closes the port: the thread exits on its own, running its `process` `exit` hooks.
 */
import { parentPort } from 'node:worker_threads'

import { MODEL_EVALUATORS } from './clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from './clean-twin-fuzz-shards.mts'
import { modelCheck } from './clean-twin-model-checker.mts'
import { fuzzCleanTwins } from './clean-twin-mutator.mts'
import { runWorldRange } from './clean-twin-property-fuzzer.mts'
import type { PoolJob, PoolMessage, PoolReplies, PoolReply } from './clean-twin-worker-pool.mts'
import { assertNever } from './merge-infra-verdict.mts'

function runJob(job: PoolJob): PoolReplies[PoolJob['kind']] {
  switch (job.kind) {
    case 'worlds':
      return runWorldRange(job)
    case 'model':
      return modelCheck(job.seeds, MODEL_EVALUATORS)
    case 'fuzz':
      return fuzzCleanTwins(job.fixtures, evaluateFuzzSubject)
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
  m.kind === 'close' ? port.close() : port.postMessage(replyTo(m)),
)
