/**
 * EP-PROBE-ISO KIS replay arms (`tests/ep-probe-iso-kis-replay.test.ts`): the live kernel verdict of a tenancy canary
 * input and its production KIS round trips (capture -> JSON -> single reader -> `evaluateSnapshot`, raw and sanitized).
 * The per-capsule corpus replay fans out over `ModuleWorkerPool` worker threads (`replayKisChunk`); each chunk returns
 * its verdicts in input order plus the worker's `Object.prototype.__proto__` state, so the caller can fail loudly when
 * a worker runs under different proto semantics than the main thread.
 */
import assert from 'node:assert/strict'
import type { WithRunGrantCustody } from '../../src/server/kernel/causal/run-grant-custody-input.ts'
import type { TenancyCanaryInput } from '../../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  hydrateTenancyCanaryInput,
  sanitizeKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './ep-corpus-tenancy-input.ts'
import { parseKernelInputSnapshot } from './kis-inline-read.ts'
import { ModuleWorkerPool, workerFanout } from './module-worker-pool.ts'
import { captureCorpusTenancySnapshot } from './pre-w1-tenancy-capsule.ts'
import { judgeRecordedGrants } from './recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './recorded-tenancy-round.ts'

export interface Verdict {
  readonly confirmed: boolean
  readonly reasonCode: string | null
}
export interface Replayed {
  readonly live: Verdict
  /** capture -> JSON -> single reader -> `evaluateSnapshot` (the exact capsule the tap built). */
  readonly replay: Verdict
  /** The same capsule after `sanitizeKernelInputSnapshot` (what a persisted `kernel_input_snapshots` row holds). */
  readonly sanitized: Verdict
}

/** True unless this thread's runtime runs with `--disable-proto=delete` (the gate's production node flags). */
export const protoAccessor = (): boolean => Object.hasOwn(Object.prototype, '__proto__')

function replayOf(json: string): Verdict {
  const parsed = parseKernelInputSnapshot(json)
  assert.ok(parsed, 'KIS capsule must parse back through the single reader')
  const r = evaluateSnapshot(parsed)
  assert.ok(r, 'a tenancy_canary KIS capsule must replay')
  return { confirmed: r.confirmed, reasonCode: r.confirmed ? null : r.reasonCode }
}

const codeOf = (v: { confirmed: boolean; rejectedBy?: string | null }): Verdict => ({
  confirmed: v.confirmed,
  reasonCode: v.confirmed ? null : (v.rejectedBy ?? null),
})

/** The capsule the production tap builds for `input`. */
function capsuleOf(input: TenancyCanaryInput) {
  // The production tap hands the run-grant custody pair to capture as meta
  // (`v11-claim-adjudicator.ts`, `prove-tenancy-kernel-input.ts`), never via input.
  const custody =
    'runGrantCustody' in input
      ? (input as WithRunGrantCustody<TenancyCanaryInput>).runGrantCustody
      : null
  return captureCorpusTenancySnapshot(input, judgeRecordedTenancy(input), {
    ...(custody ? { runGrantCustody: custody } : {}),
  })
}

/** The share / grant vetoes alone (`judgeRecordedGrants`) over the live input and over both hydrated capsules. */
export function grantsLiveAndReplay(input: TenancyCanaryInput): Replayed {
  const captured = capsuleOf(input)
  const hydrated = (json: string): Verdict => {
    const parsed = parseKernelInputSnapshot(json)
    assert.ok(parsed, 'KIS capsule must parse back through the single reader')
    return codeOf(judgeRecordedGrants(hydrateTenancyCanaryInput(parsed)))
  }
  return {
    live: codeOf(judgeRecordedGrants(input)),
    replay: hydrated(JSON.stringify(captured)),
    sanitized: hydrated(JSON.stringify(sanitizeKernelInputSnapshot(captured))),
  }
}

/** The live verdict and its production KIS round trips. */
export function liveAndReplay(input: TenancyCanaryInput): Replayed {
  const captured = capsuleOf(input)
  return {
    live: codeOf(judgeRecordedTenancy(input)),
    replay: replayOf(JSON.stringify(captured)),
    sanitized: replayOf(JSON.stringify(sanitizeKernelInputSnapshot(captured))),
  }
}

interface KisChunk {
  readonly protoAccessor: boolean
  readonly replays: readonly Replayed[]
}

/** Worker-thread entry (`ModuleWorkerPool`): every arm of every capsule in `capsules`, in input order. */
export const replayKisChunk = (capsules: readonly PinnedCorpusCase[]): KisChunk => ({
  protoAccessor: protoAccessor(),
  replays: capsules.map(c => liveAndReplay(corpusTenancyInput(c))),
})

/**
 * Every capsule's live and KIS replay arms, in corpus order, computed on `workerFanout()` worker threads. Throws when
 * any worker's proto semantics differ from this thread's (the run would silently cover the wrong runtime).
 */
export async function replayCorpusOnWorkers(
  corpus: readonly PinnedCorpusCase[],
): Promise<readonly Replayed[]> {
  const workers = workerFanout()
  // A few chunks per worker so a slow chunk does not leave the other workers idle at the tail.
  const size = Math.max(1, Math.ceil(corpus.length / (workers * 4)))
  const chunks: PinnedCorpusCase[][] = []
  for (let i = 0; i < corpus.length; i += size) chunks.push(corpus.slice(i, i + size))
  const pool = new ModuleWorkerPool<readonly PinnedCorpusCase[], KisChunk>(
    import.meta.url,
    'replayKisChunk',
  )
  const signal = new AbortController().signal
  try {
    const queue = chunks.map((chunk, index) => ({ chunk, index }))
    const results: KisChunk[] = []
    const drain = async (): Promise<void> => {
      for (let next = queue.shift(); next; next = queue.shift())
        results[next.index] = await pool.run(next.chunk, signal)
    }
    await Promise.all(Array.from({ length: Math.min(workers, chunks.length) }, drain))
    const main = protoAccessor()
    const disagree = results.filter(r => r.protoAccessor !== main)
    assert.equal(
      disagree.length,
      0,
      `KIS replay worker proto semantics differ from the main thread (main __proto__ accessor: ${main})`,
    )
    const replays = results.flatMap(r => r.replays)
    assert.equal(replays.length, corpus.length, 'KIS replay workers dropped capsules')
    return replays
  } finally {
    await pool.close()
  }
}
