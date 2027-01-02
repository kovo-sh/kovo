/**
 * Post-green requeue of a `kovo-dispatch --dag` run's unpromoted integration targets (kovo-dispatch-dag.mjs
 * `runDagDispatch`). The DAG is already green when this runs, so a requeue failure never changes its exit code:
 *
 *   - a busy queue flock (`QUEUE_LOCK_BUSY`, a holder frozen mid-mutation) is retried on the dispatcher's merge-lock
 *     poll cadence within its lock-wait budget (`MERGE_LOCK_TIMEOUT_MS` / `MERGE_LOCK_POLL_MS`), whether the hand-off
 *     returns it (`lock_busy`: the enqueue's flock) or throws it (the queue read / surfaced-head mark);
 *   - an `unqueued` hand-off is already printed and ledgered by the hand-off (`REQUEUE_MOVED_HEAD_FAILED`) and counts
 *     as failed without a second row;
 *   - any other throw (a queue schema error, ...) or a spent budget is printed and appended to the `--status`
 *     dispatch-rejection ledger (`TARGET_HEAD_REQUEUE_FAILED`), and the next target still runs.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { HandOff } from './merge-train-requeue-moved-head.mts'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'

type Say = (line: string) => void
export interface TargetRequeueIo {
  readonly repo: string
  readonly env: NodeJS.ProcessEnv
  readonly say: Say
}
/** `requeueTargetHead`'s result (merge-train-requeue-moved-head.mts). */
type TargetRequeueOutcome = HandOff | { readonly kind: 'skipped'; readonly why: string }
export interface TargetRequeueDeps {
  readonly requeue: (ref: string, io: TargetRequeueIo) => TargetRequeueOutcome
  readonly lockBusyCode: string
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
  readonly now: () => number
  readonly sleep: (ms: number) => Promise<unknown>
}

export const TARGET_HEAD_REQUEUE_FAILED = 'target_head_requeue_failed'

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** Requeue every target; returns the refs that failed (each already ledgered). Never throws for a target's failure. */
export async function requeueTargetHeadsSafely(
  refs: Iterable<string>,
  io: TargetRequeueIo,
  deps: TargetRequeueDeps,
): Promise<string[]> {
  const failed: string[] = []
  for (const ref of refs) {
    const r = await requeueOne(ref, io, deps)
    if (r.kind === 'done') continue
    failed.push(ref)
    if (r.kind === 'failed') recordFailure(ref, r.err, io)
  }
  return failed
}

/** `done`: handed off or nothing to do; `reported`: the hand-off already ledgered it; `failed`: ledger it here. */
type RequeueResult =
  | { readonly kind: 'done' }
  | { readonly kind: 'reported' }
  | { readonly kind: 'failed'; readonly err: unknown }

async function requeueOne(
  ref: string,
  io: TargetRequeueIo,
  d: TargetRequeueDeps,
): Promise<RequeueResult> {
  const deadline = d.now() + d.lockTimeoutMs
  for (;;) {
    let busy: unknown
    try {
      const out = d.requeue(ref, io)
      switch (out.kind) {
        case 'lock_busy':
          busy = Object.assign(new Error(out.why), { code: d.lockBusyCode })
          break
        case 'unqueued':
          return { kind: 'reported' }
        case 'enqueued':
        case 'unmoved':
        case 'on_main':
        case 'surfaced':
        case 'skipped':
          return { kind: 'done' }
        default:
          return assertNever(out)
      }
    } catch (err) {
      if ((err as { code?: unknown } | null)?.code !== d.lockBusyCode)
        return { kind: 'failed', err }
      busy = err
    }
    if (d.now() >= deadline) return { kind: 'failed', err: busy }
    io.say(
      `[kovo-dispatch] TARGET_HEAD_REQUEUE_LOCK_BUSY target=${ref} retry_in=${d.lockPollMs}ms (${errText(busy)})`,
    )
    await d.sleep(d.lockPollMs)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled target requeue outcome: ${JSON.stringify(x)}`)
}

function recordFailure(ref: string, err: unknown, io: TargetRequeueIo) {
  const code = (err as { code?: unknown } | null)?.code
  const error = errText(err)
  io.say(`[kovo-dispatch] TARGET_HEAD_REQUEUE_FAILED target=${ref} error=${error}`)
  const rec = {
    ts: new Date().toISOString(),
    stream: ref,
    reason: TARGET_HEAD_REQUEUE_FAILED,
    target: ref,
    ...(typeof code === 'string' ? { code } : {}),
    error,
  }
  const dir = resolveStateDir(io.env)
  const wrote = appendDispatchRejection(dir, rec)
  if (wrote !== null)
    io.say(`[kovo-dispatch] TARGET_HEAD_REQUEUE_LEDGER_WRITE_FAILED dir=${dir} error=${wrote}`)
}

/** The production deps: the real queue requeue under the dispatcher's merge-lock wait budget (kovo-dispatch-merge-lock). */
export async function defaultTargetRequeueDeps(budget: {
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}): Promise<TargetRequeueDeps> {
  // Dynamic: the queue lib imports back into the dispatcher graph.
  const [{ requeueTargetHead }, { QUEUE_LOCK_BUSY }] = await Promise.all([
    import('./merge-train-requeue-moved-head.mts'),
    import('./merge-train-queue-store.mts'),
  ])
  return {
    requeue: (ref, io) => requeueTargetHead(ref, io),
    lockBusyCode: QUEUE_LOCK_BUSY,
    lockTimeoutMs: budget.lockTimeoutMs,
    lockPollMs: budget.lockPollMs,
    now: Date.now,
    sleep: ms => delay(ms),
  }
}
