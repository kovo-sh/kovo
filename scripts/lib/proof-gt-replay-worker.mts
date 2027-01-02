/**
 * Streamed, heap-bounded Proof-GT replay (PROOF-GT-ACCEL-2 + the live-doc updater's 1 GiB RSS cap): the parent streams
 * raw cassette records (`streamProofGtCassetteRecords`, kernel-free: it never decodes a record nor loads the kernel
 * graph) and `jobs` forked replay processes pull them one at a time from that shared stream (so a few multi-second
 * capsules never pile onto one fixed shard). Each replay process decodes, validates, selects, and replays a record
 * through the SAME pure `replayCassetteRecord` -> `replayCassette` -> `evaluateRow` (`kis-capsule-evaluation.mts`, the
 * judgment every KIS replay shares) and returns only a compact row. The parent writes every row back to its load-order index, so `--jobs N` output is byte-identical to
 * `--jobs 1`. A replay failure, non-zero exit/signal (incl. a heap-ceiling OOM), a missing/duplicate result index (dense check:
 * `denseReplayResults`), or a duplicate `caseId` fails closed (rejects and kills the remaining replay processes).
 *
 * Processes, not `worker_threads`: a worker's `resourceLimits` heap bound is silently overridden by any inherited
 * `NODE_OPTIONS=--max-old-space-size` (fleet workers set one), whereas a child's own command-line flag always wins.
 *
 * This file is both the parent-side API (`replayCassettesParallel`) and the forked replay entry; the kernel-bearing
 * `proof-gt-cassette.mts` is imported lazily so only replaying processes pay for it.
 */
import { type ChildProcess, fork } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  type ProofGtCassetteRecord,
  ProofGtCassetteError,
  streamProofGtCassetteRecords,
} from './proof-gt-cassette-stream.mts'
import type {
  ProofGtRecordOutcome,
  ProofGtReplayRow,
  ProofGtReplaySelection,
} from './proof-gt-cassette.mts'
import { denseReplayResults } from './proof-gt-pair-accounting.mts'

/**
 * The replayed subject (the tree's own kernel, `replayCassette`) threw on a well-formed cassette: a verdict on that
 * tree (scripts/proof-gt-replay.mts exit 2), unlike a ProofGtCassetteError (the bundle) or a replay-process fault.
 */
export class ProofGtKernelThrew extends Error {
  override name = 'ProofGtKernelThrew'
}

/** One record's replay; any throw other than the bundle's own ProofGtCassetteError is the kernel throwing. */
function replayOrKernelThrew(
  replay: (record: ProofGtCassetteRecord, select: ProofGtReplaySelection) => ProofGtRecordOutcome,
  record: ProofGtCassetteRecord,
  select: ProofGtReplaySelection,
): ProofGtRecordOutcome {
  try {
    return replay(record, select)
  } catch (err) {
    if (err instanceof ProofGtCassetteError) throw err
    throw new ProofGtKernelThrew(`${record.where}: kernel threw during replay: ${errorText(err)}`, {
      cause: err,
    })
  }
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Node's own "the module file is absent / unresolvable" codes: a host fault, never candidate code. */
const HOST_LOAD_FAULT_CODES: ReadonlySet<string> = new Set([
  'ERR_MODULE_NOT_FOUND',
  'ERR_UNSUPPORTED_DIR_IMPORT',
  'ENOENT',
  'EACCES',
])

/**
 * The one lazy load of the kernel-bearing replay module (in-process and in every replay process). A throw while
 * evaluating that module graph is the replayed subject (candidate code) throwing: ProofGtKernelThrew (exit 2). Only a
 * missing/unreadable module stays a host fault (exit 75).
 */
async function loadReplayCassetteRecord(): Promise<
  typeof import('./proof-gt-cassette.mts').replayCassetteRecord
> {
  try {
    return (await import('./proof-gt-cassette.mts')).replayCassetteRecord
  } catch (err) {
    const code = (err as { code?: unknown } | null)?.code
    if (typeof code === 'string' && HOST_LOAD_FAULT_CODES.has(code)) throw err
    throw new ProofGtKernelThrew(`kernel threw while loading: ${errorText(err)}`, { cause: err })
  }
}

/** Parent -> replay process. */
type Task =
  | { readonly kind: 'replay'; readonly index: number; readonly record: ProofGtCassetteRecord }
  | { readonly kind: 'stop' }
/** Replay process -> parent: `ready` once booted, one `result` per task, then `done` (or `failed`). */
type Reply =
  | { readonly kind: 'ready' }
  | { readonly kind: 'result'; readonly index: number; readonly outcome: ProofGtRecordOutcome }
  | { readonly kind: 'failed'; readonly message: string; readonly kernelThrew: boolean }
  | { readonly kind: 'done'; readonly maxRssBytes: number }

const ENTRY = fileURLToPath(import.meta.url)

if (process.argv[1] === ENTRY && process.send !== undefined) {
  const send = (reply: Reply): void => {
    process.send!(reply)
  }
  const select = JSON.parse(process.argv[2]!) as ProofGtReplaySelection
  let replayCassetteRecord: Awaited<ReturnType<typeof loadReplayCassetteRecord>>
  try {
    replayCassetteRecord = await loadReplayCassetteRecord()
  } catch (err) {
    const failed: Reply = {
      kind: 'failed',
      message: errorText(err),
      kernelThrew: err instanceof ProofGtKernelThrew,
    }
    process.send!(failed, () => process.exit(1))
    await new Promise<never>(() => {})
  }
  process.on('message', (task: Task) => {
    switch (task.kind) {
      case 'replay': {
        let outcome: ProofGtRecordOutcome
        try {
          outcome = replayOrKernelThrew(replayCassetteRecord, task.record, select)
        } catch (err) {
          send({
            kind: 'failed',
            message: errorText(err),
            kernelThrew: err instanceof ProofGtKernelThrew,
          })
          return
        }
        send({ kind: 'result', index: task.index, outcome })
        return
      }
      case 'stop':
        send({ kind: 'done', maxRssBytes: process.resourceUsage().maxRSS * 1024 })
        return
      default: {
        const never: never = task
        throw new Error(`unknown proof-gt replay task ${JSON.stringify(never)}`)
      }
    }
  })
  send({ kind: 'ready' })
}

/** Below this many cassettes the source replays in-process: spawn cost would dominate a tiny fixture. */
const MIN_CASSETTES_FOR_WORKERS = 16
/**
 * V8 old-generation ceiling per replay process. One large capsule's kernel evaluation churns hundreds of MB of
 * short-lived garbage that a heap sized from host RAM never collects mid-call (unbounded, the 284-case bundle peaks at
 * ~700 MiB in one process); bounded, a replay process peaks at ~450 MiB RSS (the worst capsule replays within 192 MB of
 * old generation), keeping the live-doc updater's process tree well under its 1 GiB cap. A capsule whose live set
 * exceeds the ceiling fails closed (the replay process dies, exit 2), never a silent partial report.
 */
const REPLAY_PROCESS_OLD_GEN_BYTES = 384 * 1024 * 1024 // kovo-cap: physical:proof-gt-replay-process-heap

export interface ProofGtReplayRun {
  /** Records decoded (selected or not). */
  readonly loaded: number
  /** Selected rows, in load order. */
  readonly rows: ProofGtReplayRow[]
  /** Each forked replay process's own peak RSS (empty when the bundle replayed in-process). */
  readonly replayProcessMaxRssBytes: readonly number[]
}

/** Load-order fold: refuse a duplicate `caseId` (over every loaded record) and keep the selected rows. */
function foldOutcomes(
  outcomes: readonly ProofGtRecordOutcome[],
  replayProcessMaxRssBytes: readonly number[],
): ProofGtReplayRun {
  const seen = new Set<string>()
  const rows: ProofGtReplayRow[] = []
  for (const o of outcomes) {
    if (seen.has(o.caseId)) throw new ProofGtCassetteError(`duplicate cassette caseId ${o.caseId}`)
    seen.add(o.caseId)
    if (o.row !== null) rows.push(o.row)
  }
  return { loaded: outcomes.length, rows, replayProcessMaxRssBytes }
}

/**
 * Replay every cassette under `cassettesPath` that `select` admits over `jobs` heap-bounded replay processes
 * (`jobs: 1` = one process, the low-memory live-doc mode); a bundle shorter than `MIN_CASSETTES_FOR_WORKERS` replays
 * in-process.
 */
export async function replayCassettesParallel(
  cassettesPath: string,
  jobs: number,
  select: ProofGtReplaySelection,
): Promise<ProofGtReplayRun> {
  const it = streamProofGtCassetteRecords(cassettesPath)
  const head: (ProofGtCassetteRecord | undefined)[] = []
  let exhausted = false
  while (head.length < MIN_CASSETTES_FOR_WORKERS) {
    const r = await it.next()
    if (r.done) {
      exhausted = true
      break
    }
    head.push(r.value)
  }
  if (exhausted) {
    const replayCassetteRecord = await loadReplayCassetteRecord()
    return foldOutcomes(
      head.map(record => replayOrKernelThrew(replayCassetteRecord, record!, select)),
      [],
    )
  }
  const headLength = head.length
  /** Index-ordered pull: `next++` and the iterator call happen synchronously, so index i is the i-th record. */
  let next = 0
  const pull = (): Promise<{ index: number; record: ProofGtCassetteRecord } | null> => {
    const index = next++
    if (index < headLength) {
      const record = head[index]!
      head[index] = undefined
      return Promise.resolve({ index, record })
    }
    return it.next().then(r => (r.done ? null : { index, record: r.value }))
  }
  const merged: (ProofGtRecordOutcome | undefined)[] = []
  const maxRss: number[] = []
  let total = 0
  const pool: ChildProcess[] = []
  const heapMb = REPLAY_PROCESS_OLD_GEN_BYTES / (1024 * 1024)
  const runReplayProcess = (): Promise<void> =>
    new Promise((resolveProcess, reject) => {
      const child = fork(ENTRY, [JSON.stringify(select)], {
        // Only the heap limit: the flags of this process may be a test runner's, and then the child would run as a test.
        execArgv: [`--max-old-space-size=${heapMb}`],
        serialization: 'advanced',
        stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
      })
      pool.push(child)
      let finished = false
      const send = (task: Task): void => {
        child.send(task, err => {
          if (err) reject(err)
        })
      }
      const feed = (): void => {
        pull().then(task => {
          if (task === null) {
            send({ kind: 'stop' })
            return
          }
          total = Math.max(total, task.index + 1)
          send({ kind: 'replay', ...task })
        }, reject)
      }
      child.on('message', (reply: Reply) => {
        switch (reply.kind) {
          case 'ready':
            feed()
            return
          case 'result':
            if (merged[reply.index] !== undefined) {
              reject(new Error(`proof-gt replay: duplicate result for cassette ${reply.index}`))
              return
            }
            merged[reply.index] = reply.outcome
            feed()
            return
          case 'failed':
            reject(
              reply.kernelThrew
                ? new ProofGtKernelThrew(reply.message)
                : new ProofGtCassetteError(reply.message),
            )
            return
          case 'done':
            finished = true
            maxRss.push(reply.maxRssBytes)
            child.disconnect()
            return
          default: {
            const never: never = reply
            reject(new Error(`proof-gt replay: unknown replay reply ${JSON.stringify(never)}`))
          }
        }
      })
      child.once('error', reject)
      child.once('exit', (code, signal) => {
        if (finished && code === 0) resolveProcess()
        else
          reject(
            new Error(
              `proof-gt replay process exited (code ${code}, signal ${signal}) before finishing; a V8 heap OOM ` +
                `means one capsule's live set exceeded the ${REPLAY_PROCESS_OLD_GEN_BYTES} byte old-generation ceiling`,
            ),
          )
      })
    })
  await Promise.all(Array.from({ length: jobs }, runReplayProcess)).catch(async (err: unknown) => {
    for (const child of pool) child.kill('SIGKILL')
    await it.return(undefined)
    throw err
  })
  return foldOutcomes(denseReplayResults(merged, total), maxRss)
}
