/**
 * `kovo-dispatch --dag` red-main wait: a node blocked on (or deferred by) a red main waits, bounded, for
 * `main-red.lock` to clear and re-merges (`waitRedMainThenRemerge`), plus the abort race its callers share.
 */

import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  BLOCKED_RED_MAIN,
  MERGE_FAILED,
  mergeFailureDetail,
  preEnqueueMerge,
} from './kovo-dispatch-merge-failure.mts'
import type { RecheckVerdict } from './kovo-dispatch-red-main-recheck.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { classifyMergeRecord } from './merge-train-terminal-state.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'

/** runAutoRepair deferred on a red main: no attempt started; the node waits for green, never fails its dependents. */
export const REPAIR_DEFERRED_RED_MAIN = 'repair-deferred-red-main'
/** Row details whose node waits (bounded) for main-red.lock to clear and re-merges instead of failing. */
export const RED_MAIN_WAIT_DETAILS: ReadonlySet<unknown> = new Set([
  BLOCKED_RED_MAIN,
  REPAIR_DEFERRED_RED_MAIN,
])
/** A deferred row whose post-green pre-enqueue recheck produced no verdict: never enqueued (fail closed). */
const RED_MAIN_RECHECK_UNSETTLED = 'red-main-recheck-unsettled'
/** Default bound on how long a DAG node waits for `main-red.lock` to clear before re-merging. */
export const DEFAULT_RED_LOCK_WAIT_SEC = 900
export const MAX_RED_LOCK_WAIT_SEC = 24 * 3600
export const RED_LOCK_POLL_MS = 15_000

/** The merge record fields the wait reads (rows and merge results are built in untyped .mjs). */
type WaitMerge = Parameters<typeof mergeFailureDetail>[0]
interface WaitRow {
  readonly stream: string
  readonly branch: string
  readonly exit: number | null
  readonly detail: string | null
  readonly merge?: WaitMerge | null
}
type Recheck = (row: WaitRow) => Promise<RecheckVerdict>
interface GreenMainWait {
  readonly recheck: Recheck
  readonly lockFile: string
  readonly exists: (path: string) => boolean
  readonly now: () => number
  readonly deadline: number
  readonly pause: () => Promise<boolean>
  readonly signal: AbortSignal
}
interface RedMainWaitDeps {
  readonly lockFile: string
  readonly waitSec?: number
  readonly remerge: (branch: string) => Promise<WaitMerge & { readonly exit: number }>
  readonly recheck: Recheck
  readonly exists?: (path: string) => boolean
  readonly sleep?: (ms: number) => Promise<unknown>
  readonly now?: () => number
  readonly pollMs?: number
  readonly signal?: AbortSignal
  readonly say?: (line: string) => void
}

/** `main-red.lock` path shared with merge-stream.sh / merge-batch.mjs / ci-auto-heal.mjs (lib/kovo-state-dir.mts `gate`). */
export function redLockPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolveKovoStatePath('gate', env), 'main-red.lock')
}

export const defaultSleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))
export const ABORTED: unique symbol = Symbol('aborted')
const NEVER_ABORTED = new AbortController().signal

/** `pending`'s value, or ABORTED the moment `signal` aborts (the race still observes `pending`). */
export function unlessAborted<T>(
  pending: Promise<T>,
  signal: AbortSignal,
): Promise<T | typeof ABORTED> {
  let onAbort!: () => void
  const stop = new Promise<typeof ABORTED>(r => (onAbort = () => r(ABORTED)))
  signal.addEventListener('abort', onAbort, { once: true })
  if (signal.aborted) onAbort()
  return Promise.race([pending, stop]).finally(() => signal.removeEventListener('abort', onAbort))
}

/**
 * `recheck(row)` only on a green main (QA 53303ca53): a held lock is waited out first, and a `main-red` verdict (a
 * lock-less probe deferral: main ALONE still fails) waits one poll and asks again, never settling the row on a red
 * main. Returns the first non-`main-red` verdict, ABORTED on an abort, or a `main-red` verdict at the deadline.
 */
async function recheckOnGreenMain(
  row: WaitRow,
  { recheck, lockFile, exists, now, deadline, pause, signal }: GreenMainWait,
): Promise<RecheckVerdict | typeof ABORTED> {
  for (;;) {
    while (exists(lockFile) && now() < deadline && !signal.aborted) await pause()
    if (signal.aborted) return ABORTED
    if (exists(lockFile)) return { kind: 'main-red', main: '', why: 'main-red.lock still held' }
    const v = await unlessAborted(recheck(row), signal)
    if (v === ABORTED || v.kind !== 'main-red') return v
    if (now() >= deadline) return v
    if (!(await pause())) return ABORTED
  }
}

/**
 * BH7-01: an implement node whose merge hit `blocked-red-main`, or whose auto-repair was deferred on a red main,
 * waits (bounded) for `main-red.lock` to clear and re-merges, instead of failing and DAG_SKIP-ing every dependent.
 * A red verdict with NO lock never re-merges back to back: each further pass first waits one poll interval.
 * Every wait and the pending re-merge race `signal`: an abort returns the row at once (the DAG kills the
 * re-merge child). A transient re-merge (merge-train-terminal-state.mts) is re-checked one poll apart until a terminal
 * verdict or the deadline, then stays non-landed (`still-queued` / `blocked-red-main` / `merge-unsettled`).
 * A deferred repair's branch FAILED its pre-enqueue check: once main is green it re-runs that check
 * (`recheckOnGreenMain` -> RecheckVerdict, kovo-dispatch-red-main-recheck.mts): only `pass` re-merges; `fail` settles
 * the node on the fresh merge-failed record, `unsettled` on RED_MAIN_RECHECK_UNSETTLED, `host-deps` (main alone hits a
 * host-dependency gap, ledgered HOST_DEPS_MISSING) on HOST_DEPS_REASON, never enqueued; a main still
 * red at the deadline returns the row unchanged (DAG_WAIT_RED_MAIN_TIMEOUT).
 * deps: { lockFile, waitSec, remerge(branch), recheck(row), exists, sleep, now, pollMs, signal, say }.
 */
export async function waitRedMainThenRemerge(
  row: WaitRow,
  deps: RedMainWaitDeps,
): Promise<WaitRow> {
  const { lockFile, waitSec = DEFAULT_RED_LOCK_WAIT_SEC, remerge, say = () => {} } = deps
  const { exists = existsSync, sleep = defaultSleep, now = Date.now } = deps
  const { pollMs = RED_LOCK_POLL_MS, signal = NEVER_ABORTED } = deps
  const deadline = now() + waitSec * 1000
  const pause = async () => (await unlessAborted(sleep(pollMs), signal)) !== ABORTED
  let current = row
  // After the first re-merge only the shared classifier decides: a transient outcome is never the verdict (QA 5f6f7f95e).
  const state = (r: WaitRow) =>
    classifyMergeRecord(r.merge as Parameters<typeof classifyMergeRecord>[0])
  const waiting = (r: WaitRow, pass: number) =>
    pass === 0 ? RED_MAIN_WAIT_DETAILS.has(r?.detail) : state(r).kind === 'transient'
  for (let pass = 0; waiting(current, pass) && current.branch; pass += 1) {
    if (signal.aborted) break
    if (pass > 0 && !exists(lockFile) && !(await pause())) break
    if (pass > 0 && now() >= deadline) break
    const s = pass > 0 ? state(current) : null
    if (s?.kind === 'transient' && s.cause !== 'red_lock') {
      const tag = s.cause === 'train_owned' ? 'DAG_WAIT_STILL_QUEUED' : 'DAG_WAIT_TRANSIENT'
      say(
        `[kovo-dispatch] ${tag} job=${current.stream} status=${s.status}; re-checking ${current.branch}`,
      )
    }
    const why = (() => {
      try {
        return readFileSync(lockFile, 'utf8').trim().split('\n')[0].slice(0, 120)
      } catch {
        return '-'
      }
    })()
    say(
      `[kovo-dispatch] DAG_WAIT_RED_MAIN job=${current.stream} lock=${lockFile} max=${waitSec}s ` +
        `reason=${JSON.stringify(why)}`,
    )
    while (exists(lockFile) && now() < deadline && !signal.aborted) await pause()
    if (signal.aborted) break
    if (exists(lockFile)) {
      say(`[kovo-dispatch] DAG_WAIT_RED_MAIN_TIMEOUT job=${current.stream} after=${waitSec}s`)
      return current
    }
    say(`[kovo-dispatch] DAG_RED_MAIN_CLEARED job=${current.stream}; re-merging ${current.branch}`)
    if (current.detail === REPAIR_DEFERRED_RED_MAIN) {
      const ctx = { recheck: deps.recheck, lockFile, exists, now, deadline, pause, signal }
      const v = await recheckOnGreenMain(current, ctx) // never enqueue a known-red branch
      if (v === ABORTED) break
      if (v.kind === 'main-red') {
        say(
          `[kovo-dispatch] DAG_WAIT_RED_MAIN_TIMEOUT job=${current.stream} after=${waitSec}s ` +
            `(main alone still red: ${v.why})`,
        )
        return current
      }
      if (v.kind === 'fail')
        return {
          ...current,
          exit: 1,
          detail: MERGE_FAILED,
          merge: preEnqueueMerge(
            current.stream,
            v.failure as Parameters<typeof preEnqueueMerge>[1],
          ),
        }
      if (v.kind === 'unsettled') return { ...current, exit: 1, detail: RED_MAIN_RECHECK_UNSETTLED }
      // A host-dependency gap (ledgered HOST_DEPS_MISSING by the recheck): a host fault, never a green-main re-merge.
      if (v.kind === 'host-deps') return { ...current, exit: 1, detail: HOST_DEPS_REASON }
    }
    const m = await unlessAborted(remerge(current.branch), signal)
    if (m === ABORTED) break
    say(`[kovo-dispatch] MERGE_DONE job=${current.stream} exit=${m.exit} ${m.line ?? ''}`)
    current = {
      ...current,
      merge: m,
      exit: m.exit,
      detail: m.exit === 0 ? null : mergeFailureDetail(m),
    }
    if (now() >= deadline) break
  }
  if (signal.aborted) say(`[kovo-dispatch] DAG_WAIT_RED_MAIN_ABORTED job=${current?.stream}`)
  return current
}
