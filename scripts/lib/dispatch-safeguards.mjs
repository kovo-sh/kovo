/**
 * W1-S4 dispatch safeguards (extracted helper for scripts/dispatch-worker.mjs + scripts/kovo-dispatch.mjs, so 30m
 * timeouts and cgroup OOM-137 kills never silently waste a worker run):
 *   - worker heap sizing: worker `NODE_OPTIONS --max-old-space-size` sized by cgroup-memcap from the tightest of
 *     host RAM, the worker scope MemoryMax / slice total (capped runs) or this process's cgroup (uncapped runs);
 *   - OOM escalation: an exit-137 cap kill on the standard tier retries ONCE on `--mem-tier heavy` (when the host
 *     can hold it) after a WIP checkpoint, always with a split warning;
 *   - deadline checkpoint: kovo-dispatch exports the job's wall-clock deadline; dispatch-worker commits dirty
 *     implement WIP DEADLINE_CHECKPOINT_LEAD_MS before run-batch's SIGTERM;
 *   - wide-lease warning: an advisory diagnostic (never a cap) when one implement brief cites many files.
 */

import { spawnSync } from 'node:child_process'
import { computeCgroupGateBudgets, resolveCgroupMemoryMax } from './cgroup-memcap.mts'
import { extractCitedPaths } from './dispatch-preflight.mts'
import {
  checkpointWorktree,
  WORKTREE_CHECKPOINT_EXCLUDES,
} from './kovo-dispatch-timeout-rescue.mjs'
import { HEAVY_WORKER_MEM_MAX, parseMemSize } from './worker-memcap.mjs'

// ---------------------------------------------------------------------------------------------
// Worker heap sizing (cgroup-aware)
// ---------------------------------------------------------------------------------------------

const HEAP_FLAG_RE = /(^|\s)--max-old-space-size(?:=|\s+)(\d+)(?=\s|$)/

/**
 * `NODE_OPTIONS` with `--max-old-space-size` clamped to `heapMb`: a larger (or missing) value is replaced (or
 * appended); a smaller explicit value is kept. Every other option is preserved verbatim.
 */
export function clampNodeOptionsHeap(nodeOptions, heapMb) {
  const base = String(nodeOptions ?? '').trim()
  const m = HEAP_FLAG_RE.exec(base)
  if (!m) return `${base} --max-old-space-size=${heapMb}`.trim()
  if (Number(m[2]) <= heapMb) return base
  return base.replace(HEAP_FLAG_RE, `$1--max-old-space-size=${heapMb}`)
}

/**
 * Heap budget for every worker child. A capped run lives in its own scope under the workers slice, so the limit
 * is min(scope MemoryMax, slice MemoryMax); an uncapped run inherits this process's cgroup (cgroup-memcap).
 * -> `{ heapMb, limitBytes, source, env: { NODE_OPTIONS } }`.
 */
export function resolveWorkerHeap({
  memCap,
  env,
  hostTotalBytes,
  readCgroupLimit = () => resolveCgroupMemoryMax({ env }),
}) {
  let limitBytes
  let source
  if (memCap.enabled) {
    limitBytes = Math.min(memCap.config.memMaxBytes, memCap.config.sliceMaxBytes)
    source = 'scope'
  } else {
    const limit = readCgroupLimit()
    limitBytes = limit.cgroupMaxBytes
    source = limit.source
  }
  const { tscHeapMb, effectiveBytes } = computeCgroupGateBudgets({
    hostTotalBytes,
    cgroupMaxBytes: limitBytes,
    cpuCount: 1, // only the heap is sized here; fast-test jobs stay KOVO_FAST_TEST_JOBS
  })
  return {
    heapMb: tscHeapMb,
    limitBytes: effectiveBytes,
    source,
    env: { NODE_OPTIONS: clampNodeOptionsHeap(env.NODE_OPTIONS, tscHeapMb) },
  }
}

// ---------------------------------------------------------------------------------------------
// OOM-137 escalation
// ---------------------------------------------------------------------------------------------

export const HEAVY_TIER = 'heavy'
export const oomCheckpointSubject = stream => `wip(${stream}): oom-checkpoint before heavy retry`

/**
 * Next step after a dispatch attempt: `{ retry: false, line: null }` when it was not a cap kill;
 * otherwise a split warning line, with `retry: true` only for a first standard-tier kill on a host whose RAM
 * holds the heavy cap and when the dispatcher was not aborted.
 */
export function planOomEscalation({ res, escalated, aborted, hostTotalBytes }) {
  if (!res.oom) return { retry: false, line: null }
  const heavyBytes = parseMemSize(HEAVY_WORKER_MEM_MAX)
  const from = `${res.memMax ?? '?'}`
  let blocked = null
  if (escalated || res.memTier === HEAVY_TIER) blocked = 'already-heavy'
  else if (aborted) blocked = 'dispatcher-aborted'
  else if (!(hostTotalBytes >= heavyBytes)) blocked = `host-ram<${HEAVY_WORKER_MEM_MAX}`
  const split = 'split this task into narrower streams'
  if (blocked) {
    return {
      retry: false,
      line: `[dispatch-worker] OOM_SPLIT_WARNING mem_max=${from} no_retry=${blocked}; ${split}`,
    }
  }
  return {
    retry: true,
    line: `[dispatch-worker] OOM_ESCALATE from=${from} to=${HEAVY_TIER}(${HEAVY_WORKER_MEM_MAX}) once; ${split}`,
  }
}

/** Commit an OOM-killed implement worker's WIP before the heavy retry; -> the report line. */
export function checkpointBeforeOomRetry({ worktree, stream, git = spawnGit }) {
  const ck = checkpointWorktree(worktree, {
    subject: oomCheckpointSubject(stream),
    git,
    excludes: WORKTREE_CHECKPOINT_EXCLUDES,
  })
  return `[dispatch-worker] OOM_CHECKPOINT committed=${ck.committed ? 1 : 0}${ck.error ? ` reason=${ck.error}` : ''}`
}

// ---------------------------------------------------------------------------------------------
// Pre-deadline WIP checkpoint
// ---------------------------------------------------------------------------------------------

/** Absolute job deadline (epoch seconds) exported by the kovo-dispatch job shell on the executing node. */
export const DEADLINE_ENV = 'KOVO_DISPATCH_DEADLINE_EPOCH_SEC'
/** Checkpoint this long before the deadline (run-batch SIGTERMs at the deadline). */
export const DEADLINE_CHECKPOINT_LEAD_MS = 90_000
export const deadlineCheckpointSubject = stream => `wip(${stream}): deadline-checkpoint`

/** kovo-dispatch job-shell line exporting the deadline, computed on the node that runs the job. */
export function deadlineEnvShellLine(timeoutSec) {
  if (!Number.isInteger(timeoutSec) || timeoutSec <= 0) {
    throw new TypeError(
      `deadline timeoutSec must be a positive integer, got ${JSON.stringify(timeoutSec)}`,
    )
  }
  return `${DEADLINE_ENV}=$(( $(date +%s) + ${timeoutSec} )); export ${DEADLINE_ENV}`
}

function spawnGit(cwd, args) {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 30_000 })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

/**
 * Arm the pre-deadline checkpoint for an implement worker. No deadline env -> inert. A malformed value is
 * reported (never guessed). The timer is unref'd; `stop()` disposes it. `say(line)` reports every outcome.
 */
export function startDeadlineCheckpoint({
  env,
  mode,
  worktree,
  stream,
  say,
  now = Date.now,
  timers = globalThis,
  git = spawnGit,
  leadMs = DEADLINE_CHECKPOINT_LEAD_MS,
}) {
  const inert = { armed: false, stop() {} }
  const raw = env[DEADLINE_ENV]
  if (raw === undefined || raw === '' || mode !== 'implement') return inert
  if (!/^\d{9,12}$/.test(String(raw).trim())) {
    say(
      `[dispatch-worker] DEADLINE_CHECKPOINT_DISABLED reason=invalid-${DEADLINE_ENV} value=${JSON.stringify(raw)}`,
    )
    return inert
  }
  const deadlineMs = Number(String(raw).trim()) * 1000
  const fire = () => {
    const r = checkpointWorktree(worktree, {
      subject: deadlineCheckpointSubject(stream),
      git,
      excludes: WORKTREE_CHECKPOINT_EXCLUDES,
    })
    const remaining = Math.max(0, Math.round((deadlineMs - now()) / 1000))
    const why = r.error ? ` reason=${r.error}` : ''
    say(
      `[dispatch-worker] DEADLINE_CHECKPOINT remaining=${remaining}s committed=${r.committed ? 1 : 0}${why}`,
    )
  }
  const timer = timers.setTimeout(fire, Math.max(0, deadlineMs - leadMs - now()))
  timer?.unref?.()
  return { armed: true, deadlineMs, stop: () => timers.clearTimeout(timer) }
}

// ---------------------------------------------------------------------------------------------
// Wide-lease preflight warning (advisory)
// ---------------------------------------------------------------------------------------------

/** Cited-file count above which one implement brief is flagged as a split candidate (advisory only). */
export const WIDE_LEASE_FILE_WARN = 8

/** `{ files, threshold, paths }` when a non-audit implement brief cites > WIDE_LEASE_FILE_WARN files, else null. */
export function wideLeaseWarning({ mode, audit, prompt }) {
  if (mode !== 'implement' || audit) return null
  const paths = extractCitedPaths(prompt).map(c => c.path)
  if (paths.length <= WIDE_LEASE_FILE_WARN) return null
  return { files: paths.length, threshold: WIDE_LEASE_FILE_WARN, paths }
}

export function formatWideLeaseWarning(stream, w) {
  return (
    `[kovo-dispatch] WIDE_LEASE_WARNING job=${stream} files=${w.files} threshold=${w.threshold} ` +
    'hint=split-into-narrower-streams (advisory; dispatch continues)'
  )
}
