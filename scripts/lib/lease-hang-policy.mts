/**
 * lease-hang-policy: THE per-job-kind hang policy (FLEET-CPU-OPTIMIZE b). A job is HUNG once it has run past its kind's
 * hang ceiling AND its output has not grown for HANG_LOG_IDLE_MS (output time = log / stdio mtime: regular files and
 * pipes both bump it on every write). Missing output evidence (unreadable log) is never "hung": nothing is killed or
 * released on a guess. Consumers:
 *  - run-batch: a job without an explicit `--job-timeout-sec` gets its kind's hang ceiling as a hang-aware default
 *    timeout (`armJobDeadline`): at the ceiling it is killed only if hung, else re-checked when it could next be hung.
 *    An explicit `--job-timeout-sec` stays a plain wall-clock kill.
 *  - run-batch-leases heartbeat: a hung job's lease is no longer renewed (and never re-recorded), so it lapses by TTL.
 *  - pool-leases: `leaseOwnerTreeAlive` — expiry is decided first, so no PID / process-group probe (nor a lease
 *    without a recorded PID start time) can keep a lease past its TTL; only a live heartbeat extends it.
 *  - velocity-watchdog-hung: run-tagged `node --test` trees past NODE_TEST_HANG_CEILING_MS escalate SIGTERM -> SIGKILL.
 *
 * Kinds without a ceiling (`generic` ad-hoc jobs, `warm-farm`, `kvm-cert`) are long-lived by design: explicit only.
 */
import { statSync } from 'node:fs'

import { armProgressAwareDeadline } from './worker-progress-deadline.mts'
import type { ProgressDeadlineIo } from './worker-progress-deadline.mts'

const MIN_MS = 60_000
/** Zero output growth for this long (past the ceiling) marks a job hung. */
export const HANG_LOG_IDLE_MS = 15 * MIN_MS
/** Run-tagged `node --test` runners past this wall time (and HANG_LOG_IDLE_MS silent) are escalated. */
export const NODE_TEST_HANG_CEILING_MS = 30 * MIN_MS
const GATE_HANG_CEILING_MS = 45 * MIN_MS
const AGENT_HANG_CEILING_MS = 45 * MIN_MS
const LAB_HANG_CEILING_MS = 90 * MIN_MS
/** Floor between two hang re-checks of one job (a log written "in the future" never spins the timer). */
const RECHECK_FLOOR_MS = 1000

/** Hang ceiling per pool job kind (`scripts/lib/pool-profiles.mjs` JOB_PROFILES); `null` = no default ceiling. */
const HANG_CEILING_BY_KIND_MS: Readonly<Record<string, number | null>> = Object.freeze({
  'coding-worker': AGENT_HANG_CEILING_MS,
  'codex-worker': AGENT_HANG_CEILING_MS,
  'kernel-review': AGENT_HANG_CEILING_MS,
  'code-audit': AGENT_HANG_CEILING_MS,
  'merge-gate': GATE_HANG_CEILING_MS,
  'worker-gate': GATE_HANG_CEILING_MS,
  'preflight-review': GATE_HANG_CEILING_MS,
  'pre-enqueue-check': GATE_HANG_CEILING_MS,
  tsc: GATE_HANG_CEILING_MS,
  'merge-train-check': GATE_HANG_CEILING_MS,
  'docker-build': LAB_HANG_CEILING_MS,
  'bench-scan': LAB_HANG_CEILING_MS,
  'flash-scan': LAB_HANG_CEILING_MS,
  'lab-witness': LAB_HANG_CEILING_MS,
  'warm-farm': null,
  'kvm-cert': null,
  generic: null,
})

/** The kind's hang ceiling (ms), or null when it has none. An unknown kind is a hard error, never a default. */
export function hangCeilingMs(kind: string): number | null {
  if (!Object.hasOwn(HANG_CEILING_BY_KIND_MS, kind)) {
    throw new TypeError(`lease-hang-policy: unknown job kind ${JSON.stringify(kind)}`)
  }
  return HANG_CEILING_BY_KIND_MS[kind] ?? null
}

/** True for a known kind WITH a hang ceiling; an unknown kind from a foreign environment is never escalated. */
export function hasHangCeiling(kind: string): boolean {
  return Object.hasOwn(HANG_CEILING_BY_KIND_MS, kind) && HANG_CEILING_BY_KIND_MS[kind] !== null
}

export type HangVerdict =
  | {
      readonly hung: false
      readonly reason: 'no_ceiling' | 'under_ceiling' | 'no_output_evidence' | 'output_recent'
    }
  | {
      readonly hung: true
      readonly ceilingMs: number
      readonly elapsedMs: number
      readonly idleMs: number
    }

export interface HangInput {
  readonly ceilingMs: number | null
  readonly startedAtMs: number
  readonly nowMs: number
  /** Latest output write (epoch ms), or null when no output channel could be observed. */
  readonly lastOutputMs: number | null
}

export function judgeHang(input: HangInput): HangVerdict {
  const { ceilingMs, startedAtMs, nowMs, lastOutputMs } = input
  if (ceilingMs === null) return { hung: false, reason: 'no_ceiling' }
  const elapsedMs = nowMs - startedAtMs
  if (!(elapsedMs >= ceilingMs)) return { hung: false, reason: 'under_ceiling' }
  if (lastOutputMs === null) return { hung: false, reason: 'no_output_evidence' }
  const idleMs = nowMs - lastOutputMs
  if (idleMs < HANG_LOG_IDLE_MS) return { hung: false, reason: 'output_recent' }
  return { hung: true, ceilingMs, elapsedMs, idleMs }
}

const ABSENT_CODES = new Set(['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM', 'ESRCH'])

/** Last write time of an output channel (file, or a `/proc/<pid>/fd/<n>` link), null when it cannot be observed. */
export function outputMtimeMs(path: string): number | null {
  try {
    return statSync(path).mtimeMs
  } catch (err) {
    if (ABSENT_CODES.has(String((err as NodeJS.ErrnoException).code))) return null
    throw err
  }
}

/** The run-batch job fields the policy reads (`startedAt` / `logPath` are unset until the job first starts). */
export interface HangJob {
  readonly name: string
  readonly kind?: string
  readonly startedAt?: number
  readonly logPath?: string
}

/** Hang verdict of a run-batch job by its own log; a job not yet started (or kind-less) is never hung. */
export function jobHangVerdict(job: HangJob, nowMs: number): HangVerdict {
  if (!job.kind || job.startedAt === undefined || !job.logPath) {
    return { hung: false, reason: 'no_output_evidence' }
  }
  return judgeHang({
    ceilingMs: hangCeilingMs(job.kind),
    startedAtMs: job.startedAt,
    nowMs,
    lastOutputMs: outputMtimeMs(job.logPath),
  })
}

export function formatHang(v: Extract<HangVerdict, { hung: true }>): string {
  const s = (ms: number) => `${Math.round(ms / 1000)}s`
  return `elapsed=${s(v.elapsedMs)} ceiling=${s(v.ceilingMs)} log_idle=${s(v.idleMs)}`
}

/** Mutable run-batch job slots `armJobDeadline` drives (cleared by run-batch's `clearJobTimers`). */
export interface DeadlineJob extends HangJob {
  state: string
  timeoutTimer?: NodeJS.Timeout
  timeoutReason?: string
}

export interface DeadlineSpec {
  /** Operator `--job-timeout-sec` (wall clock); undefined = the kind's hang ceiling. */
  readonly timeoutSec: number | undefined
  /** The job's resolved pool kind (its own `kind`, else the batch `--job-kind`, else `generic`). */
  readonly kind: string
  /** Heartbeat reader + line sink for the progress-aware sliding extension of an explicit `timeoutSec`. */
  readonly progress: ProgressDeadlineIo
}

/**
 * Arm a running job's deadline. Explicit `timeoutSec`: wall-clock kill, slid only for a worker whose PROGRESS heartbeats
 * show fresh commits (`worker-progress-deadline.mts`). Otherwise the kind's hang ceiling (if any):
 * at the ceiling `onExpire` runs only when the job is hung (zero log growth), else the check re-arms for the moment
 * the job could next qualify. `job.timeoutReason` names the deadline that fired, for run-batch's summary line.
 */
export function armJobDeadline(
  job: DeadlineJob,
  spec: DeadlineSpec,
  onExpire: () => void,
  now: () => number = Date.now,
): void {
  const { timeoutSec, kind } = spec
  if (timeoutSec) {
    const io = spec.progress
    armProgressAwareDeadline(job, { timeoutSec, io, lastOutputMs: outputMtimeMs, onExpire, now })
    return
  }
  const ceilingMs = hangCeilingMs(kind)
  const { startedAt, logPath } = job
  if (ceilingMs === null || startedAt === undefined || !logPath) return
  const check = () => {
    if (job.state !== 'running') return
    const t = now()
    const lastOutputMs = outputMtimeMs(logPath)
    const v = judgeHang({ ceilingMs, startedAtMs: startedAt, nowMs: t, lastOutputMs })
    if (v.hung) {
      job.timeoutReason = `HANG_CEILING kind=${kind} ${formatHang(v)}`
      onExpire()
      return
    }
    schedule(lastOutputMs === null ? HANG_LOG_IDLE_MS : lastOutputMs + HANG_LOG_IDLE_MS - t)
  }
  const schedule = (ms: number) => {
    job.timeoutTimer = setTimeout(check, Math.max(RECHECK_FLOOR_MS, ms))
    job.timeoutTimer.unref()
  }
  schedule(startedAt + ceilingMs - now())
}

/** The PID / process-group probes `leaseOwnerTreeAlive` needs (pool-leases passes its start-time and kill(0) probes). */
export interface OwnerProbes {
  /** `kill(target, 0)` succeeds or reports EPERM. */
  readonly signalable: (target: number) => boolean
  /** Start time of `pid`, or null when unavailable (the system does not tell, or the PID just exited). */
  readonly pidStartTime: (pid: number) => string | null
}

export interface OwnedLease {
  readonly pid?: unknown
  readonly pidStart?: string | null
  readonly pgid?: unknown
  readonly expiresAt: number
}

/**
 * Lease liveness. Expiry first: once the TTL lapsed no probe (owner PID or detached process group) keeps a lease.
 * Within TTL: the owner PID alive with its recorded start time (a v1 / foreign lease without one, or a host that
 * tells none, trusts the live PID until its TTL), else any live member of the lease's process group.
 */
export function leaseOwnerTreeAlive(
  lease: OwnedLease,
  nowMs: number,
  probes: OwnerProbes,
): boolean {
  if (!(lease.expiresAt > nowMs)) return false
  const pid = Number(lease.pid)
  if (Number.isInteger(pid) && pid > 0 && probes.signalable(pid)) {
    const current = probes.pidStartTime(pid)
    const recorded = lease.pidStart ?? null
    if (recorded === null || current === null || current === recorded) return true
  }
  const pgid = Number(lease.pgid)
  return Number.isInteger(pgid) && pgid > 1 && probes.signalable(-pgid)
}
