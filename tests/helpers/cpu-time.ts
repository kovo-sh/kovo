/**
 * CPU-time speed bounds for tests. A wall-clock speed assert (`performance.now() - t0 < N`) fails when a busy shard
 * host deschedules the test; CPU time (user + sys) does not grow with host load, so it still catches a real
 * regression (a quadratic scan, a slow guard) without flaking. Keep each converted bound at its old wall-clock value.
 *
 *  - `spawnSyncCpu`: `spawnSync` plus the child's CPU time, including every descendant the child reaped. Read as
 *    the delta of this process's reaped-children times (`/proc/self/stat` cutime + cstime) around the spawn, so it is
 *    Linux-only and throws elsewhere (it never falls back to the wall clock).
 *  - `spawnSyncCpuRelative`: a child's CPU time as a ratio over a calibration child run right before and after it.
 *    Absolute CPU time is NOT load-invariant on a shared SMT host: a busy sibling hyperthread and frequency scaling
 *    stretch the same work's CPU time ~2.5x (a ~2.1s guard measured 5.6s under gate concurrency). Both children pay
 *    the same contention, so the ratio holds; use it for any child whose CPU bound sits within ~3x of its idle cost.
 *  - `cpuTimed` / `startThreadCpuClock`: main-thread CPU time of a synchronous compute block
 *    (`process.threadCpuUsage`); the clock form spans a whole test body without re-indenting it.
 *
 * Only for speed asserts on a child process or pure compute. A timeout assert ("returns before the 20s deadline")
 * is about wall time by design and keeps its wall clock.
 */
import {
  type SpawnSyncOptionsWithStringEncoding,
  type SpawnSyncReturns,
  spawnSync,
} from 'node:child_process'
// Harness metrology: under a shadow gate unit tracer this helper's own `getconf` / `/proc/self/stat` are not inputs.
import { metrology } from '../../scripts/lib/gate-unit-metrology.mts'

let clockTicksPerSecond: number | null = null

/** `getconf CLK_TCK`: the unit of the /proc/self/stat time fields (read once per test process). */
function clockTicks(): number {
  if (clockTicksPerSecond !== null) return clockTicksPerSecond
  let out: string
  try {
    out = metrology().execFileSync('getconf', ['CLK_TCK'], { encoding: 'utf8' })
  } catch (err) {
    throw new Error(`cpu-time: getconf CLK_TCK failed: ${(err as Error).message}`)
  }
  const ticks = Number(out.trim())
  if (!Number.isInteger(ticks) || ticks <= 0)
    throw new Error(`cpu-time: getconf CLK_TCK returned ${JSON.stringify(out)}`)
  clockTicksPerSecond = ticks
  return ticks
}

/** cutime + cstime of this process, in clock ticks: CPU time of the children it has reaped so far. */
function reapedChildTicks(): number {
  let stat: string
  try {
    stat = metrology().readFileSync('/proc/self/stat', 'utf8')
  } catch (err) {
    throw new Error(`cpu-time: child CPU time needs /proc/self/stat (Linux): ${String(err)}`)
  }
  // Fields after the parenthesised comm start at field 3 (state); cutime and cstime are fields 16 and 17.
  const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  const cutime = Number(fields[16 - 3])
  const cstime = Number(fields[17 - 3])
  if (!Number.isInteger(cutime) || !Number.isInteger(cstime))
    throw new Error(`cpu-time: malformed /proc/self/stat: ${stat}`)
  return cutime + cstime
}

export interface CpuTimedSpawn {
  readonly result: SpawnSyncReturns<string>
  /** User + sys CPU of the child and its reaped descendants, in ms (clock-tick resolution, usually 10 ms). */
  readonly cpuMs: number
}

/** `spawnSync` with string output, plus the child's CPU time. */
export function spawnSyncCpu(
  command: string,
  args: readonly string[],
  options: SpawnSyncOptionsWithStringEncoding,
): CpuTimedSpawn {
  const ticks = clockTicks()
  const before = reapedChildTicks()
  const result = spawnSync(command, args, options)
  const cpuMs = ((reapedChildTicks() - before) * 1000) / ticks
  return { result, cpuMs }
}

export interface CpuRelativeSpawn extends CpuTimedSpawn {
  /** CPU ms of the costlier of the two calibration runs bracketing the measured child. */
  readonly calibrationCpuMs: number
  /** `cpuMs / calibrationCpuMs`: the measured child's cost in calibration units, stable under host contention. */
  readonly ratio: number
}

/**
 * `spawnSyncCpu` of `command`, bracketed by two runs of the calibration child `calibration` (same options). The
 * denominator is the costlier bracket, so contention that rises or falls across the measured run never inflates
 * the ratio. A calibration child that fails throws: an invalid yardstick never passes or fails the bound.
 */
export function spawnSyncCpuRelative(
  command: string,
  args: readonly string[],
  calibration: { readonly command: string; readonly args: readonly string[] },
  options: SpawnSyncOptionsWithStringEncoding,
): CpuRelativeSpawn {
  const calibrate = (): number => {
    const { result, cpuMs } = spawnSyncCpu(calibration.command, calibration.args, options)
    if (result.status !== 0 || cpuMs <= 0)
      throw new Error(
        `cpu-time: calibration child failed (status ${result.status}, ${cpuMs}ms CPU): ${result.stderr}`,
      )
    return cpuMs
  }
  const before = calibrate()
  const measured = spawnSyncCpu(command, args, options)
  const calibrationCpuMs = Math.max(before, calibrate())
  return { ...measured, calibrationCpuMs, ratio: measured.cpuMs / calibrationCpuMs }
}

/** Starts a main-thread CPU clock; the returned function reads the CPU ms (user + sys) spent since the start. */
export function startThreadCpuClock(): () => number {
  const before = process.threadCpuUsage()
  return () => {
    const used = process.threadCpuUsage(before)
    return (used.user + used.system) / 1000
  }
}

/** Main-thread CPU time (user + sys, ms) spent running the synchronous `fn`, with its return value. */
export function cpuTimed<T>(fn: () => T): { readonly value: T; readonly cpuMs: number } {
  const elapsed = startThreadCpuClock()
  const value = fn()
  return { value, cpuMs: elapsed() }
}
