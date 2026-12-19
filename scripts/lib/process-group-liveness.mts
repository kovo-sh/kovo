/**
 * Process-group liveness for silent-child watchdogs (rule-6 systemic fix of the P0 / flaky start watchdog,
 * post-merge-p0-dispatch.mts `awaitStart`). A watched process group is live while EITHER its log grows OR its summed
 * CPU time grows; only a whole no-progress window with neither is a stall. A dispatcher busy on lease expansion, git
 * or a CPU-starved host (load 21 on 8 cores, 2026-12-17) prints nothing yet still burns CPU, so it is never killed;
 * an idle hung one is.
 *
 * CPU = utime + stime + cutime + cstime (clock ticks, `/proc/<pid>/stat` fields 14-17) summed over every process
 * whose pgrp is the group id. The reaped-children terms keep short-lived `git` children visible after they exit.
 *
 * Sampling is cheap: one `/proc` scan on the first silent poll after log growth (the CPU baseline of the window), and
 * one when the window elapses. Grown -> the window restarts from that sample; not grown -> stalled. An unreadable
 * `/proc` (no Linux procfs) gives no CPU signal: the window then ends on log silence alone, and the stall note names
 * the unavailable reason (telemetry, never a silent fallback).
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const PROC_ROOT = '/proc'
/** Fields after the `(comm)` close paren, 0-based: state=0 ppid=1 pgrp=2 ... utime=11 stime=12 cutime=13 cstime=14. */
const PGRP_FIELD = 2
const CPU_FIELDS = [11, 12, 13, 14] as const

type GroupCpu =
  | { kind: 'ticks'; ticks: number; procs: number }
  | { kind: 'unavailable'; reason: string }

const errCode = (err: unknown): string =>
  (err as NodeJS.ErrnoException | null)?.code ?? (err instanceof Error ? err.message : String(err))

/** Summed CPU ticks of the live members of process group `pgid` (0 procs = the group is gone: no progress). */
function sampleGroupCpu(pgid: number): GroupCpu {
  let names: string[]
  try {
    names = readdirSync(PROC_ROOT)
  } catch (err) {
    return { kind: 'unavailable', reason: `${PROC_ROOT} unreadable: ${errCode(err)}` }
  }
  let ticks = 0
  let procs = 0
  for (const name of names) {
    if (!Number.isInteger(Number(name))) continue // pid dirs only
    let stat: string
    try {
      stat = readFileSync(join(PROC_ROOT, name, 'stat'), 'utf8')
    } catch (err) {
      const code = errCode(err)
      if (code === 'ENOENT' || code === 'ESRCH') continue // exited between readdir and read: not a member
      return { kind: 'unavailable', reason: `${PROC_ROOT}/${name}/stat unreadable: ${code}` }
    }
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
    if (Number(fields[PGRP_FIELD]) !== pgid) continue
    const cpu = CPU_FIELDS.map(i => Number(fields[i]))
    if (cpu.some(n => !Number.isFinite(n)))
      return { kind: 'unavailable', reason: `${PROC_ROOT}/${name}/stat malformed` }
    ticks += cpu.reduce((a, b) => a + b, 0)
    procs += 1
  }
  return { kind: 'ticks', ticks, procs }
}

const describe = (s: GroupCpu): string =>
  s.kind === 'ticks'
    ? `group cpu ticks=${s.ticks} procs=${s.procs}`
    : `group cpu unavailable: ${s.reason}`

export type GroupLivenessVerdict = { kind: 'live' } | { kind: 'stalled'; note: string }

/**
 * One watched group's no-progress window (`windowMs`, the caller's registered budget). Call `tick(logGrew)` once per
 * poll; `stalled` means no log growth and no CPU growth over a whole window. `pgid` undefined (spawn failed, no pid)
 * gives no CPU signal.
 */
export function watchGroupLiveness(
  pgid: number | undefined,
  windowMs: number,
): { tick(logGrew: boolean): GroupLivenessVerdict } {
  const sample = (): GroupCpu =>
    pgid === undefined ? { kind: 'unavailable', reason: 'no pid' } : sampleGroupCpu(pgid)
  let lastProgress = Date.now()
  let base: GroupCpu | null = null // CPU at the start of the current window; null = take it on the next silent poll
  return {
    tick(logGrew) {
      if (logGrew) {
        lastProgress = Date.now()
        base = null
        return { kind: 'live' }
      }
      base ??= sample()
      if (Date.now() - lastProgress < windowMs) return { kind: 'live' }
      const now = sample()
      const grew = now.kind === 'ticks' && base.kind === 'ticks' && now.ticks > base.ticks
      if (!grew) return { kind: 'stalled', note: `no CPU progress (${describe(now)})` }
      lastProgress = Date.now()
      base = now
      return { kind: 'live' }
    },
  }
}
