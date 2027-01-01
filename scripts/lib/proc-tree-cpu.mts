/**
 * CPU time of whole process trees, from one `/proc` scan: what the test children of every slot-holding runner on this
 * host actually burn (dynamic-test-slots.mts host pool capacity). Also how long one test file's threads waited for a
 * core (fast-test-stuck-watch.mts).
 *
 * A tree's ticks are utime + stime + cutime + cstime over its live processes: a reaped child's time moves into its
 * parent's cutime / cstime, so the sum only grows while the tree keeps its members. A process whose ancestor was
 * reparented away leaves the tree (callers clamp the resulting drop).
 *
 * macOS (`ps -axo pid,ppid,pgid,time`, host-counters.mts) keeps no time of reaped children, so there a root's ticks are what
 * its tree was seen to burn, added up over the calls: what a child burns between the last call and its end is lost. A
 * root the last call did not have starts, as on Linux, with all that its live members ever burnt.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { hostSystem, readMacProcessTable } from './host-counters.mts'
import { assertNever } from './merge-infra-verdict.mts'

interface Proc {
  readonly ppid: number
  readonly pgrp: number
  readonly ticks: number
}

/** `/proc/<pid>/stat`: `comm` may hold spaces and parens, so fields restart after the LAST `)` (state = 0, ppid = 1, pgrp = 2). */
function parseProc(stat: string): Proc {
  const f = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  const ppid = Number(f[1])
  const pgrp = Number(f[2])
  const ticks = Number(f[11]) + Number(f[12]) + Number(f[13]) + Number(f[14])
  if (!Number.isInteger(ppid) || !Number.isInteger(pgrp) || !Number.isFinite(ticks))
    throw new Error(`unparseable /proc/<pid>/stat: ${JSON.stringify(stat.slice(0, 120))}`)
  return { ppid, pgrp, ticks }
}

function readProcs(): Map<number, Proc> {
  const system = hostSystem()
  switch (system) {
    case 'linux':
      return readProcfs()
    case 'darwin':
      return readMacProcessTable()
    default:
      return assertNever(system)
  }
}

function readProcfs(): Map<number, Proc> {
  const procs = new Map<number, Proc>()
  for (const name of readdirSync('/proc')) {
    const pid = Number(name)
    if (!Number.isInteger(pid)) continue
    try {
      procs.set(pid, parseProc(readFileSync(`/proc/${name}/stat`, 'utf8')))
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'ESRCH') throw err // exited between the listing and the read
    }
  }
  return procs
}

/**
 * Clock ticks burnt so far by each live root's process tree (the root included; gone roots are absent). A process
 * under two nested roots counts once, for the nearest one.
 */
export function procTreeTicks(roots: ReadonlySet<number>): Map<number, number> {
  const mac = hostSystem() === 'darwin'
  const out = new Map<number, number>()
  const burnt = new Map<number, number>()
  if (roots.size === 0) return out
  const procs = readProcs()
  for (const [pid, { ticks }] of procs) {
    let at = pid
    // A pid reused mid-scan could close a ppid loop: a chain never has more links than there are processes.
    for (let hops = 0; hops < procs.size && at > 0 && !roots.has(at); hops += 1)
      at = procs.get(at)?.ppid ?? 0
    if (!roots.has(at)) continue
    // A pid that burnt less than before is a new process under an old number.
    const before = mac && macTotals.has(at) ? (macBurnt.get(pid) ?? 0) : 0
    const grown = ticks < before ? ticks : ticks - before
    out.set(at, (out.get(at) ?? (mac ? (macTotals.get(at) ?? 0) : 0)) + grown)
    burnt.set(pid, ticks)
  }
  if (mac) [macBurnt, macTotals] = [burnt, new Map(out)]
  return out
}
/** macOS only: the ticks of each tree member at the last `procTreeTicks` call, and each root's sum so far. */
let macBurnt: ReadonlyMap<number, number> = new Map()
let macTotals: ReadonlyMap<number, number> = new Map()

/** One `/proc` scan and when it was taken (`performance.now()`). */
interface ProcScan {
  readonly at: number
  readonly procs: ReadonlyMap<number, Proc>
}
let latest: ProcScan | null = null

/**
 * Process group `pgid` and every live descendant of a member, whatever group that one leads: a test's own children
 * mostly run detached (tests/helpers/spawn-async.ts). Read from the latest scan when it is at most `maxAgeMs` old
 * (watches that poll together share one), else from a new one.
 */
export function groupPids(pgid: number, maxAgeMs: number): number[] {
  const now = performance.now()
  if (latest === null || now - latest.at > maxAgeMs) latest = { at: now, procs: readProcs() }
  const { procs } = latest
  const pids: number[] = []
  for (const [pid, { ppid, pgrp }] of procs) {
    let member = pgrp === pgid
    let at = procs.get(ppid)
    for (let hops = 0; hops < procs.size && !member && at !== undefined; hops += 1) {
      member = at.pgrp === pgid
      at = procs.get(at.ppid)
    }
    if (member) pids.push(pid)
  }
  return pids
}

/** `read()`, or null when its process or thread has ended. */
function unlessGone<T>(read: () => T): T | null {
  try {
    return read()
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOENT' || code === 'ESRCH') return null
    throw err
  }
}

/**
 * Per live thread of `pids`: the ns it has spent runnable but waiting for a core (`schedstat`: ns run, ns waited, slices).
 * Throws where the kernel does not keep these times.
 */
export function threadWaits(pids: readonly number[]): Map<number, number> {
  readFileSync('/proc/self/schedstat') // missing here: the host has none, not a process that ended
  const waits = new Map<number, number>()
  let ran = 0
  for (const pid of pids) {
    for (const tid of unlessGone(() => readdirSync(`/proc/${pid}/task`)) ?? []) {
      const stat = unlessGone(() => readFileSync(`/proc/${pid}/task/${tid}/schedstat`, 'utf8'))
      if (stat === null) continue
      const [run, wait] = stat.split(' ').map(Number)
      if (!Number.isFinite(run) || !Number.isFinite(wait))
        throw new Error(`unparseable schedstat: ${JSON.stringify(stat.slice(0, 120))}`)
      ran += run
      waits.set(Number(tid), wait)
    }
  }
  if (waits.size > 0 && ran === 0) throw new Error('schedstat holds no times')
  return waits
}
