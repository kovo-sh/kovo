/**
 * CPU time of whole process trees, from one `/proc` scan: what the test children of every slot-holding runner on this
 * host actually burn (dynamic-test-slots.mts host pool capacity). Also how long one test file's threads waited for a
 * core, and what they were doing when it was stopped (fast-test-stuck-watch.mts).
 *
 * A tree's ticks are utime + stime + cutime + cstime over its live processes: a reaped child's time moves into its
 * parent's cutime / cstime, so the sum only grows while the tree keeps its members. A process whose ancestor was
 * reparented away leaves the tree (callers clamp the resulting drop).
 *
 * macOS gives the same times through `proc_pid_rusage` (host-counters.mts `readMacProcessTable`), without the processes of
 * other users.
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

function readProcs(root = '/proc'): Map<number, Proc> {
  const system = hostSystem()
  switch (system) {
    case 'linux':
      return readProcfs(root)
    case 'darwin':
      return readMacProcessTable()
    default:
      return assertNever(system)
  }
}

function readProcfs(root: string): Map<number, Proc> {
  const procs = new Map<number, Proc>()
  for (const name of readdirSync(root)) {
    const pid = Number(name)
    if (!Number.isInteger(pid)) continue
    try {
      procs.set(pid, parseProc(readFileSync(`${root}/${name}/stat`, 'utf8')))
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
  const out = new Map<number, number>()
  if (roots.size === 0) return out
  const procs = readProcs()
  for (const [pid, { ticks }] of procs) {
    let at = pid
    // A pid reused mid-scan could close a ppid loop: a chain never has more links than there are processes.
    for (let hops = 0; hops < procs.size && at > 0 && !roots.has(at); hops += 1)
      at = procs.get(at)?.ppid ?? 0
    if (!roots.has(at)) continue
    out.set(at, (out.get(at) ?? 0) + ticks)
  }
  return out
}

/** One `/proc` scan and when it was taken (`performance.now()`). */
interface ProcScan {
  readonly root: string
  readonly at: number
  readonly procs: ReadonlyMap<number, Proc>
}
let latest: ProcScan | null = null

/**
 * Process group `pgid` and every live descendant of a member, whatever group that one leads: a test's own children
 * mostly run detached (tests/helpers/spawn-async.ts). Read from the latest scan when it is at most `maxAgeMs` old
 * (watches that poll together share one), else from a new one. Each pid comes with its clock ticks (`procTreeTicks`).
 * `root` is where the process table is mounted.
 */
export function groupTicks(pgid: number, maxAgeMs: number, root: string): Map<number, number> {
  const now = performance.now()
  if (latest === null || latest.root !== root || now - latest.at > maxAgeMs)
    latest = { root, at: now, procs: readProcs(root) }
  const { procs } = latest
  const members = new Map<number, number>()
  for (const [pid, { ppid, pgrp, ticks }] of procs) {
    let member = pgrp === pgid
    let at = procs.get(ppid)
    for (let hops = 0; hops < procs.size && !member && at !== undefined; hops += 1) {
      member = at.pgrp === pgid
      at = procs.get(at.ppid)
    }
    if (member) members.set(pid, ticks)
  }
  return members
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
export function threadWaits(pids: Iterable<number>, root: string): Map<number, number> {
  readFileSync(`${root}/self/schedstat`) // missing here: the host has none, not a process that ended
  const waits = new Map<number, number>()
  let ran = 0
  for (const pid of pids) {
    for (const tid of unlessGone(() => readdirSync(`${root}/${pid}/task`)) ?? []) {
      const stat = unlessGone(() =>
        readFileSync(`${root}/${pid}/task/${tid}/schedstat`, 'utf8'),
      )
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

/** `read()`, or null whatever went wrong: for a look that only describes, and must not disturb what comes after it. */
function ifReadable<T>(read: () => T): T | null {
  try {
    return read()
  } catch {
    return null // ended, or not ours to read: the look is without this entry
  }
}

/** What the threads of some processes were doing at one moment. */
interface ThreadLook {
  /** On a core or waiting for one. */
  readonly runnable: number
  readonly asleep: number
  /** In uninterruptible sleep (`D`), counted per kernel function and command name, most frequent first. */
  readonly blocked: readonly { readonly at: string; readonly command: string; readonly n: number }[]
}

/**
 * One look at the live threads of `pids`; null when none can be read. `stat` and `wchan` take no lock a blocked thread
 * may hold (`cmdline` does, so the name is `comm`). A thread that woke up before its `wchan` was read, or whose `wchan`
 * is hidden, waited at `unknown`.
 */
export function lookAtThreads(pids: Iterable<number>, root: string): ThreadLook | null {
  const blocked = new Map<string, { at: string; command: string; n: number }>()
  let seen = 0
  let runnable = 0
  let asleep = 0
  for (const pid of pids) {
    for (const tid of ifReadable(() => readdirSync(`${root}/${pid}/task`)) ?? []) {
      const task = `${root}/${pid}/task/${tid}`
      const stat = ifReadable(() => readFileSync(`${task}/stat`, 'utf8'))
      if (stat === null) continue
      const nameEnd = stat.lastIndexOf(')')
      const state = stat[nameEnd + 2]
      seen += 1
      if (state === 'R') runnable += 1
      else if (state === 'S' || state === 'I') asleep += 1
      if (state !== 'D') continue
      const wchan = ifReadable(() => readFileSync(`${task}/wchan`, 'utf8'))?.trim() ?? ''
      const at = wchan === '' || wchan === '0' ? 'unknown' : wchan
      const command = stat.slice(stat.indexOf('(') + 1, nameEnd)
      const group = blocked.get(`${at} ${command}`) ?? { at, command, n: 0 }
      group.n += 1
      blocked.set(`${at} ${command}`, group)
    }
  }
  if (seen === 0) return null
  return { runnable, asleep, blocked: [...blocked.values()].sort((a, b) => b.n - a.n) }
}
