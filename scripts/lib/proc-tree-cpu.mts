/**
 * CPU time of whole process trees, from one `/proc` scan: what the test children of every slot-holding runner on this
 * host actually burn (dynamic-test-slots.mts host pool capacity).
 *
 * A tree's ticks are utime + stime + cutime + cstime over its live processes: a reaped child's time moves into its
 * parent's cutime / cstime, so the sum only grows while the tree keeps its members. A process whose ancestor was
 * reparented away leaves the tree (callers clamp the resulting drop).
 */
import { readdirSync, readFileSync } from 'node:fs'

interface Proc {
  readonly ppid: number
  readonly ticks: number
}

/** `/proc/<pid>/stat`: `comm` may hold spaces and parens, so fields restart after the LAST `)` (state = 0, ppid = 1). */
function parseProc(stat: string): Proc {
  const f = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  const ppid = Number(f[1])
  const ticks = Number(f[11]) + Number(f[12]) + Number(f[13]) + Number(f[14])
  if (!Number.isInteger(ppid) || !Number.isFinite(ticks))
    throw new Error(`unparseable /proc/<pid>/stat: ${JSON.stringify(stat.slice(0, 120))}`)
  return { ppid, ticks }
}

function readProcs(): Map<number, Proc> {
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
  const out = new Map<number, number>()
  if (roots.size === 0) return out
  const procs = readProcs()
  for (const [pid, { ticks }] of procs) {
    let at = pid
    // A pid reused mid-scan could close a ppid loop: a chain never has more links than there are processes.
    for (let hops = 0; hops < procs.size && at > 0 && !roots.has(at); hops += 1)
      at = procs.get(at)?.ppid ?? 0
    if (roots.has(at)) out.set(at, (out.get(at) ?? 0) + ticks)
  }
  return out
}
