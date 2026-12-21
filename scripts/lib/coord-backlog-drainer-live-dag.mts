/**
 * Live DAG occupancy for coord-backlog drainer admission: busy jobs from `<state>/dag-runs/<run>/meta.json` plus
 * starting jobs the dispatcher has not yet recorded. A job whose DAG entry omitted `lease` takes the files of the
 * coord-backlog row it claimed (by stream id); otherwise its lease stays unknown (null) and `planWave` holds back
 * only its own stream. Non-coding pool leases (merge-gate, kernel-review, ...) hold no files and never appear here.
 */
import { lstatSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { CapacityDemand } from './coord-backlog-drainer-capacity.mts'
import { readDagRunMeta } from './kovo-dispatch-dag-inbox.mts'
import { ownerAlive } from './boot-safe-lock.mts'
import { judgeUnreadableDagRun } from './dag-run-dir-reap.mts'

const { DAG_ABORTED, DAG_SKIPPED, parseLease } = (await import(
  new URL('./kovo-dispatch-dag.mjs', import.meta.url).href
)) as {
  DAG_ABORTED: string
  DAG_SKIPPED: string
  parseLease(lease: string[], where: string): string[]
}

const BUSY = new Set(['active', 'pending'])
const TERMINAL = new Set(['ok', 'failed', DAG_SKIPPED, DAG_ABORTED])
const READ_ONLY_MODES: ReadonlySet<string> = new Set(['research', 'review', 'ops']) // hold a stream, no files

export type Reservation = { stream: string; files: string[]; demand: CapacityDemand }
/** `lease: null` = unknown (neither the DAG entry nor a claimed backlog row declares one). */
export type BusyJob = { pid: number; stream: string | null; lease: string[] | null }
export interface StartingWave {
  pid: number
  jobs: Reservation[]
}

export function missing(err: unknown): boolean {
  return (err as NodeJS.ErrnoException).code === 'ENOENT'
}

export function pathPresent(path: string): boolean {
  try {
    lstatSync(path)
    return true
  } catch (err) {
    if (!missing(err)) throw err
    return false
  }
}

export function readLiveDag(
  dir: string,
  waves: readonly StartingWave[] = [],
  claimed: ReadonlyMap<string, readonly string[]> = new Map(),
): { busyJobs: BusyJob[]; starting: (Reservation & { pid: number })[] } {
  const claimedLease = (stream: string | null) => {
    const files = stream === null ? undefined : claimed.get(stream)
    return files ? [...files] : null
  }
  const busyJobs: BusyJob[] = []
  const observed = new Map<number, Set<string>>()
  let names: string[]
  try {
    names = readdirSync(dir).sort()
  } catch (err) {
    if (!missing(err)) throw err
    names = []
  }
  for (const name of names) {
    if (name.startsWith('.')) continue // The dispatcher publishes initialized run directories by rename.
    const path = join(dir, name)
    const read = readDagRunMeta(path)
    if (!read.ok) {
      // Judged by the writer it records (the reaper's rule): pruned mid-scan or abandoned is skipped (the dispatcher's
      // next prune removes it); a possibly-live or unjudgeable writer may hide busy jobs, so fail closed.
      const j = judgeUnreadableDagRun(dir, name, ownerAlive)
      if (j.kind === 'gone' || j.kind === 'abandoned') continue
      throw new Error(`${path}: ${read.why} (owner=${j.source})`)
    }
    const { pid, owner, closed, nodes } = read.meta
    if (pid <= 0) throw new Error(`${path}: invalid DAG owner PID`)
    if (closed || !ownerAlive(pid, owner)) continue
    const streams = observed.get(pid) ?? new Set<string>()
    observed.set(pid, streams)
    for (const node of nodes) {
      if (node.stream !== null) streams.add(node.stream)
      if (BUSY.has(node.status)) {
        busyJobs.push({
          pid,
          stream: node.stream,
          lease: READ_ONLY_MODES.has(node.mode ?? '')
            ? []
            : node.lease
              ? parseLease(node.lease, `${path} job ${node.id}`)
              : claimedLease(node.stream),
        })
      } else if (!TERMINAL.has(node.status)) {
        throw new Error(`${path}: unknown DAG status ${JSON.stringify(node.status)}`)
      }
    }
  }
  return {
    busyJobs,
    starting: waves.flatMap(wave =>
      wave.jobs
        .filter(job => !observed.get(wave.pid)?.has(job.stream))
        .map(job => ({ ...job, pid: wave.pid })),
    ),
  }
}
