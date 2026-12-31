/**
 * When a backend test file is stuck. A wall clock cannot say: on a loaded host it measures the host. So the file's clock
 * runs in wall time, except while the file waits for a core, and the file is stopped when that clock reaches `stuckMs`.
 * One rule for both executors, the isolated child (fast-test-spawn.mts) and the warm runner process
 * (fast-test-worker-pool.mts), and for a grader of the merge gate (own-clock-run.mts).
 *
 * Waiting is what the kernel says it is: the growth of the schedstat wait times of every thread in the file's process
 * group and its descendants (proc-tree-cpu.mts), per poll at most the wall time since the poll before. A thread that
 * ends between two polls takes its last wait with it, so a file that runs many processes shorter than a poll is
 * credited for only part of their waits. macOS keeps no such times: there the waits are not known, nothing is subtracted
 * and the file gets a plain wall limit, said once on stderr. The same goes for a Linux host whose schedstat cannot be read.
 *
 * A file that is stuck and still waits for cores (it left busy processes behind on a loaded host) meets the caller's
 * outer wall stop.
 *
 * The clock starts at the first poll, so a file that ends before it costs no `/proc` scan, and a warm process never
 * brings along the waits of the files it ran before.
 */
import { hostSystem } from './host-counters.mts'
import { groupPids, threadWaits } from './proc-tree-cpu.mts'

/** The limits of one warm file: `stuckMs` on the file's own clock, `wallMs` is the outer stop. */
export interface FileLimits {
  readonly stuckMs: number
  readonly wallMs: number
}

/** The limit that stopped a file; `text` names it in the file's verdict ("still running at the <text>"). */
export interface FileStop {
  readonly limitMs: number
  readonly text: string
}

const wallStop = (limitMs: number): FileStop => ({ limitMs, text: `${limitMs / 1000}s wall cap` })

let unknownSaid = false
/** Null: the waits are not known, and `why` was said once. */
function waitsUnknown(why: string): null {
  if (!unknownSaid) {
    unknownSaid = true
    process.stderr.write(
      `fast-test-stuck-watch: waits for a core ${why}; counting plain wall time\n`,
    )
  }
  return null
}

function readWaits(pgid: number, maxAgeMs: number): Map<number, number> | null {
  try {
    if (hostSystem() === 'darwin') return waitsUnknown('not known here (macOS keeps none)')
    return threadWaits(groupPids(pgid, maxAgeMs))
  } catch (err) {
    return waitsUnknown(`unreadable (${(err as Error).message})`)
  }
}

/** Ms the threads of `next` waited since `prev`; one that is new, or reuses an ended thread's id, started from zero. */
function waitedMs(prev: ReadonlyMap<number, number>, next: ReadonlyMap<number, number>): number {
  let ns = 0
  for (const [tid, wait] of next) {
    const before = prev.get(tid) ?? 0
    ns += wait >= before ? wait - before : wait
  }
  return ns / 1e6
}

/**
 * Watch the file that starts now in process group `pgid`; `onStuck` is called at most once. The returned function stops
 * the watch and says what the clock shows; the time since the last poll counts whole.
 */
export function watchStuckFile(
  pgid: number,
  stuckMs: number,
  onStuck: (stop: FileStop) => void,
): () => number {
  const pollMs = Math.min(1000, Math.max(20, Math.floor(stuckMs / 8)))
  let polledAt: number | null = null
  let waits: Map<number, number> | null = null
  let clockMs = 0
  const timer = setInterval(() => {
    const now = performance.now()
    const elapsed = now - (polledAt ?? now)
    const next = readWaits(pgid, pollMs / 2)
    const waited = waits === null || next === null ? 0 : waitedMs(waits, next)
    clockMs += elapsed - Math.min(elapsed, waited)
    polledAt = now
    waits = next ?? waits
    if (clockMs < stuckMs) return
    clearInterval(timer)
    const text = `${stuckMs / 1000}s limit that leaves out waits for a core`
    onStuck(next === null ? wallStop(stuckMs) : { limitMs: stuckMs, text })
  }, pollMs)
  return () => {
    clearInterval(timer)
    return clockMs + performance.now() - (polledAt ?? performance.now())
  }
}

/** `watchStuckFile` plus the outer wall stop, for a process no OS `timeout` wraps (a warm runner process). */
export function watchFileLimits(
  pgid: number | undefined,
  limits: FileLimits,
  onStop: (stop: FileStop) => void,
): () => void {
  const end = (stop: FileStop): void => {
    off()
    onStop(stop)
  }
  const wall = setTimeout(() => end(wallStop(limits.wallMs)), limits.wallMs)
  // No pid: the process never started, and its `error` event settles the file.
  const unwatch = pgid === undefined ? () => {} : watchStuckFile(pgid, limits.stuckMs, end)
  const off = (): void => {
    clearTimeout(wall)
    unwatch()
  }
  return off
}
