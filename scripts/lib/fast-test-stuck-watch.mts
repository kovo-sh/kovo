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
 * The text of a stop by this clock also says what the file's threads were doing just then and how much CPU time the file
 * had used on the clock, so a busy file, a blocked one and one that waits for an event can be told apart.
 *
 * The clock starts at the first poll, so a file that ends before it costs no `/proc` scan, and a warm process never
 * brings along the waits of the files it ran before.
 */
import { hostSystem, TICKS_PER_SEC } from './host-counters.mts'
import { groupTicks, lookAtThreads, threadWaits } from './proc-tree-cpu.mts'

/** The limits of one warm file: `stuckMs` on the file's own clock, `wallMs` is the outer stop. */
export interface FileLimits {
  readonly stuckMs: number
  readonly wallMs: number
}

/** The limit that stopped a file; `text` names it in the file's verdict ("still running at the <text>"). */
export interface FileStop {
  readonly limitMs: number
  readonly text: string
  /**
   * The file's CPU time on its clock; null: not known (the outer wall stop, or no readable waits). Against the `cpuMs` of
   * a file that ended (fast-test-cpu.mts) it lacks what came before the first poll (at most a second) and the time of a
   * process that left the file's tree, and it has that of processes nobody has waited for yet.
   */
  readonly cpuMs: number | null
}

const wallStop = (limitMs: number): FileStop => ({
  limitMs,
  text: `${limitMs / 1000}s wall cap`,
  cpuMs: null,
})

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

/** One poll of the file's processes: clock ticks per pid, and ns waited for a core per thread. */
interface Poll {
  readonly ticks: ReadonlyMap<number, number>
  readonly waits: ReadonlyMap<number, number>
}

function readPoll(pgid: number, maxAgeMs: number, procRoot: string): Poll | null {
  try {
    if (hostSystem() === 'darwin') return waitsUnknown('not known here (macOS keeps none)')
    const ticks = groupTicks(pgid, maxAgeMs, procRoot)
    return { ticks, waits: threadWaits(ticks.keys(), procRoot) }
  } catch (err) {
    return waitsUnknown(`unreadable (${(err as Error).message})`)
  }
}

const sum = (ticks: ReadonlyMap<number, number>): number =>
  [...ticks.values()].reduce((a, b) => a + b, 0)

/**
 * A name from `/proc` as one word: a process may call itself anything, and the readers of a gate log take a bare `tsc` or
 * `lint` in it for a failed check.
 */
const commandWord = (name: string): string => `cmd_${name.replace(/\W/g, '_')}`

/** ` [threads: ...]` for the text of a stop, or '' when no thread can be read. */
function threadsClause(pids: Iterable<number>, cpuTicks: number, procRoot: string): string {
  const look = lookAtThreads(pids, procRoot)
  if (look === null) return ''
  const inD = look.blocked.map(b => `${b.n} ${commandWord(b.command)} at ${b.at}`).join(', ')
  const rest = inD === '' ? `none in D, ${look.asleep} asleep` : `in D: ${inD}`
  const cpu = (cpuTicks / TICKS_PER_SEC).toFixed(1)
  return ` [threads: ${look.runnable} runnable, ${rest}; ${cpu}s CPU]`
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
 * the watch and says what the clock shows; the time since the last poll counts whole. `procRoot` is for tests.
 */
export function watchStuckFile(
  pgid: number,
  stuckMs: number,
  onStuck: (stop: FileStop) => void,
  procRoot = '/proc',
): () => number {
  const pollMs = Math.min(1000, Math.max(20, Math.floor(stuckMs / 8)))
  let polledAt: number | null = null
  let last: Poll | null = null
  let cpuTicks = 0
  let clockMs = 0
  const timer = setInterval(() => {
    const now = performance.now()
    const elapsed = now - (polledAt ?? now)
    const next = readPoll(pgid, pollMs / 2, procRoot)
    const waited = last === null || next === null ? 0 : waitedMs(last.waits, next.waits)
    // A process that left the tree takes its ticks with it: no growth then, never less than before.
    if (last !== null && next !== null) cpuTicks += Math.max(0, sum(next.ticks) - sum(last.ticks))
    clockMs += elapsed - Math.min(elapsed, waited)
    polledAt = now
    last = next ?? last
    if (clockMs < stuckMs) return
    clearInterval(timer)
    if (next === null) return onStuck(wallStop(stuckMs))
    const threads = threadsClause(next.ticks.keys(), cpuTicks, procRoot)
    const text = `${stuckMs / 1000}s limit that leaves out waits for a core${threads}`
    onStuck({ limitMs: stuckMs, text, cpuMs: (cpuTicks * 1000) / TICKS_PER_SEC })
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
