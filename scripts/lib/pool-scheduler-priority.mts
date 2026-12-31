/**
 * pool-scheduler-priority (TD-FASTTRACK b): fleet-lane-aware placement for pool-scheduler `selectNode` /
 * `pickWithLeases`, so P0 work never starves behind non-critical `pre-enqueue-check` / `coding-worker` traffic.
 *
 *  - Lane: a pick's `priority` (`critical|high|normal|low` or `p0..p3`, any case; CLI `pick --priority`, else
 *    `KOVO_JOB_PRIORITY`, else `normal`). An unknown value is a usage error, never a silent `normal`.
 *  - P0 preemption (`criticalPlacement`): a `critical` pick of a PREEMPT_JOB_KINDS kind (`coding-worker`,
 *    `pre-enqueue-check`, `worker-gate`, `kernel-review`) sees live merge-gate leases as their plain live load only (no
 *    pool-gate-core-reserve top-up, no `yieldsGateNodes` whole-node refusal, so no `gate_cores_reserved` hold) and is
 *    admitted at the gate tier floor (GATE_PRIORITY_ADMISSION_RATIO) instead of the standard one. Every hard safety
 *    refusal stays: lifecycle state, disk floors, PSI ceilings, `insufficient_ram`, the remote worker RAM budget and
 *    the merge-gate RAM/IO reservation (`gates_saturated`).
 *  - Yield (`yieldToCritical`): a non-critical YIELD_JOB_KINDS pick gives up every node a live `critical` waiter of
 *    another process is posted on (the run-batch admission board, `<ledger dir>/pool-admission-waiters/`, shared with
 *    run-batch-admission.mjs), so freed capacity goes to the P0 first; all candidates contested -> a `priority_yield`
 *    wait. A `critical` pick that waits posts itself there (pool-scheduler `postCriticalWait`) and takes itself down once placed.
 *    A `low` pick of a LOW_YIELD_JOB_KINDS kind (a pre-queue Docker suite, merge-docker-suite.mts) yields only to a
 *    `critical` waiter of its own kind: the landing's suite, or a kernel check of a `critical` job, which asks as the same
 *    kind. The merge train's row tools, which ask as that kind in `normal`, yield to nobody.
 *    A speculative merge gate (`gatePickPriority`: `low`) yields to the same waiters: the landing holds the merge lock,
 *    and its suites once lost every worker to the next batch's gate (2026-12-30). A landing gate asks in `normal`,
 *    and so does the speculative gate of a batch with a `critical` ticket (`speculative_critical`).
 *    A waiter whose pid is gone is pruned by readers, so a crashed P0 never holds the pool.
 */
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { bootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import type { GateCpuLane, GatePriorityLane } from './gate-priority-lane.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import {
  TICKET_PRIORITIES,
  normalizeTicketPriority,
  type CriticalReason,
  type TicketPriority,
} from './merge-train-priority.mts'
import { leasesDisabled } from './pool-leases.mjs'

/** A job yielding every eligible node to a more urgent waiter (never a terminal refusal). */
export const PRIORITY_YIELD_REASON = 'priority_yield'
/** Env fallback of a pick's fleet lane (a `KOVO_JOB_*` per-job variable, dispatch-job-env.mts). */
const JOB_PRIORITY_ENV = 'KOVO_JOB_PRIORITY'
/** Kinds a `critical` pick may place onto reserved gate headroom. */
const PREEMPT_JOB_KINDS: readonly string[] = Object.freeze([
  'coding-worker',
  'pre-enqueue-check',
  'worker-gate',
  'kernel-review',
])
/** Non-critical kinds that yield to a waiting `critical` job. */
const YIELD_JOB_KINDS: readonly string[] = Object.freeze(['coding-worker', 'pre-enqueue-check'])
/** Kinds that yield in the `low` lane only, and the one kind whose `critical` waiter each yields to. */
const LOW_YIELDS_TO: ReadonlyMap<string, string> = new Map([
  ['merge-train-check', 'merge-train-check'],
  ['merge-gate', 'merge-train-check'],
])
const WAITERS_DIR = 'pool-admission-waiters'

/** One admission-board entry (run-batch-admission.mjs writes the same shape). */
export interface BoardWaiter {
  readonly owner: string
  readonly pid: number
  readonly job: string
  readonly priority: string
  readonly since: number
  /** The nodes it holds others back from; []: it waits, and nobody yields to it (pool-critical-waiter.mts `JobWait`). */
  readonly nodes: readonly string[]
}
/** The board operations a pick needs (`fileBoard`, or an in-memory board in tests). */
export interface WaiterBoard {
  list(): readonly BoardWaiter[]
  put(key: string, entry: BoardWaiter): void
  drop(key: string): void
}

/** Waiting-board location: beside the pool-leases ledger; `null` (process-local) when the ledger is too. */
export function admissionBoardDir(env: NodeJS.ProcessEnv = process.env): string | null {
  if (leasesDisabled(env, process.execArgv)) return null
  const root = env.KOVO_POOL_LEASES_PATH
    ? dirname(env.KOVO_POOL_LEASES_PATH)
    : resolveKovoStateDir(env)
  return join(root, WAITERS_DIR)
}

/** A pick's fleet lane: `raw` (CLI `--priority`), else `env.KOVO_JOB_PRIORITY`, else `normal`; unknown throws. */
export function placementLane(raw: unknown, env: NodeJS.ProcessEnv = {}): TicketPriority {
  const given = raw ?? (env[JOB_PRIORITY_ENV] || undefined)
  if (given === undefined) return 'normal'
  const lane = normalizeTicketPriority(given)
  if ((TICKET_PRIORITIES as readonly unknown[]).includes(lane)) return lane as TicketPriority
  throw new TypeError(
    `priority must be ${TICKET_PRIORITIES.join('|')} or p0..p3 (got ${JSON.stringify(given)})`,
  )
}

/**
 * The lanes of a job that repairs a branch the merge train or its pre-enqueue check bounced (FIRST-P90-1226-16 a): its
 * worker and its re-check take the next free node (`critical` placement), since the branch already waited for a whole
 * landing attempt. Its merge ticket keeps the branch's own lane (`mergePriority`, stated so placement never raises it)
 * and the operator reason that admitted it: a stated `critical` lane without its `criticalReason` is capped to `high`
 * (merge-train-priority.mts `admitTicketLane`), so every caller must say which reason it has, or null.
 */
export const repairLanes = (branch: {
  readonly mergePriority: TicketPriority | null
  readonly criticalReason: CriticalReason | null
}): {
  readonly priority: TicketPriority
  readonly mergePriority: TicketPriority
  readonly criticalReason?: CriticalReason
} => ({
  priority: 'critical',
  mergePriority: branch.mergePriority ?? 'normal',
  ...(branch.criticalReason === null ? {} : { criticalReason: branch.criticalReason }),
})

/**
 * `env` carrying a job's fleet lane to its job-done pool picks (pre-enqueue check, shard fanout, heavy offloads), which
 * read `KOVO_JOB_PRIORITY`; an absent lane returns `env` itself (the picks default to `normal`).
 */
export function withPlacementLane<E extends Readonly<Record<string, string | undefined>>>(
  env: E,
  lane: TicketPriority | null | undefined,
): E {
  return lane ? { ...env, [JOB_PRIORITY_ENV]: lane } : env
}

/**
 * The CPU lane a job's pre-enqueue check runs in on its node: `advisory` yields to every coding worker, which on a full
 * node stretched the re-check of a repaired branch from 4 to 25 minutes. A `critical` job (`repairLanes`, an urgent fix)
 * runs in the speculative gates' lane instead: ahead of workers, behind the landing gate.
 */
export const preEnqueueCpuLane = (env: NodeJS.ProcessEnv): GateCpuLane =>
  placementLane(undefined, env) === 'critical' ? 'speculative' : 'advisory'

/**
 * The fleet lane of a merge gate's picks, stated so an inherited `KOVO_JOB_PRIORITY` never decides it: a speculative gate
 * yields to a landing's waiting suite; the landing gate and a critical ticket's speculative gate yield to nobody.
 */
export const gatePickPriority = (lane: GatePriorityLane): TicketPriority =>
  lane === 'speculative' ? 'low' : 'normal'

/** Whether a pick of `jobKind` at `lane` takes the P0 preemption path. */
export function criticalPlacement(jobKind: unknown, lane: TicketPriority): boolean {
  return lane === 'critical' && typeof jobKind === 'string' && PREEMPT_JOB_KINDS.includes(jobKind)
}

type GateFold = { readonly gateCoresLeased?: number; readonly gateCoresLaunch?: number }

/**
 * The in-flight view a P0 pick sees: every node's merge-gate fold zeroed, so pool-gate-core-reserve adds no top-up
 * beyond the live + decayed launch load already in `cores` (the gate's real load still counts).
 */
export function withoutGateCoreFold<T extends GateFold>(
  inflightByNode: Readonly<Record<string, T>>,
): Record<string, T> {
  const out: Record<string, T> = {}
  for (const [node, v] of Object.entries(inflightByNode ?? {}))
    out[node] = { ...v, gateCoresLeased: 0, gateCoresLaunch: 0 }
  return out
}

/** Yield outcome of one non-critical pick: the candidate names it gives up and the waiter it yields to. */
export type CriticalYield =
  | { readonly kind: 'clear' }
  | { readonly kind: 'yield'; readonly nodes: ReadonlySet<string>; readonly by: BoardWaiter }

/**
 * The nodes of `candidates` a live `critical` waiter of ANOTHER pid (`selfPid`) is posted on, for a non-critical
 * YIELD_JOB_KINDS pick, or a waiter of the LOW_YIELDS_TO kind for a `low` pick of such a kind; `clear` for every other pick.
 */
export function yieldToCritical(
  jobKind: unknown,
  lane: TicketPriority,
  candidates: readonly string[],
  waiters: readonly BoardWaiter[],
  selfPid: number,
): CriticalYield {
  if (lane === 'critical' || typeof jobKind !== 'string') return { kind: 'clear' }
  const onlyTo = lane === 'low' ? LOW_YIELDS_TO.get(jobKind) : undefined
  if (onlyTo === undefined && !YIELD_JOB_KINDS.includes(jobKind)) return { kind: 'clear' }
  const names = new Set(candidates)
  const nodes = new Set<string>()
  let by: BoardWaiter | null = null
  for (const w of waiters) {
    if (w.priority !== 'critical' || w.pid === selfPid) continue
    if (onlyTo !== undefined && w.job !== onlyTo) continue
    const hit = (Array.isArray(w.nodes) ? w.nodes : []).filter(n => names.has(n))
    for (const n of hit) nodes.add(n)
    if (hit.length > 0 && (by === null || w.since < by.since)) by = w
  }
  return by ? { kind: 'yield', nodes, by } : { kind: 'clear' }
}

/** Board key of one pick's own critical waiter (one per process + job kind). */
export function criticalWaiterKey(pid: number, jobKind: string): string {
  return `pick-${pid}.${jobKind}`
}

const unlinkQuiet = (path: string): void => {
  try {
    unlinkSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
  }
}

/**
 * The file board under `dir` (atomic writes; unreadable entries skipped). Each entry is stamped on disk with
 * `boot: bootIdentity(pid)` (the field run-batch-admission posts on the same board) and pruned on read once its pid
 * is dead or reused after a reboot (`ownerAlive`); an entry without `boot` keeps the PID probe.
 */
export function fileBoard(dir: string): WaiterBoard {
  const pathOf = (key: string) => join(dir, `${key}.json`)
  return {
    list() {
      let names: string[]
      try {
        names = readdirSync(dir)
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return []
        throw err
      }
      const out: BoardWaiter[] = []
      for (const name of names.filter(n => n.endsWith('.json'))) {
        let entry: BoardWaiter
        try {
          entry = JSON.parse(readFileSync(join(dir, name), 'utf8')) as BoardWaiter
        } catch {
          continue // its owner dropped it meanwhile, or a foreign torn file: never a waiter
        }
        const boot = parseBootIdentity((entry as { boot?: unknown } | null)?.boot)
        if (Number.isInteger(entry?.pid) && !ownerAlive(entry.pid, boot))
          unlinkQuiet(join(dir, name))
        else out.push(entry)
      }
      return out
    },
    put(key, entry) {
      mkdirSync(dir, { recursive: true, mode: 0o700 })
      const tmp = `${pathOf(key)}.${process.pid}.tmp`
      try {
        writeFileSync(tmp, JSON.stringify({ ...entry, boot: bootIdentity(entry.pid) }), {
          mode: 0o600,
        })
        renameSync(tmp, pathOf(key))
      } finally {
        rmSync(tmp, { force: true })
      }
    },
    drop: key => unlinkQuiet(pathOf(key)),
  }
}

/** In-memory board (tests, and a process-local ledger). */
export function memoryBoard(): WaiterBoard {
  const m = new Map<string, BoardWaiter>()
  return {
    list: () => [...m.values()],
    put: (k, e) => void m.set(k, e),
    drop: k => void m.delete(k),
  }
}
