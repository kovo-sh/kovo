/**
 * shared-pool-probe: one look at the pool for every waiting job of a dispatch (kovo-dispatch --dag gives all its
 * batches one cache; a lone run-batch has its own). Looks are kept per NODE, so batches with different node scopes
 * share what they have in common, and a node that hangs holds up only the jobs that may run on it.
 *
 *   - A running look is awaited, never repeated. It may have begun before the lease release that woke the reader, so
 *     `since` (the release-journal position the oldest look began at) is where the reader's next wait starts: a release
 *     the look could not see wakes it again at once.
 *   - A finished look answers for `ttlMs`. After `invalidate()` (this reader was woken) it must be news to the reader:
 *     never the look it was refused on. A look another batch paid for counts only if no lease was released since it began.
 *   - Looks only: placement reads the lease ledger itself, in its own transaction, at every decision.
 */
import type { PoolNodeConfig } from './pool-registry.mts'
import { poolReleaseMark } from './pool-release-wait.mts'
import { releaseCursor, type ReleaseMark } from './post-job-release-wake.mts'

export type PlanNode = Pick<PoolNodeConfig, 'name'> & {
  readonly local?: boolean
  readonly interactive?: boolean
  readonly brokerNode?: boolean
  /** This batch's order among its nodes of one tier (pool-placement-tier); the planner keeps it out of the probes. */
  readonly spendRank?: number
}
export type ProbedNode = { readonly name: string }
export type PoolState = { readonly nodes: readonly ProbedNode[] }
/** Probe `nodes`; `onNode` may hand over each node as it answers, ahead of the slowest one. */
export type Probe = (
  nodes: readonly PlanNode[],
  onNode: (state: ProbedNode) => void,
) => Promise<PoolState>
export type SharedPoolState = PoolState & { readonly since: ReleaseMark }

/** One look at one node (`state` null: the probe returned nothing for it). */
interface Look {
  readonly seq: number
  readonly mark: ReleaseMark
  readonly state: Promise<ProbedNode | null>
  /** When the node answered; null while the look runs. */
  answeredAt: number | null
}
export interface PoolProbeReader {
  /** The state of `needed`, probing only the nodes without a usable look. */
  read(needed: readonly PlanNode[], probe: Probe, ttlMs: number): Promise<SharedPoolState>
  /** This reader was woken: its next read takes no look it has already judged. */
  invalidate(): void
}
export interface PoolProbeCache {
  /** One batch's view of the shared looks. */
  reader(env: Record<string, string | undefined>): PoolProbeReader
}

/** A lease was released after `mark`; without a journal that cannot be ruled out. */
const releasedSince = (mark: ReleaseMark): boolean =>
  mark.path === null || releaseCursor(mark.path, mark.offset).look().releasedAt !== null

export function createPoolProbeCache(now: () => number = Date.now): PoolProbeCache {
  const looks = new Map<string, Look>()
  let seq = 0

  /** Start one probe of `nodes` and record a look per node. */
  const start = (nodes: readonly PlanNode[], probe: Probe, mark: ReleaseMark): void => {
    seq++
    const pending = new Map<string, (state: ProbedNode | null) => void>()
    const answer = (name: string, state: ProbedNode | null): void => {
      pending.get(name)?.(state)
      pending.delete(name)
    }
    const run = (async () => {
      const state = await probe(nodes, n => answer(n.name, n))
      for (const n of nodes) answer(n.name, state.nodes.find(s => s.name === n.name) ?? null)
    })()
    for (const { name } of nodes) {
      const answered = new Promise<ProbedNode | null>(r => pending.set(name, r))
      const look: Look = {
        seq,
        mark,
        // A failed probe rejects every look it has not answered.
        state: Promise.race([answered, run.then(() => answered)]),
        answeredAt: null,
      }
      looks.set(name, look)
      look.state.then(
        () => (look.answeredAt = now()),
        () => looks.get(name) === look && looks.delete(name), // the next read probes again
      )
    }
  }

  return {
    reader(env) {
      const used = new Map<string, Look>() // the last look per node this reader was given
      let judged: ReadonlyMap<string, Look> = new Map() // the looks it had been given when it was last woken
      let woken = false
      const usable = (name: string, ttlMs: number): boolean => {
        const look = looks.get(name)
        if (look === undefined) return false
        if (look.answeredAt === null) return true
        if (now() - look.answeredAt >= ttlMs || judged.get(name) === look) return false
        return used.get(name) === look || !releasedSince(look.mark)
      }
      return {
        async read(needed, probe, ttlMs) {
          if (woken) judged = new Map(used)
          woken = false
          const mark = poolReleaseMark(env) // before the probe: a release during it still wakes
          const missing = needed.filter(n => !usable(n.name, ttlMs))
          if (missing.length > 0) start(missing, probe, mark)
          const given = needed.map(n => ({ name: n.name, look: looks.get(n.name)! }))
          const states = await Promise.all(given.map(g => g.look.state))
          for (const g of given) used.set(g.name, g.look)
          const oldest = given.reduce<Look | null>(
            (a, { look }) => (a === null || look.seq < a.seq ? look : a),
            null,
          )
          return { nodes: states.filter(s => s !== null), since: oldest?.mark ?? mark }
        },
        invalidate() {
          woken = true
        },
      }
    },
  }
}
