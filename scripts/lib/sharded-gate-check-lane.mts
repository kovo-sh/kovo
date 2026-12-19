/**
 * Check lane of a sharded merge gate ("shard 0"): with build consumers selected and at least two nodes held, the gate
 * runs worker-gate's check-only role (`--shard 0/K`, scripts/lib/worker-gate-roles.sh) on the freest held node
 * beside K = N-1 test shards (`--shard k/K --shard-role tests`, k = 1..K).
 *
 *   - The check shard runs every check phase (static / strict-scope / trailer / prod-deps / tsc / unwired, the vite
 *     prebuild check-prod-deps scans) and 0 tests: no `--shard-files`, no `--shard-batches` token, no tail pull.
 *   - Its NODE rejoins the tail: once the check shard exited with a conclusive `worker-gate: PASS`, the same leased
 *     node starts one more `tests` shard (`rejoinSlot`: `(K+1)/(K+1)`, KOVO_GATE_SKIP_PREBUILD=1) through the gate's
 *     late-join attach (sharded-gate-run.mts): the next queued batch is its head and it pulls the rest, while the
 *     queued work still pays for a joiner (else `SHARD_GATE_WIDEN_STOP`). A failed or killed check shard never
 *     rejoins. The rejoined shard is an ordinary test shard: its head and batches join the exact cover below.
 *   - The K test shards are planned by the unchanged dynamic balancer over the WHOLE selection with the test nodes'
 *     capacities only: build consumers pin to test shard 1's head (it prebuilds), shards 2..K skip the prebuild
 *     (KOVO_GATE_SKIP_PREBUILD=1) and pull the tail.
 *   - No build consumer, or one held node (it must also drain the test queue): shard 1 keeps checks beside its test
 *     share (the `shared` layout: worker-gate's legacy `--shard 1/N` lead, `--shard k/N` tests).
 *   - Verdict, fail closed (`checkLaneProblems`): the check shard printed `worker-gate: PASS`, ran no test file and
 *     no batch, and the test shards' (the rejoined one included) heads + finished batches are an exact disjoint
 *     cover of the selection.
 */
import type { ShardPlan } from './remote-sharded-gate.mts'

/** How a sharded gate runs its checks: a dedicated `0/K` check shard, or shard 1 beside its test share. */
export type CheckLane =
  | { readonly kind: 'dedicated' }
  | { readonly kind: 'shared'; readonly reason: string }

/** worker-gate role a shard process runs (worker-gate-roles.sh): `checks` = 0/K, `tests` = k/K --shard-role tests,
 * `shared` = the legacy layout (1/N lead, k/N tests, no role flag). */
export type GateShardRole = 'checks' | 'tests' | 'shared'

/** One shard slot of a gate: its worker-gate `--shard` spec and role. */
export interface ShardSlot {
  readonly spec: string
  readonly role: GateShardRole
}

const GATE_PASS_RE = /^worker-gate: PASS \(\d+s\)\s*$/m

/** The check shard's output carries worker-gate's conclusive PASS verdict line. */
export function checkShardPassed(output: string): boolean {
  return GATE_PASS_RE.test(output)
}

/** The layout for a selection with `buildConsumers` and `held` nodes leased at gate start. A selection without a
 * build consumer keeps the shared layout: every test shard then skips the vite prebuild, which only the check shard
 * would run. */
export function decideCheckLane(buildConsumers: readonly string[], held: number): CheckLane {
  if (buildConsumers.length === 0) return { kind: 'shared', reason: 'no_build_consumer' }
  if (held < 2) return { kind: 'shared', reason: 'one_held_node' } // that node must also drain the test queue
  return { kind: 'dedicated' }
}

/** Slot of node index `i` among `total` gate shards (`dedicated`: index 0 = `0/K`, index i = `i/K`, K = total-1). */
export function shardSlot(lane: CheckLane, i: number, total: number): ShardSlot {
  if (lane.kind === 'shared') return { spec: `${i + 1}/${total}`, role: 'shared' }
  return { spec: `${i}/${total - 1}`, role: i === 0 ? 'checks' : 'tests' }
}

/**
 * The dedicated lane's check-node rejoin slot among `total` planned gate shards (the `0/K` check shard and every
 * `k/K` test shard, late slots included, K = total-1): one more `tests` shard after all of them, `(K+1)/(K+1)`.
 */
export function rejoinSlot(total: number): ShardSlot & { readonly role: 'tests' } {
  return { spec: `${total}/${total}`, role: 'tests' }
}

/** What `shardSelectionArgs` reads off a shard (remote-sharded-gate.mts `Shard`). */
interface ShardArgs extends ShardSlot {
  readonly files: readonly string[]
  readonly token: string | null
}

/** worker-gate's `--shard` selection argv for one shard: the check shard names no file and pulls no batch. */
export function shardSelectionArgs(shard: ShardArgs): string {
  const head = `--shard-files ${shard.files.join(',')}`
  const tail = shard.token === null ? '' : ` --shard-batches ${shard.token}`
  switch (shard.role) {
    case 'checks':
      return `--shard ${shard.spec}`
    case 'tests':
      return `--shard ${shard.spec} --shard-role tests ${head}${tail}`
    case 'shared':
      return `--shard ${shard.spec} ${head}${tail}`
    default: {
      const never: never = shard.role
      throw new Error(`unknown gate shard role ${String(never)}`)
    }
  }
}

/** One log token: `dedicated` or `shared:<reason>`. */
export function formatCheckLane(lane: CheckLane): string {
  return lane.kind === 'dedicated' ? 'dedicated' : `shared:${lane.reason}`
}

/** Move the freest node (max probed capacity; the earliest on a tie) to index 0, in place: it hosts the check lane. */
export function freestFirst<T extends { readonly capacity: number }>(nodes: T[]): void {
  let best = 0
  for (const [i, n] of nodes.entries()) if (n.capacity > nodes[best].capacity) best = i
  if (best > 0) nodes.unshift(...nodes.splice(best, 1))
}

interface Selected {
  readonly files: readonly string[]
  readonly buildConsumers?: readonly string[]
}

/**
 * Plan N = `caps.length` shards. `dedicated`: plan the whole selection over the K = N-1 test nodes' capacities (`plan`
 * is the gate's planner; its heads are `k/K`) and add the check shard's empty `0/K` head.
 */
export async function planWithCheckLane<S extends Selected>(
  lane: CheckLane,
  caps: readonly number[],
  selection: S,
  plan: (caps: readonly number[], selection: S) => Promise<ShardPlan>,
): Promise<ShardPlan> {
  if (lane.kind === 'shared') return plan(caps, selection)
  const k = caps.length - 1
  const p = await plan(caps.slice(1), selection)
  if (p.kind !== 'planned') return p
  const heads = Array.from({ length: k }, (_, i) => p.lists[`${i + 1}/${k}`])
  if (heads.some(h => h === undefined))
    return { kind: 'invalid', reason: `test plan lacks a head of ${k} test shards` }
  return { ...p, lists: { [`0/${k}`]: [], ...p.lists } }
}

interface Cover {
  readonly ok: boolean
  readonly missing: readonly string[]
  readonly duplicated: readonly string[]
  readonly extraneous: readonly string[]
}

/** What one shard ran: its head, its finished batches' files, and its gate output. */
export interface ShardRan {
  readonly spec: string
  readonly head: readonly string[]
  readonly batches: readonly (readonly string[])[]
  readonly output: string
}

/**
 * Fail-closed check-lane verdict over every shard of a green run (`ran[0]` = the check shard); empty = sound.
 * `shared`: nothing beyond the gate's own whole-selection cover. `dedicated`: the check shard passed and ran no test
 * file and no batch, and the test shards (its node's rejoined `tests` shard included) exactly cover `selection`.
 */
export function checkLaneProblems(
  lane: CheckLane,
  selection: readonly string[],
  ran: readonly ShardRan[],
  verifyExactCover: (all: readonly string[], shards: readonly (readonly string[])[]) => Cover,
): string[] {
  if (lane.kind === 'shared') return []
  const [check, ...tests] = ran
  if (!check) return ['check lane: no shard ran']
  const out: string[] = []
  if (!checkShardPassed(check.output))
    out.push(`check lane ${check.spec}: no worker-gate PASS verdict`)
  if (check.batches.length > 0)
    out.push(`check lane ${check.spec}: pulled ${check.batches.length} test batch(es)`)
  if (check.head.length > 0)
    out.push(
      `check lane ${check.spec}: ran ${check.head.length} test file(s) (the check-only role runs 0)`,
    )
  if (tests.length === 0) out.push('check lane: no test shard ran')
  const c = verifyExactCover(
    selection,
    tests.flatMap(t => [t.head, ...t.batches]),
  )
  if (!c.ok)
    out.push(
      `test shards are not an exact cover of the test selection (missing=${c.missing.length}, ` +
        `duplicated=${c.duplicated.length}, extraneous=${c.extraneous.length})`,
    )
  return out
}
