/**
 * Pre-enqueue shard engine (TEST-10X wave 1D): the merge gate's shard primitives, run in the advisory lane.
 *
 * Coordinator side (`pre-enqueue-sharded.mts` drives it):
 *   - placement (`placePreEnqueuePeers`): headroom picks (pool-scheduler `pickWithLeases`, job `pre-enqueue-check`,
 *     pool-headroom SHARD_GATE_MIN_HEADROOM), then floor picks (pool-headroom `selectCheckFloorNode` plus the straggler
 *     guard) of the online peers the headroom pass left: the node running the fewest checks, never one that a further
 *     shard would put over one runnable task per core. When every peer is over (`checks_over_capacity`) nothing is
 *     placed: the check runs on the nodes it holds and the late-join probe polls again, oldest waiting check first
 *     (`pre-enqueue-shard-line.mts`), until its queued tests run out. Zero merge-gate interference: every pick is a `pre-enqueue-check` placement
 *     transaction with `trackGateDemand: false` (pool-gate-demand `nextGateDemand` neither records nor clears a demand
 *     for it); a floor pick waits (`gate_priority`) while a merge-gate demand is fresh and never lands on a node holding
 *     a merge-gate lease; headroom picks keep the scheduler's merge-gate reservation (`admitByPriorityReservation`).
 *   - plan (`planPreEnqueueStream`): `planDynamicShards` over the provisional K (held nodes plus the online peers the
 *     start could not place); the unheld slots' heads lead the tail queue.
 *   - run (`runStreamedShards`): every shard runs its head, then pulls tail batches through the merge gate's tail queue
 *     (`createBatchDispatch`: WANT / DONE / END markers in the shard log, side-ssh delivery); while batches are queued
 *     and a joiner's head would not become the tail, a late-join probe, at once and then every placement poll, attaches
 *     every free node the queue pays for. In between it looks at the tests-only machines alone, whenever one is given
 *     back (tests-only-wake.mts).
 *     A conclusive failing-suite shard drains the queue (siblings finish their in-flight work and END, so every
 *     shard's failing files are reported); any other conclusive failure cancels the siblings. Each settled shard attests
 *     exactly head + finished batches (a lost shard without a failure of its own, `settleLostShard`, or one that
 *     left a claimed batch unfinished, is inconclusive and hands back everything it was given), so the coordinator can prove an exact cover of the selection.
 *     A primary that is placed later (`LatePrimary`, pre-enqueue-mac-first.mts) joins the same queue when it comes; the
 *     run ends without it once every file is settled.
 *
 * The shard side is `pre-enqueue-shard-cli.mts`.
 */
import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import {
  BATCH_POLL_MS,
  createBatchDispatch,
  type DeliverBatch,
  GATE_BATCH_TOKEN_RE,
  settleLostShard,
} from './gate-batch-dispatch.mts'
import {
  gateTimingsPath,
  medianExpectedMs,
  planDynamicShards,
  readGateTimings,
  readPlacementTimings,
  readShard1PreloadMs,
} from './gate-shard-balance.mts'
import { inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import { endJobWait, type JobWait, newJobWait } from './pool-critical-waiter.mts'
import { GATE_PRIORITY_REASON } from './pool-gate-demand.mts'
import { admissionRefusal } from './pool-headroom.mjs'
import { countChecks, logCheckFloorLoads, shardPickCapacity } from './pool-shard-floor-foreign.mts'
import { holdLeaseForWork } from './pool-lease-hold.mts'
import { releasePlacementLease } from './pool-leases.mjs'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import { type MacPick, refusalPasses } from './pre-enqueue-mac-wait.mts'
import { drainsSiblings } from './pre-enqueue-shard-failures.mts'
import type { ShardLine } from './pre-enqueue-shard-line.mts'
import type { MachineWake } from './tests-only-wake.mts'
import { countCleanHeldShards, logFloorStragglerChecks } from './sharded-gate-floor-straggler.mts'

type GateLibs = Awaited<ReturnType<typeof import('./remote-sharded-gate.mts').poolLibs>>
type PoolRow = Parameters<GateLibs['selectShardFloorNode']>[0][number] & {
  readonly testsOnly?: boolean
}
type Decision = object
type CheckLease = Parameters<typeof countChecks>[0][number]
/** The merge gate's lazily loaded pool libs plus the scheduler's leased pick. */
type PreEnqueuePoolLibs = GateLibs & {
  pickWithLeases(
    nodes: PoolRow[],
    o: {
      job: string
      minHeadroom: number
      leasePid: number
      wait: JobWait | null
      priority?: TicketPriority
      /** The job gets a node without any lease, and has it to itself. */
      alone?: boolean
    },
  ): { decision: Decision; lease: { id: string } | null }
  /** pool-headroom: the check floor pick (fewest running checks that fits, else a `checks_over_capacity` wait). */
  selectCheckFloorNode(
    nodes: PoolRow[],
    inflight: unknown,
    o: {
      lastPlacedAt: unknown
      cleanHeldShards: number
      checksByNode: ReturnType<typeof countChecks>
      shardCores: number
    },
  ): Decision
  /** pool-scheduler: hold the critical board waiter of `ownerPid`'s picks of `job` until the returned close. */
  openCriticalWait(job: string, ownerPid: number): () => void
  /** pool-scheduler: the nodes whose role (GATE-NODE a) admits `job`. */
  roleAdmittedNodes<N extends PoolRow>(nodes: readonly N[], job: string): N[]
  /** merge-gate-placement: the bounded placement wait (capacity waits re-poll every `pollSec`). */
  pickWithBoundedWait<T extends { action: string }>(
    pick: () => Promise<T>,
    o: { tag: string; sleep: (ms: number) => Promise<void> },
  ): Promise<T>
}
export type ShardResult = InfraVerdict<PreEnqueueResult>
interface ShardNodeRef {
  readonly node: string
  readonly host: string
}
export interface PeerPick extends ShardNodeRef {
  readonly leaseId: string
  /** Free core-equivalents at the pick (`shardPickCapacity`: floor picks raised toward the shard floor, within room). */
  readonly capacity: number
}

const JOB = 'pre-enqueue-check'

export async function preEnqueuePoolLibs(): Promise<PreEnqueuePoolLibs> {
  const { poolLibs } = await import('./remote-sharded-gate.mts')
  return (await poolLibs()) as PreEnqueuePoolLibs
}

/**
 * Hold a shard placement lease (`pre-enqueue-check`) for exactly the life of `run`, then release it (pool-lease-hold:
 * heartbeat while held). An unused lease is dropped through the same hold with an empty `run`.
 */
export function holdShardLease<T>(
  id: string,
  run: () => Promise<T>,
  say: (line: string) => void,
): Promise<T> {
  return holdLeaseForWork(
    {
      leaseId: id,
      jobKind: JOB,
      env: process.env,
      now: Date.now,
      tag: 'PRE_ENQUEUE_SHARD',
      say,
      release: lease => {
        try {
          return releasePlacementLease(lease)
        } catch (err) {
          say(
            `pre-enqueue shard lease ${lease} release failed: ${String(err)}; its TTL reclaims it`,
          )
          return false
        }
      },
    },
    { kind: 'async', run },
  )
}

/** The scheduler's leased headroom pick of one `pre-enqueue-check` shard node (SHARD_GATE_MIN_HEADROOM). */
export function headroomPick(lib: PreEnqueuePoolLibs, nodes: PoolRow[], wait: JobWait) {
  return lib.pickWithLeases(nodes, {
    job: JOB,
    minHeadroom: lib.SHARD_GATE_MIN_HEADROOM,
    leasePid: process.pid,
    wait,
  })
}

/** A machine one holder has to itself: hold its lease with `holdShardLease`. */
export interface AlonePick {
  readonly node: string
  readonly leaseId: string
}

/**
 * One look for a tests-only machine without any lease, for one holder alone (mac-docker-wait.mts), in the fleet lane
 * `priority`. `busy`: none is free now; `none`: none of `nodes` will be soon (`refusalPasses`), or `stop` aborted, after
 * which nothing is leased. Call it in a `withCriticalWaitScope`; `wait` is the caller's wait, kept across its looks.
 */
export async function pickAlone(
  lib: PreEnqueuePoolLibs,
  nodes: PoolRow[],
  priority: TicketPriority,
  wait: JobWait,
  stop: AbortSignal,
): Promise<MacPick<AlonePick>> {
  const { nodes: probed } = await lib.probePool({ nodes })
  if (stop.aborted) return 'none'
  const open = lib
    .roleAdmittedNodes(probed, JOB)
    .filter(n => refusalPasses(n, admissionRefusal(n, lib.JOB_PROFILES[JOB])))
  if (open.length === 0) return 'none'
  const { decision, lease } = lib.pickWithLeases(open, {
    ...{ job: JOB, minHeadroom: lib.SHARD_GATE_MIN_HEADROOM, leasePid: process.pid },
    ...{ wait, priority, alone: true },
  })
  return lease ? { node: String((decision as { node?: unknown }).node), leaseId: lease.id } : 'busy'
}

/**
 * One critical-pick scope of this process: its headroom picks (re)post a `pre-enqueue-check` board waiter while they
 * wait; however the scope ends (placed, fell through to a floor pick, timed out or threw) the waiter is dropped, so
 * normal picks on free nodes never yield behind a pick that stopped waiting. Shard retries that wait at the same time
 * share the waiter: the last one drops it.
 */
export async function withCriticalWaitScope<T>(
  lib: PreEnqueuePoolLibs,
  run: () => Promise<T>,
): Promise<T> {
  const close = lib.openCriticalWait(JOB, process.pid)
  try {
    return await run()
  } finally {
    close()
  }
}

/** One retry placement: a leased place, or why none (a transient `wait`, or a permanent `refuse`: stop retrying). */
export type RetryPick =
  | {
      readonly action: 'place'
      readonly node: string
      readonly host: string
      readonly leaseId: string
    }
  | { readonly action: 'wait' | 'refuse'; readonly reason: string }

/** The leased headroom pick of one retry node, classified (selectNode's `refuse` is never passed off as a wait). */
export function headroomRetryPick(
  lib: PreEnqueuePoolLibs,
  nodes: PoolRow[],
  wait: JobWait,
): RetryPick {
  const { decision, lease } = headroomPick(lib, nodes, wait)
  const d = decision as { action?: unknown; reason?: unknown; node?: unknown; host?: unknown }
  if (lease) {
    if (d.action !== 'place' || typeof d.node !== 'string')
      throw new Error(`pre-enqueue retry pick leased an unplaceable decision for ${String(d.node)}`)
    const host = typeof d.host === 'string' ? d.host : d.node
    return { action: 'place', node: d.node, host, leaseId: lease.id }
  }
  const reason = typeof d.reason === 'string' ? d.reason : String(d.action)
  if (d.action === 'wait' || d.action === 'refuse') return { action: d.action, reason }
  throw new Error(`pre-enqueue retry pick: unleased decision ${JSON.stringify(d.action)}`)
}

/** One retry node among `candidates` within the bounded wait; `leased` hears of its lease at once. */
export const pickRetryNode = (
  lib: PreEnqueuePoolLibs,
  candidates: PoolRow[],
  label: string,
  signal: AbortSignal,
  leased: (id: string) => void,
): Promise<RetryPick> => {
  // The check has run already: it asks for a machine beside those it holds.
  const wait = newJobWait(JOB, true, 'more')
  return withCriticalWaitScope(lib, () =>
    lib.pickWithBoundedWait(
      async (): Promise<RetryPick> => {
        if (signal.aborted) return { action: 'wait', reason: 'cancelled' }
        const state = await lib.probePool({ nodes: candidates })
        if (signal.aborted) return { action: 'wait', reason: 'cancelled' }
        const next = headroomRetryPick(lib, state.nodes, wait)
        if (next.action === 'place') leased(next.leaseId)
        return next
      },
      {
        tag: `pre-enqueue retry ${label}`,
        sleep: async (ms: number) => {
          try {
            await delay(ms, undefined, { signal })
          } catch (err) {
            if (!signal.aborted) throw err
          }
        },
      },
    ),
  ).finally(() => endJobWait(wait))
}

/** A place decision as a peer pick (shared `shardPickCapacity` weight); throws when it carries no probed capacity. */
function peerPick(decision: Decision, leaseId: string, minRatio: number): PeerPick {
  const d = decision as { node?: unknown; host?: unknown }
  const capacity = shardPickCapacity(decision, minRatio)
  if (typeof d.node !== 'string' || !Number.isFinite(capacity) || capacity <= 0)
    throw new Error(`pre-enqueue pick ${String(d.node)} carries no probed free capacity`)
  return { node: d.node, host: typeof d.host === 'string' ? d.host : d.node, leaseId, capacity }
}

/**
 * One advisory floor pick over `candidates`: never while a merge-gate demand is fresh (a `gate_priority` wait), never
 * on a node holding a merge-gate lease (any worker) or whose role refuses it (`roleAdmittedNodes`, the scheduler's own
 * rule), and never a demand record (`trackGateDemand: false`, job `pre-enqueue-check`).
 */
function floorPick(
  lib: PreEnqueuePoolLibs,
  rows: readonly PoolRow[],
  candidates: readonly PoolRow[],
  holding: readonly string[],
  leased: string[],
  say: (line: string) => void,
  wait: JobWait,
): PeerPick | null {
  const now = Date.now()
  const clean = countCleanHeldShards(rows, holding, n => lib.shardFloorStragglerCheck(n))
  const prof = lib.JOB_PROFILES[JOB]
  const { decision, lease } = lib.transactPlacement({
    jobKind: JOB,
    now,
    wait,
    trackGateDemand: false,
    select: state => {
      const { gateDemand } = state as typeof state & { readonly gateDemand: unknown }
      if (gateDemand) return { action: 'wait', reason: GATE_PRIORITY_REASON, gateDemand }
      const leases = state.leases as readonly CheckLease[]
      const gated = new Set(leases.filter(l => l.jobKind === 'merge-gate').map(l => l.node))
      const open = candidates.filter(n => !gated.has(n.name))
      const free = lib.roleAdmittedNodes(open, JOB)
      // The ledger is locked here: a check that placed a moment ago is counted before its load shows.
      return lib.selectCheckFloorNode(
        lib.withContainerReservations(free, state.leases, now),
        state.inflightByNode,
        {
          lastPlacedAt: state.lastPlacedAt,
          cleanHeldShards: clean,
          checksByNode: countChecks(leases, JOB),
          shardCores: prof.cores,
        },
      )
    },
    lease: () => ({
      jobKind: JOB,
      pid: process.pid,
      caller: 'pre-enqueue:shard-floor',
      ttlMs: lib.leaseTtlMs(JOB),
      cores: prof.cores,
      ramGb: prof.ramGb,
      containers: prof.containers,
    }),
  })
  if (lease) leased.push(lease.id)
  logFloorStragglerChecks(decision, clean, say)
  logCheckFloorLoads(decision, say)
  const d = lib.parsePickDecision(
    JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }),
  )
  if (lease && (d.action !== 'place' || !d.host))
    throw new Error(`pre-enqueue floor pick leased an unplaceable decision for ${d.node}`)
  if (!lease) {
    say(`pre-enqueue shard floor pick: none (${d.reason || d.action})`)
    return null
  }
  say(`pre-enqueue shard floor pick ${d.node} (below shard headroom)`)
  return peerPick(decision, lease.id, lib.SHARD_GATE_MIN_HEADROOM)
}

/**
 * Leased picks of distinct online `pool` nodes not `held`, up to `limit`: headroom picks best first, then floor picks,
 * all of them among the tests-only machines before any among the other nodes.
 * `unplaced`: online eligible peers left without a pick (the late-join slots); the check stays posted on them in `line`
 * until its caller leaves it. A node an older check waits for is passed over. A throw drops every lease taken.
 * `soon`: some node of `pool` takes the check, or may once a refusal that passes is over (`refusalPasses`) and no older
 * check waits for it. With older checks in line for every node, 89 of 89 checks waited their minute for nothing.
 * `wait`: the caller's wait for one more machine, kept across its calls.
 * `besides`: nodes outside `pool` the check still wants; it stays posted on them too. `wanted`: those of `pool` it wants.
 */
export async function placePreEnqueuePeers(
  lib: PreEnqueuePoolLibs,
  pool: readonly PoolRow[],
  held: readonly string[],
  limit: number,
  line: ShardLine,
  say: (line: string) => void,
  wait: JobWait,
  besides: readonly string[] = [],
): Promise<{
  readonly picks: PeerPick[]
  readonly unplaced: number
  readonly soon: boolean
  readonly wanted: readonly string[]
}> {
  // Peers are the nodes whose role admits the check: one without room for it now stays a late-join slot.
  const { nodes: probed } = await lib.probePool({ nodes: [...pool] })
  const online = lib.roleAdmittedNodes(
    probed.filter(n => n.online === true && !held.includes(n.name)),
    JOB,
  )
  const passing = lib
    .roleAdmittedNodes(probed, JOB)
    .filter(n => refusalPasses(n, admissionRefusal(n, lib.JOB_PROFILES[JOB])))
  const picks: PeerPick[] = []
  const leased: string[] = []
  let wanted: string[] = []
  const left = () =>
    online.filter(n => !picks.some(p => p.node === n.name || p.host === (n.host ?? n.name)))
  const open = () => (picks.length < limit ? line.open(left()) : [])
  try {
    for (const testsOnly of [true, false]) {
      const among = () => open().filter((n: PoolRow) => (n.testsOnly === true) === testsOnly)
      await withCriticalWaitScope(lib, async () => {
        for (let free = among(); free.length; free = among()) {
          const next = headroomPick(lib, free, wait)
          if (!next.lease) break
          leased.push(next.lease.id)
          picks.push(peerPick(next.decision, next.lease.id, 0))
        }
      })
      for (let free = among(); free.length; free = among()) {
        const holding = [...held, ...picks.map(p => p.node)]
        const pick = floorPick(lib, online, free, holding, leased, say, wait)
        if (!pick) break
        picks.push(pick)
      }
    }
    const passed = picks.length < limit ? left().length - open().length : 0
    if (passed) say(`pre-enqueue shard pick: ${passed} node(s) left to an older waiting check`)
    // A node this check skips as a straggler (it may hold enough shards already) is never kept from a younger one.
    wanted = left()
      .filter(n => lib.shardFloorStragglerCheck(n).verdict !== 'skip')
      .map(n => n.name)
    line.wait([...wanted, ...besides])
  } catch (err) {
    await Promise.all(leased.map(id => holdShardLease(id, async () => undefined, say)))
    throw err
  }
  const soon = picks.length > 0 || line.open(passing).length > 0
  return { picks, unplaced: left().length, soon, wanted }
}

/**
 * Dynamic plan over the held shards' capacities plus `slots` provisional late-join shards (weighted as the smallest
 * held one): held shards get their heads, the unheld slots' heads lead the tail queue. `pinned.files` join only the
 * heads of the held shards `pinned.shards`, each where it is predicted to finish first: a tests-only machine never gets
 * them, and neither does the tail queue it pulls from. Throws on a non-exact cover.
 */
export function planPreEnqueueStream(
  tests: readonly string[],
  held: readonly number[],
  slots: number,
  pinned: { readonly files: readonly string[]; readonly shards: readonly number[] },
  verifyExactCover: (
    all: readonly string[],
    parts: readonly (readonly string[])[],
  ) => { ok: boolean },
  repoRoot: string,
): { readonly heads: string[][]; readonly batches: string[][] } {
  const path = gateTimingsPath()
  const capacities = [...held, ...Array.from({ length: slots }, () => Math.min(...held))]
  const timings = readPlacementTimings(path, repoRoot, process.env)
  const plan = planDynamicShards(tests, capacities, timings, readShard1PreloadMs(path))
  const heads = plan.heads.map(h => h.files)
  const msOf = medianExpectedMs(timings)
  const slowestFirst = (a: string, b: string) => msOf(b) - msOf(a) || a.localeCompare(b)
  const load = plan.heads.map(h => h.expectedMs)
  for (const file of [...pinned.files].sort(slowestFirst)) {
    const ends = (i: number) => (load[i] + msOf(file)) / held[i]
    const at = pinned.shards.reduce((best, i) => (ends(i) < ends(best) ? i : best))
    heads[at].push(file)
    load[at] += msOf(file)
  }
  if (pinned.files.length) for (const i of pinned.shards) heads[i].sort(slowestFirst)
  const out = {
    heads: heads.slice(0, held.length),
    batches: [...heads.slice(held.length), ...plan.batches],
  }
  if (!verifyExactCover([...tests, ...pinned.files], [...out.heads, ...out.batches]).ok)
    throw new Error('invalid pre-enqueue stream plan: heads + batches are not an exact cover')
  return out
}

export interface StreamShard {
  readonly node: ShardNodeRef
  /** The shard's placement lease (null: shard 1 runs under the check's own post-job lease). */
  readonly leaseId: string | null
  readonly head: readonly string[]
  readonly token: string
  readonly logPath: string
  /** Shard 1: tsc + static ratchets beside its suites; every other shard is test-only. */
  readonly checks: boolean
}
interface ShardLaunch {
  readonly done: Promise<number>
  cancel(): void
}
interface SettledShard {
  readonly shard: StreamShard
  readonly result: ShardResult
  /** Every file the shard was handed (head + delivered batches): what an inconclusive shard leaves unattested. */
  readonly handed: readonly string[]
  /** The run on another node that decides for this shard (`StreamRun.secondRun`); `result` is then no verdict. */
  readonly second: Promise<ShardResult> | null
}
/** All nodes, or the tests-only machines alone: one of them was given back. */
export type LookAt = 'every' | 'machines'
export interface LateJoin {
  readonly slots: number
  /** Between two looks at all nodes. */
  readonly pollMs: number
  /** Ends the wait for the next look once a tests-only machine is given back; closed with the last one. */
  readonly wake: MachineWake
  /** One look at the nodes of `among`: leased picks beside the `held` ones, up to `limit`, in the order they join. */
  probe(
    held: readonly string[],
    limit: number,
    among: LookAt,
  ): Promise<readonly { readonly node: ShardNodeRef; readonly leaseId: string }[]>
  release(leaseId: string): void
  /** No further probe will run: the check stops waiting for nodes. */
  done(): void
}
/** A worker that may join while the stream runs. The stream stays open for it while files wait that no shard will run. */
export interface LatePrimary {
  /** null: it will not come (the check is cancelled). */
  readonly node: Promise<ShardNodeRef | null>
  /** Told all along how many batches no shard has taken yet. */
  queued(batches: number): void
}
interface StreamRun {
  /** Per-fanout id in every shard token (`streamToken`). */
  readonly gate: string
  readonly shards: readonly StreamShard[]
  readonly batches: readonly (readonly string[])[]
  readonly late: LateJoin | null
  /** null: the first shard's node is the primary. */
  readonly primary: LatePrimary | null
  /** `<dir>/shard-<k>.log` per shard. */
  readonly dir: string
  readonly signal: AbortSignal
  readonly deliver: DeliverBatch
  launch(shard: StreamShard): ShardLaunch
  /** The branch failed in a second run: hand out no more batches. */
  refused(): boolean
  /**
   * Starts the run that decides for an exited shard whose own result does not (a tests-only machine left some of its
   * `handed` files open); null: `verdict` decides. Its siblings go on meanwhile.
   */
  secondRun(
    shard: StreamShard,
    status: number,
    handed: readonly string[],
  ): Promise<ShardResult> | null
  /** An exited shard's verdict over exactly the files it attests (head + finished batches). */
  verdict(shard: StreamShard, status: number, attests: readonly string[]): ShardResult
  say(line: string): void
}

export function streamToken(gate: string, k: number): string {
  const token = `pe-${gate}-${k}`
  if (!GATE_BATCH_TOKEN_RE.test(token)) throw new Error(`invalid pre-enqueue stream token ${token}`)
  return token
}
export const newStreamGateId = (): string => randomBytes(6).toString('hex')

/** Run the shards over the tail queue until every one settled (see the module header). */
export async function runStreamedShards(run: StreamRun): Promise<{
  readonly settled: readonly SettledShard[]
  /** Batch files no shard ever pulled (every shard ended first). */
  readonly pending: readonly string[]
  readonly joined: number
}> {
  const shards = [...run.shards]
  const batchShard = (s: StreamShard) => ({ token: s.token, logPath: s.logPath, host: s.node.host })
  const dispatch = createBatchDispatch(shards.map(batchShard), run.batches, run.deliver)
  const launches: ShardLaunch[] = []
  const exits: (number | null)[] = []
  const settled: (SettledShard | null)[] = []
  let failed = false
  let awaited = run.primary !== null
  const stopAll = () => {
    dispatch.stop()
    for (const l of launches) l.cancel()
  }
  run.signal.addEventListener('abort', stopAll)
  const start = (s: StreamShard) => {
    const i = launches.length
    const launch = run.launch(s)
    launches.push(launch)
    exits.push(null)
    settled.push(null)
    void launch.done.then(code => void (exits[i] = code))
  }
  shards.forEach(start)
  const msOf = medianExpectedMs(readGateTimings(gateTimingsPath()))
  const running = () => exits.filter(e => e === null).length
  const live = () =>
    !failed && !run.signal.aborted && (awaited || running() > 0) && dispatch.pending().length > 0
  /**
   * How many joiners the queue pays for. Each reserves the next batch as its head: worth it only while
   * next_ms < queued_ms / running shards.
   */
  const room = () => {
    if (!live()) return 0
    const ms = dispatch.pending().map(b => b.reduce((sum, f) => sum + msOf(f), 0))
    let queued = ms.reduce((a, b) => a + b, 0)
    let joiners = 0
    while (joiners < ms.length && queued > (running() + joiners) * ms[joiners])
      queued -= ms[joiners++]
    return joiners
  }
  const settle = (i: number, fault: string | null) => {
    const s = shards[i]
    const l = dispatch.ledgers[i]
    const done = l.done.flatMap(d => d.files)
    const handed = [...s.head, ...done, ...l.claimed.flatMap(c => c.files)]
    const where = `pre-enqueue shard ${i + 1} on ${s.node.node}`
    const sound = fault === null && l.lost?.kind !== 'protocol_violation'
    const second = sound ? run.secondRun(s, exits[i] ?? 1, handed) : null
    if (second) {
      const result = inconclusive('no_verdict', `${where}: a run on another node decides`)
      settled[i] = { shard: s, result, handed, second }
      return
    }
    const own = (): ShardResult => {
      const v = run.verdict(s, exits[i] ?? 1, [...s.head, ...done])
      if (v.kind === 'conclusive' && !v.value.ok) return v
      if (fault) return inconclusive('crash', `${where}: ${fault}`)
      return l.claimed.length
        ? inconclusive('no_verdict', `${where} left ${l.claimed.length} batch(es) unfinished`)
        : v
    }
    const result = settleLostShard(l.lost, `${where} lost`, own, r => !r.ok)
    settled[i] = { shard: s, result, handed, second: null }
    if (result.kind === 'conclusive' && !result.value.ok) {
      failed = true
      // A failing suite drains the queue so in-flight siblings report their failures too; anything else cancels.
      if (drainsSiblings(result.value)) dispatch.drain()
      else stopAll()
    }
  }
  /** Files are left that wait for the late primary. */
  const wanted = () => awaited && dispatch.pending().length > 0
  const ended = new AbortController()
  const attach = async (late: LateJoin): Promise<number> => {
    let joined = 0
    const places = () => Math.min(late.slots - joined, room())
    const timer = () =>
      delay(late.pollMs, undefined, { signal: ended.signal }).catch((err: unknown) => {
        if (!ended.signal.aborted) throw err
      })
    let among: LookAt = 'every'
    let due: Promise<void> | null = null
    late.wake.looks()
    while (places() > 0) {
      const held = shards.map(s => s.node.node)
      const picks = await late.probe(held, places(), among)
      for (const [i, pick] of picks.entries()) {
        const k = shards.length + 1
        const token = streamToken(run.gate, k)
        const logPath = `${run.dir}/shard-${k}.log`
        // Same tick: no shard exits, fails or claims between this check and the spawn.
        const head = places() > 0 ? dispatch.attach({ token, logPath, host: pick.node.host }) : null
        if (!head) {
          for (const { leaseId } of picks.slice(i)) late.release(leaseId)
          return joined
        }
        const shard = { ...pick, head: [...head], token, logPath, checks: false }
        shards.push(shard)
        start(shard)
        joined++
        run.say(`PRE_ENQUEUE_LATE_JOIN shard=${k}@${pick.node.node} head=${head.length}`)
      }
      if (places() === 0) break
      due ??= timer()
      among = (await late.wake.wait(due)) === 'due' ? 'every' : 'machines'
      if (among === 'every') due = null
    }
    return joined
  }
  /** The late primary takes the next batch; without one it runs no shard. */
  const joinPrimary = ({ node }: LatePrimary) =>
    node.then(at => {
      awaited = false
      if (!at || ended.signal.aborted) return
      const k = shards.length + 1
      const token = streamToken(run.gate, k)
      const member = { token, logPath: `${run.dir}/shard-${k}.log`, host: at.host }
      const head = dispatch.attach(member)
      if (!head) return
      const shard = { node: at, leaseId: null, head, token, logPath: member.logPath }
      shards.push({ ...shard, checks: false })
      start(shards[k - 1])
      run.say(`PRE_ENQUEUE_PRIMARY_JOIN shard=${k}@${at.node} head=${head.length}`)
    })
  const primaryJoin = run.primary ? joinPrimary(run.primary) : null
  const { late } = run
  const attaching = late
    ? attach(late)
        .catch((err: unknown) => {
          run.say(`pre-enqueue late-join probe failed: ${String(err)}`)
          return 0
        })
        .finally(() => (late.wake.close(), late.done()))
    : Promise.resolve(0)
  try {
    while (wanted() || settled.some(s => s === null)) {
      // Exits recorded before this poll: the poll reads those logs to their end.
      if (!failed && run.refused()) {
        failed = true
        dispatch.drain()
      }
      const exited = exits.flatMap((e, i) => (e !== null && settled[i] === null ? [i] : []))
      for (const i of await dispatch.poll()) launches[i].cancel()
      for (const i of exited) settle(i, null)
      run.primary?.queued(dispatch.pending().length)
      if (wanted() || settled.some(s => s === null)) await delay(BATCH_POLL_MS)
    }
  } catch (err) {
    stopAll()
    await Promise.all(launches.map(l => l.done))
    for (const [i, s] of settled.entries())
      if (s === null) settle(i, `batch dispatch failed: ${String(err)}`)
  } finally {
    ended.abort()
    run.signal.removeEventListener('abort', stopAll)
  }
  if (!awaited) await primaryJoin
  const joined = await attaching
  return {
    settled: settled.filter((s): s is SettledShard => s !== null),
    pending: dispatch.pending().flat(),
    joined,
  }
}
