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
 *     and a joiner's head would not become the tail, a late-join probe every placement poll attaches one more node.
 *     A conclusive failing-suite shard drains the queue (siblings finish their in-flight work and END, so every
 *     shard's failing files are reported); any other conclusive failure cancels the siblings. Each settled shard attests
 *     exactly head + finished batches (a lost shard without a failure of its own, `settleLostShard`, or one that
 *     left a claimed batch unfinished, is inconclusive and hands back everything it was given), so the coordinator can prove an exact cover of the selection.
 *     A primary that is placed later (`LatePrimary`, pre-enqueue-mac-first.mts) joins the same queue when it comes; the
 *     run ends without it once every file is settled.
 *
 * Shard side (`runPreEnqueueShardCli`, routed from the `pre-enqueue-check.mts tree` CLI entry):
 *   - `stream` (`--test-only --files <head> --files-stream <token>`): one `run-fast-tests.sh --files-stream --json` runs
 *     the head and pulls every batch per file (`pre-enqueue-shard-stream.mts`); its receipt's `ran` is head + every batch.
 *   - `overlap` (shard 1: `--files` without `--test-only`): a `--checks-only` child (tsc + static ratchets) runs beside
 *     a `--test-only` child (its suites, streamed with `--files-stream`) instead of before it. Its CHECKS_PASSED line
 *     is relayed as soon as it prints; a checks failure cancels the suites; a suite failure still waits for the
 *     checks, so every diagnostic of both halves reaches the receipt.
 */
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { pipedChildExit } from './exit-settled-spawn.mts'
import {
  BATCH_POLL_MS,
  createBatchDispatch,
  type DeliverBatch,
  GATE_BATCH_TOKEN_RE,
  parseShardTestList,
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
import {
  assertNever,
  type ChildExit,
  exitStatus,
  inconclusive,
  type InfraVerdict,
} from './merge-infra-verdict.mts'
import { endJobWait, type JobWait, newJobWait } from './pool-critical-waiter.mts'
import { GATE_PRIORITY_REASON } from './pool-gate-demand.mts'
import { admissionRefusal } from './pool-headroom.mjs'
import { countChecks, logCheckFloorLoads, shardPickCapacity } from './pool-shard-floor-foreign.mts'
import { holdLeaseForWork } from './pool-lease-hold.mts'
import { releasePlacementLease } from './pool-leases.mjs'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import { refusalPasses } from './pre-enqueue-mac-wait.mts'
import { drainsSiblings } from './pre-enqueue-shard-failures.mts'
import type { ShardLine } from './pre-enqueue-shard-line.mts'
import { faultLine, INCONCLUSIVE_TAG, runStreamShard } from './pre-enqueue-shard-stream.mts'
import { RESULT_MARKER, remoteTreeVerdict } from './pre-enqueue-tree-result.mts'
import { countCleanHeldShards, logFloorStragglerChecks } from './sharded-gate-floor-straggler.mts'

type Env = NodeJS.ProcessEnv
type GateLibs = Awaited<ReturnType<typeof import('./remote-sharded-gate.mts').poolLibs>>
type PoolRow = Parameters<GateLibs['selectShardFloorNode']>[0][number]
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
      dryRun?: boolean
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
    },
  ): Decision
  /** pool-scheduler: hold the critical board waiter of `ownerPid`'s picks of `job` until the returned close. */
  openCriticalWait(job: string, ownerPid: number): () => void
  /** pool-scheduler: the nodes whose role (GATE-NODE a) admits `job` under the live leases (`{}`: could ever admit). */
  roleAdmittedNodes<N extends PoolRow>(
    nodes: readonly N[],
    job: string,
    inflightByNode: object,
  ): N[]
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

/** `headroomPick` would lease `node` now; nothing is leased, recorded or waited for. */
export function wouldPick(lib: PreEnqueuePoolLibs, node: PoolRow): boolean {
  const { decision } = lib.pickWithLeases([node], {
    job: JOB,
    minHeadroom: lib.SHARD_GATE_MIN_HEADROOM,
    leasePid: process.pid,
    wait: null,
    dryRun: true,
  })
  return (decision as { readonly action?: unknown }).action === 'place'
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
 * on a node holding a merge-gate lease or whose role holds it back for now (`roleAdmittedNodes`, the scheduler's own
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
      const free = lib.roleAdmittedNodes(open, JOB, state.inflightByNode)
      // The ledger is locked here: a check that placed a moment ago is counted before its load shows.
      return lib.selectCheckFloorNode(
        lib.withContainerReservations(free, state.leases, now),
        state.inflightByNode,
        {
          lastPlacedAt: state.lastPlacedAt,
          cleanHeldShards: clean,
          checksByNode: countChecks(leases, JOB),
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
 * Leased picks of distinct online `pool` nodes not `held`, up to `limit`: headroom picks best first, then floor picks.
 * `unplaced`: online eligible peers left without a pick (the late-join slots); the check stays posted on them in `line`
 * until its caller leaves it. A node an older check waits for is passed over. A throw drops every lease taken.
 * `soon`: some node of `pool` takes the check, or may once a refusal that passes is over (`refusalPasses`).
 * `wait`: the caller's wait for one more machine, kept across its calls.
 */
export async function placePreEnqueuePeers(
  lib: PreEnqueuePoolLibs,
  pool: readonly PoolRow[],
  held: readonly string[],
  limit: number,
  line: ShardLine,
  say: (line: string) => void,
  wait: JobWait,
): Promise<{ readonly picks: PeerPick[]; readonly unplaced: number; readonly soon: boolean }> {
  // Peers are the nodes whose role could ever admit the check: one held back only by a running gate (merge_checks_first)
  // stays a late-join slot, and each pick below applies the role rule to the live leases it sees.
  const { nodes: probed } = await lib.probePool({ nodes: [...pool] })
  const online = lib.roleAdmittedNodes(
    probed.filter(n => n.online === true && !held.includes(n.name)),
    JOB,
    {},
  )
  const soon = lib
    .roleAdmittedNodes(probed, JOB, {})
    .some(n => refusalPasses(n, admissionRefusal(n, lib.JOB_PROFILES[JOB])))
  const picks: PeerPick[] = []
  const leased: string[] = []
  const left = () =>
    online.filter(n => !picks.some(p => p.node === n.name || p.host === (n.host ?? n.name)))
  const open = () => (picks.length < limit ? line.open(left()) : [])
  try {
    await withCriticalWaitScope(lib, async () => {
      for (let free = open(); free.length; free = open()) {
        const next = headroomPick(lib, free, wait)
        if (!next.lease) break
        leased.push(next.lease.id)
        picks.push(peerPick(next.decision, next.lease.id, 0))
      }
    })
    for (let free = open(); free.length; free = open()) {
      const holding = [...held, ...picks.map(p => p.node)]
      const pick = floorPick(lib, online, free, holding, leased, say, wait)
      if (!pick) break
      picks.push(pick)
    }
    const passed = picks.length < limit ? left().length - open().length : 0
    if (passed) say(`pre-enqueue shard pick: ${passed} node(s) left to an older waiting check`)
    // A node this check skips as a straggler (it may hold enough shards already) is never kept from a younger one.
    const wanted = left().filter(n => lib.shardFloorStragglerCheck(n).verdict !== 'skip')
    line.wait(wanted.map(n => n.name))
  } catch (err) {
    await Promise.all(leased.map(id => holdShardLease(id, async () => undefined, say)))
    throw err
  }
  return { picks, unplaced: left().length, soon }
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
export interface LateJoin {
  readonly slots: number
  readonly pollMs: number
  /** One leased pick beside the `held` nodes, or null. */
  probe(
    held: readonly string[],
  ): Promise<{ readonly node: ShardNodeRef; readonly leaseId: string } | null>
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
  /** A joiner reserves the next batch as its head: worth it only while next_ms < queued_ms / running shards. */
  const widens = () => {
    const ms = dispatch.pending().map(b => b.reduce((sum, f) => sum + msOf(f), 0))
    const queued = ms.reduce((a, b) => a + b, 0)
    return ms.length > 0 && queued > running() * ms[0]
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
    while (joined < late.slots && live() && widens()) {
      await delay(late.pollMs, undefined, { signal: ended.signal }).catch((err: unknown) => {
        if (!ended.signal.aborted) throw err
      })
      if (!live() || !widens()) break
      const pick = await late.probe(shards.map(s => s.node.node))
      if (!pick) continue
      const k = shards.length + 1
      const token = streamToken(run.gate, k)
      const logPath = `${run.dir}/shard-${k}.log`
      // Same tick: no shard exits, fails or claims between this check and the spawn.
      const head =
        live() && widens() ? dispatch.attach({ token, logPath, host: pick.node.host }) : null
      if (!head) {
        late.release(pick.leaseId)
        break
      }
      const shard = { ...pick, head: [...head], token, logPath, checks: false }
      shards.push(shard)
      start(shard)
      joined++
      run.say(`PRE_ENQUEUE_LATE_JOIN shard=${k}@${pick.node.node} head=${head.length}`)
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
  const attaching = run.late
    ? attach(run.late)
        .catch((err: unknown) => {
          run.say(`pre-enqueue late-join probe failed: ${String(err)}`)
          return 0
        })
        .finally(run.late.done)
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

// ---------------------------------------------------------------------------------------------------------------
// Shard side: the tree CLI's stream and overlap modes.

const SHA_RE = /^[0-9a-f]{40}$/
type TreeIo = { cwd: string; env: Env; out: (line: string) => void }

type PreEnqueueShardCliMode =
  | {
      readonly kind: 'stream'
      readonly main: string
      readonly tip: string
      readonly head: string[]
      readonly token: string
    }
  | { readonly kind: 'overlap'; readonly argv: readonly string[] }
  | { readonly kind: 'usage' }

/** Null: the plain tree CLI handles `argv` (unscoped, pinned, `--checks-only`, a static `--test-only` list). */
export function preEnqueueShardCliMode(argv: readonly string[]): PreEnqueueShardCliMode | null {
  const has = (f: string) => argv.includes(f)
  const flag = (f: string) => (has(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  if (argv[0] !== 'tree' || !has('--files') || has('--pinned') || has('--checks-only')) return null
  if (!has('--test-only')) return { kind: 'overlap', argv }
  if (!has('--files-stream')) return null
  const [main, tip, token] = [flag('--main'), flag('--tip'), flag('--files-stream')]
  const head = parseShardTestList(flag('--files'))
  if (!SHA_RE.test(main) || !SHA_RE.test(tip) || !GATE_BATCH_TOKEN_RE.test(token) || !head)
    return { kind: 'usage' }
  return { kind: 'stream', main, tip, head, token }
}

export function runPreEnqueueShardCli(
  mode: PreEnqueueShardCliMode,
  io: TreeIo,
  script: string,
): Promise<number> {
  switch (mode.kind) {
    case 'usage':
      io.out(
        'usage: pre-enqueue-check.mts tree --main <sha> --tip <sha> --files <json> [--test-only] [--files-stream <token>]',
      )
      return Promise.resolve(2)
    case 'stream':
      return runStreamShard(mode, io)
    case 'overlap':
      return runOverlap(mode.argv, io, script)
    default:
      return assertNever(mode)
  }
}

/** One tree run's end (merge-infra-verdict ChildExit) and its verdict lines. */
type TreeLine = { readonly exit: ChildExit; readonly lines: readonly string[] }
const resultOf = (r: TreeLine) =>
  remoteTreeVerdict(exitStatus(r.exit), r.lines.join('\n'), 'this shard')

/** One child tree run: exit code and its verdict lines (the RESULT / INCONCLUSIVE lines are never relayed). */
function treeChild(
  script: string,
  argv: readonly string[],
  io: TreeIo,
): { readonly done: Promise<TreeLine>; kill(): void } {
  const child = spawn(process.execPath, [script, ...argv], {
    cwd: io.cwd,
    env: io.env,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const lines: string[] = []
  let partial = ''
  const take = (line: string) => {
    if (line.startsWith(RESULT_MARKER) || line.startsWith(INCONCLUSIVE_TAG)) lines.push(line)
    else io.out(line)
  }
  child.stdout.setEncoding('utf8')
  child.stdout.on('data', (chunk: string) => {
    const parts = (partial + chunk).split('\n')
    partial = parts.pop() ?? ''
    parts.forEach(take)
  })
  const done = pipedChildExit(child).then((exit): TreeLine => {
    if (partial) take(partial)
    return { exit, lines }
  })
  return {
    done,
    kill: () =>
      void (child.exitCode === null && child.signalCode === null && child.kill('SIGTERM')),
  }
}

const failed = (r: ShardResult) => r.kind === 'conclusive' && !r.value.ok

/**
 * Shard 1: `--checks-only` (tsc + static ratchets) beside `--test-only` (the suites). A conclusive checks failure
 * cancels the suites; otherwise both settle and every failure's diagnostics are kept (checks first).
 */
async function runOverlap(argv: readonly string[], io: TreeIo, script: string): Promise<number> {
  const flag = (f: string) => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  const range = ['tree', '--main', flag('--main'), '--tip', flag('--tip')]
  const stream = argv.includes('--files-stream') ? ['--files-stream', flag('--files-stream')] : []
  const started = Date.now()
  const checks = treeChild(script, [...range, '--checks-only'], io)
  const tests = treeChild(
    script,
    [...range, '--files', flag('--files'), '--test-only', ...stream],
    io,
  )
  const stop = () => {
    checks.kill()
    tests.kill()
  }
  process.once('SIGTERM', stop)
  try {
    const c = await checks.done
    const cr = resultOf(c)
    if (failed(cr) || cr.kind === 'inconclusive') tests.kill()
    const t = await tests.done
    return emitOverlap(c, cr, t, resultOf(t), Date.now() - started, io)
  } finally {
    process.removeListener('SIGTERM', stop)
  }
}

function emitOverlap(
  c: TreeLine,
  cr: ShardResult,
  t: TreeLine,
  tr: ShardResult,
  elapsedMs: number,
  io: TreeIo,
): number {
  const raw = (r: TreeLine) => {
    for (const line of r.lines) io.out(line)
    return exitStatus(r.exit)
  }
  if (cr.kind === 'conclusive' && !cr.value.ok) {
    const suites = tr.kind === 'conclusive' && !tr.value.ok ? tr.value : null
    const merged = suites
      ? {
          ...cr.value,
          detail: `${cr.value.detail}\n-- fast-test (overlapped) --\n${suites.detail}`,
          failedFiles: [...new Set([...cr.value.failedFiles, ...suites.failedFiles])],
          ...(suites.slowTests ? { slowTests: suites.slowTests } : {}),
        }
      : cr.value
    io.out(`${RESULT_MARKER}${JSON.stringify({ ...merged, elapsedMs })}`)
    return 1
  }
  if (tr.kind === 'conclusive' && !tr.value.ok) return raw(t)
  if (cr.kind === 'inconclusive') return c.lines.length ? raw(c) : faultLine(cr, io)
  if (tr.kind === 'inconclusive') return t.lines.length ? raw(t) : faultLine(tr, io)
  if (cr.value.ok && tr.value.ok) {
    // The checks half's plan / tsc / static beside the suites half's tests (pre-enqueue-phase-ms.mts).
    const checks = cr.value.phasesMs
    const suites = tr.value.phasesMs
    const phasesMs = checks && suites ? { phasesMs: { ...checks, tests: suites.tests } } : {}
    const receipt = { ...tr.value, tsc: cr.value.tsc, elapsedMs, ...phasesMs }
    io.out(`${RESULT_MARKER}${JSON.stringify(receipt)}`)
    return 0
  }
  return faultLine(
    { fault: 'no_verdict', detail: 'overlapped shard 1: a half settled without a verdict' },
    io,
  )
}
