/**
 * One sharded merge-gate run over planned shards (`remote-sharded-gate.mts` places nodes and plans; this runs them):
 *   - spawns every shard (static head via `--shard-files`, tail token via `--shard-batches`) and pumps the
 *     coordinator's tail queue (`gate-batch-dispatch.mts`) until every shard exited: idle shards pull the next
 *     batch, so shards finish within about one batch of each other whatever their node's load;
 *   - shards start through `ShardRun.spawn` (a remote node's `remote-gate`, or a local shard 1's worktree gate);
 *   - late join (`ShardRun.late`): while the gate is live and batches are queued, an attach probe runs every
 *     `pollMs`; each node it leases spawns the next provisional shard slot with the next queued batch as its head
 *     (`BatchDispatch.attach`), pulling the rest like any shard, until every slot is filled. Widening is decided
 *     from the remaining planned work and the measured per-file ms (the gate timings store): a joiner reserves the
 *     next batch as its head, so it attaches only while that head's predicted ms is below the queued ms per running
 *     shard, i.e. the joiner finishes its head before the running shards alone would drain the queue (`widenStop`;
 *     else `SHARD_GATE_WIDEN_STOP` and the probe loop ends: queued work only shrinks while shards only grow).
 *     Never attached: the held shards drain the queue. The probe loop is never awaited (an ended gate abandons
 *     it; the coordinator releases late leases);
 *   - check-node rejoin (dedicated check lane): in the same tick the `0/K` check shard exits with a conclusive
 *     `worker-gate: PASS`, its node (already leased and heartbeated: no placement, no new lease) attaches as the
 *     lane's rejoin slot (`(K+1)/(K+1)`, role `tests`) through the same attach + `widenStop` rule, logged as
 *     `SHARD_GATE_LATE_JOIN shard=<spec>@<check node>` (or `SHARD_GATE_WIDEN_STOP`). A failed / killed check shard
 *     never rejoins (fail-fast cancels as for any shard);
 *   - holds a timeout (sharded-gate-cross-host-retry.mts): a shard whose log proves it failed on timeouts alone
 *     (`timedOutShard`) cancels nothing. Its failing files re-run on another host at once, beside its running siblings
 *     (each such shard gets its own retry). They pass there: they count as run by that host, the files the shard passed
 *     stand, and the files it was handed but never ran are the head of a new shard on the retry host with the same spec
 *     and role (`SHARD_GATE_CONTINUE`; build consumers thus get their prebuild), which then pulls the tail like any
 *     shard. It also starts, with the next batch as its head, when nothing is left to rerun but queued batches have no
 *     shard left to pull them. Some only time out again: those get one last try, one at a time on a calm node, which
 *     decides the same way. They fail, time out there too, or no host takes the first retry: the shard's FAIL fails the
 *     gate then, exactly as below. Other work overloaded that calm node meanwhile: its timeouts say nothing and try again.
 *     No node gets calm: the gate is inconclusive. What bounds it: the new shard never gets a retried file, a shard spec
 *     gets one last try, and it repeats only while other work keeps overloading nodes that were calm; each run keeps the
 *     runner's per-file cap and the remote gate's wall ceiling, each wait for a node that same ceiling;
 *   - fails fast on anything else: the first non-zero shard, protocol break, or shard that ended after a failed
 *     delivery cancels its siblings (a cross-host retry already running for another shard ends on its own). After a failed
 *     delivery a shard ends on its own first (one told to wait is cancelled); its own conclusive failure is the gate's
 *     FAIL (`settleLostShard`), anything else is inconclusive. Its exit goes through the merge-infra verdict primitive:
 *     only a shard that printed a worker-gate
 *     verdict is a conclusive FAIL; a killed / crashed shard is inconclusive (`unavailable`: GATE_UNAVAILABLE, never a
 *     blamed branch);
 *   - replaces a lost node: a shard that exits 75 (unreachable / worker-gate INFRA_FAULT) proved nothing, and cancels
 *     nothing. All its files go back into the queue while shards pull (`SHARD_GATE_LOST`), else into a new shard with its
 *     spec and role on another node (`SHARD_GATE_CONTINUE`), as the check shard and the `1/K` shard, which prebuilds,
 *     always do. Nothing new starts on the lost node. No other node: no verdict, and the train tries the batch again. Its
 *     output stays in its own log: in the gate log it would read as a failure or a pass;
 *   - all shards green: the batch ledger must hold no claimed-but-unfinished batch and no undelivered batch, and
 *     heads + finished batches must be an exact disjoint cover of the selection (else inconclusive, fail closed);
 *     a held shard counts only for the files its own per-file verdicts pass, and its retry for the files it re-ran,
 *     each retry a clean run of exactly them by the same `aggregateGateShards`;
 *     a dedicated check shard (worker-gate --shard 0/K) must have PASSed with no batch pulled and the K test shards
 *     (the rejoined check node included) must exactly cover the rest (`sharded-gate-check-lane.mts`
 *     checkLaneProblems); then `aggregateGateShards`
 *     checks every shard's verdict and that it ran exactly head + its batches' files;
 *   - tests-only machines (tests-only-gate.mts) take the longest work that pays off the queue beside the shards, which leave
 *     it to them while the gate gets no longer for it (`BatchDispatch.withheld`: nobody joins then). They are no shards:
 *     nothing they do fails, cancels or widens the gate. What one leaves open goes back into the queue, or, once no
 *     shard pulls any more, into a new shard on a node of the retries (`rerun`), which decides like any shard. The gate
 *     stays open until then; the files they proved join the exact cover (`ledgerProblems`);
 *   - logs one GATE_TIMING line with per-shard walls (gate start -> exit; a late shard's includes its attach delay),
 *     their max-min spread, batches run and, for a late-join gate,
 *     `SHARD_GATE_DEMAND nodes=<picks at start> shard1=<node> late_join_ms=<ms,...>|never` (one ms per joiner),
 *     then one `GATE_SHARD_PLACEMENT shards=<spec>@<node>:<shard role>:<node role>:cpus=<range|unpinned>,...` line
 *     over every shard that ran (late joiners and the rejoined check node included; `cpus` = the shard's
 *     worker-memcap `GATE_CPU_PIN=` marker, `unpinned` when absent).
 */
import { randomBytes } from 'node:crypto'
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import {
  BATCH_POLL_MS,
  type BatchDispatch,
  type BatchShard,
  createBatchDispatch,
  LOCAL_SHARD_HOST,
  shardLossText,
} from './gate-batch-dispatch.mts'
import {
  medianExpectedMs,
  openBatches,
  readPlacementTimings,
  readShard1PreloadMs,
} from './gate-shard-balance.mts'
import { formatGateTiming, sampleGateLog } from './gate-timing-report.mts'
import { assertNever, inconclusive } from './merge-infra-verdict.mts'
import { nodeRole } from './pool-profiles.mjs'
import { checkShardPassed, type CheckLane, type GateShardRole } from './sharded-gate-check-lane.mts'
import {
  type CrossHostRetry,
  createRetryNodes,
  crossHostShardVerdict,
  retryFailedShardCrossHost,
  timedOutShard,
  type TimedOutShard,
} from './sharded-gate-cross-host-retry.mts'
import {
  clearedShards,
  type HeldShard,
  lastTryNote,
  ledgerProblems,
  type LostShard,
  shardVerdict,
} from './sharded-gate-settle.mts'
import { formatHostTimeoutCleared } from './merge-batch-gate-log-lines.mts'
import {
  recordOpenFiles,
  shareLines,
  startTestsOnlyShares,
  type TestsOnlyNode,
  type TestsOnlyShares,
  type TestsOnlySide,
} from './tests-only-gate.mts'
import { gateClockMs } from './tests-only-work.mts'
import type {
  Shard,
  ShardHandle,
  ShardNode,
  ShardPlan,
  ShardedGateDeps,
  ShardedGateRequest,
  ShardedGateResult,
} from './remote-sharded-gate.mts'

const FAILING_LINE_RE = /^\s*FAIL\s.*$|^worker-gate: (?:FAILED|ABORTED|INFRA)_PHASES=.*$/gm
/** worker-memcap.mjs `gate-slice-argv` stderr marker: the gates slice's pinned CPUs for this shard's gate. */
const GATE_CPU_PIN_RE = /^(?:worker-memcap: )?GATE_CPU_PIN=(\d[\d,-]*|unpinned)\s*$/m

type PlannedShards = Extract<ShardPlan, { kind: 'planned' }>
interface CoverCheck {
  readonly ok: boolean
  readonly missing: readonly string[]
  readonly duplicated: readonly string[]
  readonly extraneous: readonly string[]
}
export interface ShardRunLibs {
  verifyExactCover(all: readonly string[], shards: readonly (readonly string[])[]): CoverCheck
  aggregateGateShards(
    results: readonly { shard: string; node: string; exitCode: number; output: string }[],
    o: { expected: Record<string, number> },
  ): { ok: boolean; errors: string[] }
}
export interface ShardRun {
  readonly req: ShardedGateRequest
  readonly deps: ShardedGateDeps
  readonly lib: ShardRunLibs
  readonly shards: readonly Shard[]
  readonly plan: PlannedShards
  /** The selected fast-test files: heads + finished batches must cover exactly these. */
  readonly selection: readonly string[]
  /**
   * Dedicated check lane (shards[0], no tail pulls; its node rejoins the tail as `rejoin` after its PASS) or shard 1
   * sharing checks with tests (sharded-gate-check-lane).
   */
  readonly checkLane: RunCheckLane
  /** K of every `--shard k/K` spec (a late-join gate's provisional K counts the slots not yet attached). */
  readonly total: number
  readonly late: LateJoin | null
  /** Start one shard (the coordinator routes a local shard 1 to its worktree gate, any other to `deps.spawnShard`). */
  spawn(shard: Shard): ShardHandle
  /** The tests-only machines this gate may use, and how one of their runs starts; asked once the shards run. */
  readonly testsOnly: {
    open(): Promise<TestsOnlySide | null>
    /** Those leased when the gate was planned: the run gives each back once nothing pays there. */
    readonly planned: readonly TestsOnlyNode[]
    /** How long the gate may take for leaving files to them (`QueueNow`). */
    readonly leaveUntilMs: number | null
    pollMs(): Promise<number>
    spawn(argv: readonly string[], logPath: string): ShardHandle
  }
  /** Host for a conclusively failed shard's cross-host evidence retry (`sharded-gate-cross-host-retry.mts`). */
  readonly crossHost: CrossHostRetry
}
/** One provisional shard slot a late node attaches as (its spec / log / token were fixed when the gate started). */
export interface LateSlot {
  readonly spec: string
  /** A late slot is always a test shard: `tests` beside a check shard, or `shared` (the 1/N-lead layout). */
  readonly role: Exclude<GateShardRole, 'checks'>
  readonly logPath: string
  readonly token: string
}
/** The run's check lane: a dedicated lane carries the slot its check node rejoins the tail as. */
export type RunCheckLane =
  | {
      readonly kind: 'dedicated'
      /** One more `tests` slot (`rejoinSlot`) the check shard's node attaches as once that shard PASSed. */
      readonly rejoin: LateSlot & { readonly role: 'tests' }
    }
  | Extract<CheckLane, { readonly kind: 'shared' }>
/** The late-join widening of a gate that started below its provisional K: one slot per shard not yet attached. */
export interface LateJoin {
  /** Unheld provisional shards in spec order; each attach fills the next one. */
  readonly slots: readonly LateSlot[]
  /** Shard nodes leased at gate start (0: shard 1 runs where the single-node gate placed it, else those picks). */
  readonly startNodes: number
  /** Attach probe period (the merge-gate placement poll, <= GATE_DEMAND_TTL_MS: each probe refreshes the demand). */
  readonly pollMs: number
  /** One attach probe: a leased node passing shard headroom, or null. */
  probe(): Promise<ShardNode | null>
}
/**
 * A finished run; `dropped`: the train dropped the gate (`req.dropped`), every shard was cancelled and no shard log was read: it says nothing about the tip.
 */
export type ShardRunOutcome =
  | { readonly kind: 'result'; readonly result: ShardedGateResult }
  | { readonly kind: 'dropped' }

const readLog = (path: string) => (existsSync(path) ? readFileSync(path, 'utf8') : '')
const tick = () => new Promise(resolveP => setTimeout(resolveP, BATCH_POLL_MS))

/** `name:w,...` with w = capacity relative to the roomiest node (2 decimals): the logged per-node weights. */
export function formatShardWeights(nodes: readonly ShardNode[]): string {
  const max = Math.max(...nodes.map(n => n.capacity))
  return nodes.map(n => `${n.name}:${(n.capacity / max).toFixed(2)}`).join(',')
}

/** `GATE_SHARD_PLACEMENT shards=<spec>@<node>:<shard role>:<node role>:cpus=<range|unpinned>,...` (parseable). */
function formatShardPlacement(shards: readonly Shard[], outputs: readonly string[]): string {
  const one = (s: Shard, i: number) => {
    const cpus = GATE_CPU_PIN_RE.exec(outputs[i] ?? '')?.[1] ?? 'unpinned'
    return `${s.spec}@${s.node.name}:${s.role}:${nodeRole(s.node)}:cpus=${cpus}`
  }
  return `GATE_SHARD_PLACEMENT shards=${shards.map(one).join(',')}`
}

/**
 * Spawn every shard and pump the tail queue until all exited and every held shard's retry ended; fail-fast on the
 * first failing / lost shard. A late or continued shard is appended to `shards` (and the dispatch ledgers) in the same
 * tick it spawns, so indexes stay aligned.
 */
async function spawnAndPump(run: ShardRun, dispatch: BatchDispatch, shards: Shard[]) {
  const { deps, req } = run
  const t0 = deps.now()
  const walls: number[] = []
  const codes: number[] = []
  const ended: boolean[] = []
  const handles: ShardHandle[] = []
  const exits: Promise<void>[] = []
  let first = -1
  let exited = 0
  let pumpFault: string | null = null
  const joins: number[] = []
  const held = new Map<number, HeldShard>()
  const retries: Promise<void>[] = []
  const lost = new Map<number, LostShard>()
  /** Nodes that lost a shard: nothing of this gate starts there any more. */
  const lostNodes = new Set<string>()
  const lastTried = new Set<string>() // shard specs: a continued shard keeps the spec, and gets no second one
  let retrying = 0
  let continued = 0
  let reruns = 0
  const openId = randomBytes(6).toString('hex')
  let dequeued = 0
  const gateOver = new AbortController() // ends the abandoned attach-probe wait once the pump is done
  const msOf = medianExpectedMs(readPlacementTimings(req.timingsPath, req.repo, process.env))
  const batchMs = (b: readonly string[]) => b.reduce((ms, f) => ms + msOf(f), 0)
  const failFast = (i: number) => {
    if (first >= 0) return
    first = i
    dispatch.stop()
    handles.forEach((h, j) => j !== i && h.cancel())
    side.cancel()
  }
  const over = () => first >= 0 || pumpFault !== null || req.dropped?.aborted === true
  const runningOn = () => shards.filter((_, j) => !ended[j]).map(o => o.node.name)
  const log = (line: string) => logLine(line)
  const retryNodes = createRetryNodes({ ...run, running: runningOn, lost: lostNodes, over, log })
  /** Per shard: the work it had before its files, and how far the gate was when it started. */
  const preloadMs = readShard1PreloadMs(req.timingsPath)
  const began: number[] = []
  let clockMs = 0
  /** The pool shards that still pull, as the hand-out judges them. */
  const pulling = () =>
    shards.flatMap((s, i) => {
      if (i >= handles.length || ended[i] || s.token === null || dispatch.ledgers[i].ended)
        return []
      const slots = s.node.capacity
      const ms = batchMs(s.files) + batchMs(dispatch.handed(i)) + (i === 0 ? preloadMs : 0)
      return [{ slots, clockMs: (began[i] ?? 0) + ms / slots + dispatch.waitedMs(i) }]
    })
  const start = (s: Shard) => {
    const i = handles.length
    const pool = pulling()
    if (i >= run.shards.length && pool.length > 0) clockMs = Math.max(clockMs, gateClockMs(pool))
    began.push(clockMs)
    const h = run.spawn(s)
    handles.push(h)
    walls.push(0)
    codes.push(0)
    ended.push(false)
    exits.push(
      h.done.then(code => {
        exited++
        ended[i] = true
        walls[i] = Math.max(0, Math.round(deps.now() - t0))
        codes[i] = code
        const open = code !== 0 && first < 0 && !pumpFault
        const timed = open ? timeoutsAlone(i) : null
        if (timed) retries.push(hold(i, timed))
        else if (open && nodeLost(i)) retries.push(replace(i))
        else if (code !== 0 || dispatch.ledgers[i].lost) failFast(i)
        else if (s.role === 'checks') retries.push(rejoin(s))
      }),
    )
  }
  const verdictOf = (i: number, output: string) =>
    shardVerdict(dispatch.ledgers[i].lost, codes[i], output, `shard ${shards[i].spec}`)
  const nodeLost = (i: number) => {
    const v = verdictOf(i, readLog(shards[i].logPath))
    return v.kind === 'inconclusive' && v.fault === 'setup'
  }
  /** The exited shard's files when it failed on timeouts alone (see the header), else null. */
  const timeoutsAlone = (i: number): TimedOutShard | null => {
    const s = shards[i]
    const output = readLog(s.logPath)
    const v = verdictOf(i, output)
    if (v.kind !== 'conclusive' || v.value !== 'fail') return null
    return timedOutShard(output, [...s.files, ...dispatch.handed(i)])
  }
  /** Re-run a held shard's timeouts on another host beside its running siblings, then go on or fail the gate. */
  const hold = async (i: number, at: TimedOutShard) => {
    const s = shards[i]
    const h: HeldShard = { at, retried: null }
    held.set(i, h) // before any await: the pump and the gate's end must see it with the exit
    dispatch.retire(i)
    retrying++
    try {
      logLine(
        `SHARD_GATE_HOLD shard=${s.spec}@${s.node.name} timed_out=${at.failing.join(',')} ` +
          `passed=${at.passed.length} unrun=${at.rest.length} (siblings keep running)`,
      )
      const last = () => {
        lastTried.add(s.spec)
        return retryNodes.last(i, s.spec)
      }
      h.retried = await retryFailedShardCrossHost(run, s, readLog(s.logPath), {
        first: () => retryNodes.first(i, s.node),
        last: lastTried.has(s.spec) ? null : last,
      })
      switch (h.retried.kind) {
        case 'host_cleared':
          return resume(s, at.rest, h.retried.to)
        case 'unsettled':
          pumpFault ??= `no machine was calm enough for the last try of shard ${s.spec}`
          return failFast(i)
        case 'fail_stands':
          return failFast(i)
        default:
          return assertNever(h.retried)
      }
    } catch (err) {
      pumpFault ??= `cross-host retry of shard ${s.spec} failed: ${(err as Error)?.message ?? err}`
      failFast(i)
    } finally {
      retryNodes.done(i) // after `resume`: a continued shard starts on its retry's node before a last try may take it
      retrying--
    }
  }
  /** A running shard will ask for another batch. */
  const stillPulls = () =>
    shards.some(
      (o, j) =>
        !ended[j] && o.token !== null && !dispatch.ledgers[j].ended && !lostNodes.has(o.node.name),
    )
  /** Continue a cleared shard on its retry's host: the files it never ran, else queued batches nobody pulls. */
  const resume = (s: Shard, rest: readonly string[], node: ShardNode) => {
    if (first >= 0 || pumpFault) return
    if (rest.length === 0 && (stillPulls() || dispatch.pending().length === 0)) return
    startAgain(s, rest.length > 0 ? rest : null, node)
  }
  /** Start `s` again on `node` with `rest`, or with the next queued batch (null); false: nothing started. */
  const startAgain = (s: Shard, rest: readonly string[] | null, node: ShardNode): boolean => {
    const io = (id: string) => `${id.replace(/-c\d+$/, '')}-c${continued}`
    continued++
    const token = s.token === null ? null : io(s.token)
    const next = { ...s, node, logPath: io(s.logPath), token }
    const at = { token: token ?? '', logPath: next.logPath, host: node.host }
    const files = rest === null ? takeBatch(at) : dispatch.adopt(at) ? rest : null
    if (!files) return false
    logLine(
      `SHARD_GATE_CONTINUE shard=${s.spec}@${node.name} after=${s.node.name} head=${files.length}`,
    )
    shards.push({ ...next, files })
    start(shards[shards.length - 1])
    return true
  }
  /** Hand on the work of a shard whose node was lost before it gave a verdict, or end the gate without one. */
  const replace = async (i: number) => {
    const s = shards[i]
    const { done, claimed } = dispatch.ledgers[i]
    const at: LostShard = { batches: done.length + claimed.length, taken: false }
    lost.set(i, at) // before any await, as in `hold`
    lostNodes.add(s.node.name)
    dispatch.retire(i)
    retrying++
    const files = [...s.files, ...dispatch.handed(i)]
    const key = `lost-${i}`
    try {
      const why = JSON.stringify(readLog(s.logPath).trimEnd().split('\n').at(-1))
      logLine(
        `SHARD_GATE_LOST shard=${s.spec}@${s.node.name} files=${files.length} log=${s.logPath} last=${why}`,
      )
      at.taken = await handOn(s, files, key)
      if (!at.taken && !over()) pumpFault = 'its node was lost and no other node can take its work'
    } catch (err) {
      pumpFault ??= `its node was lost and its work not handed on: ${(err as Error)?.message ?? err}`
    } finally {
      if (!at.taken) failFast(i)
      retryNodes.done(key)
      retrying--
    }
  }
  const handOn = async (s: Shard, files: readonly string[], key: string): Promise<boolean> => {
    // Its checks or its prebuild are its own: no other shard of the gate does them.
    const leads = s.role === 'checks' || s.spec.startsWith('1/')
    if (!leads && stillPulls()) {
      if (files.length > 0) dispatch.giveBack(openBatches(files, pullers().length, msOf))
      return true
    }
    if (!leads && files.length === 0 && dispatch.pending().length === 0) return true
    const node = await otherNode(key, s.node)
    if (!node || over()) return false
    if (leads || files.length > 0) return startAgain(s, files, node)
    startAgain(s, null, node) // it held no file: a queue that is empty by now needs no shard
    return true
  }
  /** The next queued batch as the head of a shard that starts now, or null. */
  const takeBatch = (at: BatchShard): readonly string[] | null => {
    const files = dispatch.attach(at)
    if (files) dequeued++
    return files
  }
  /** Files a tests-only machine left open once nobody pulls: a new shard on a node of the retries; false: no node. */
  const rerun = async (files: readonly string[], from: Pick<ShardNode, 'name'>) => {
    const n = ++reruns
    const key = `tests-only-${n}`
    retrying++
    try {
      const node = await otherNode(key, from)
      if (!node || over()) return false
      // k/N of its own: no planned or late slot counts beyond `total`.
      const spec = `${run.total + n}/${run.total + n}`
      const io = { logPath: `${req.logPath}.open-${n}`, token: `${openId}-${n}` }
      if (!dispatch.adopt({ ...io, host: node.host })) return false
      logLine(
        `SHARD_GATE_OPEN_FILES shard=${spec}@${node.name} after=${from.name} files=${files.length}`,
      )
      shards.push({ node, spec, role: 'tests', ...io, files, alone: false })
      start(shards[shards.length - 1])
      return true
    } catch (err) {
      logLine(`SHARD_GATE_OPEN_FILES failed: ${(err as Error)?.message ?? err}`)
      return false
    } finally {
      retryNodes.done(key)
      retrying--
    }
  }
  /** A node for work that `from` left: one of the retries' nodes, else the coordinator's own worktree. */
  const otherNode = async (key: string, from: Pick<ShardNode, 'name'>) =>
    (await retryNodes.first(key, from)) ?? (await localShardNode())
  /** The coordinator's own worktree when shard 1 runs there, once that shard ended (no retry ever takes it). */
  const localShardNode = async (): Promise<ShardNode | null> => {
    const node = shards.find(s => s.node.host === LOCAL_SHARD_HOST)?.node ?? null
    while (node && !over() && runningOn().includes(node.name)) await tick()
    return node && lostNodes.has(node.name) ? null : node
  }
  shards.forEach(start)
  /** A shard or a held shard's retry is still running. */
  const running = () => exited < handles.length || retrying > 0
  const live = () => first < 0 && running() && dispatch.pending().length > 0
  // Only tail-pulling shards drain the queue (the 0/K check shard runs no test).
  const pullers = () => shards.filter((s, i) => i < handles.length && !ended[i] && s.token !== null)
  /**
   * A joiner takes the next queued batch as its head (predicted `next` ms). Without it the running shards drain the
   * queue in about queued/running; with it the gate ends no later than that only while next < queued/running (the
   * reserved head is then never the gate's tail). Null when widening pays, else the stop line.
   */
  const slotCount = (run.late?.slots.length ?? 0) + (run.checkLane.kind === 'dedicated' ? 1 : 0)
  const widenStop = (): string | null => {
    const ms = dispatch.pending().map(batchMs)
    const queued = ms.reduce((a, b) => a + b, 0)
    const next = ms[0] ?? 0
    const n = pullers().length
    if (ms.length > 0 && queued > n * next) return null
    const at = `queued_ms=${Math.round(queued)} next_ms=${Math.round(next)} running=${n}`
    return `SHARD_GATE_WIDEN_STOP joined=${joins.length}/${slotCount} ${at}`
  }
  const logLine = (line: string) => {
    deps.log(`merge-batch: ${line} for ${req.label}`)
    appendFileSync(req.logPath, `[sharded-gate] ${line}\n`)
  }
  /** Start `slot` on `node` with `files` (its dequeued head): appended to `shards` in the attach's own tick. */
  const join = (slot: LateSlot, node: ShardNode, files: readonly string[]) => {
    const shard: Shard = { node, ...slot, files: [...files], alone: false }
    const ms = Math.max(0, Math.round(deps.now() - t0))
    joins.push(ms)
    logLine(
      `SHARD_GATE_LATE_JOIN shard=${slot.spec}@${node.name} late_join_ms=${ms} head=${files.length}`,
    )
    shards.push(shard)
    start(shard)
  }
  /**
   * Check-node rejoin, in the check shard's exit tick, or once the queue is no longer left to the machines: only after
   * its conclusive PASS (exit 0 + verdict line), never once the gate failed. Its node is held for the whole gate, so the join needs no probe and no placement.
   */
  const rejoin = async (check: Shard) => {
    if (run.checkLane.kind !== 'dedicated' || first >= 0) return
    if (!checkShardPassed(readLog(check.logPath))) return
    while (live() && dispatch.withheld()) await tick()
    if (over()) return
    const stop = widenStop()
    if (stop) return logLine(stop)
    const slot = run.checkLane.rejoin
    const files = takeBatch({ token: slot.token, logPath: slot.logPath, host: check.node.host })
    if (files) join(slot, check.node, files)
  }
  const attachOne = async (late: LateJoin, slot: LateSlot): Promise<boolean> => {
    while (live()) {
      if (dispatch.withheld()) {
        await deps.sleep(late.pollMs, gateOver.signal)
        continue
      }
      const stop = widenStop()
      if (stop) {
        logLine(stop)
        return false
      }
      await deps.sleep(late.pollMs, gateOver.signal)
      const node = live() ? await late.probe() : null
      if (!node) continue
      // Same tick: no shard exits, fails or claims between this check and the spawn.
      const files =
        live() && widenStop() === null
          ? takeBatch({ token: slot.token, logPath: slot.logPath, host: node.host })
          : null
      if (!files) return false // the coordinator releases the unused lease with the gate's others
      join(slot, node, files)
      return true
    }
    return false
  }
  const attach = async (late: LateJoin) => {
    for (const slot of late.slots) if (!(await attachOne(late, slot))) return
  }
  if (run.late)
    void attach(run.late).catch(err =>
      deps.log(`merge-batch: sharded gate attach probe failed (${err})`),
    )
  const side: TestsOnlyShares = startTestsOnlyShares({
    open: run.testsOnly.open,
    planned: run.testsOnly.planned,
    dispatch,
    logPath: req.logPath,
    live,
    over,
    pullers: pulling,
    leaveUntilMs: run.testsOnly.leaveUntilMs,
    msOf,
    stillPulls,
    rerun,
    spawn: run.testsOnly.spawn,
    wait: async () => deps.sleep(await run.testsOnly.pollMs(), gateOver.signal),
    say: line => deps.log(`merge-batch: ${line} for ${req.label}`),
  })
  /** The slots of the nodes that take a list a machine left, next first, when no shard runs: `rerun`'s order. */
  const freeSlots = () => {
    const nodes = [...new Map(shards.map(s => [s.node.name, s.node])).values()]
    const remote = nodes.filter(n => n.host !== LOCAL_SHARD_HOST)
    return (remote.length > 0 ? remote : nodes).map(n => n.capacity)
  }
  const pump = (async () => {
    try {
      while (running() || side.busy()) {
        if (!running()) side.stopSlower(freeSlots())
        for (const i of await dispatch.poll()) {
          handles[i].cancel()
          failFast(i)
        }
        // A delivery that failed only after its shard had already exited 0: that gate can no longer pass either.
        const unproven = dispatch.ledgers.findIndex(
          (l, i) => l.lost !== null && ended[i] && !held.has(i) && !lost.has(i),
        )
        if (unproven >= 0) failFast(unproven)
        await tick()
      }
      await dispatch.poll()
    } catch (err) {
      pumpFault = `batch dispatch failed: ${(err as Error)?.message ?? err}`
      handles.forEach(h => h.cancel())
      side.cancel()
    }
  })()
  await pump // ends once every shard (a late one included: it spawns only while one is live) has exited
  gateOver.abort()
  await side.settled()
  await Promise.all(exits)
  await Promise.all(retries)
  const fault = pumpFault as string | null
  return { codes, walls, first, pumpFault: fault, joins, held, lost, lostNodes, dequeued, side }
}

export async function runShardSet(run: ShardRun): Promise<ShardRunOutcome> {
  const { req, deps, plan } = run
  const shards = [...run.shards]
  const dispatch = createBatchDispatch(
    // A check lane (token null) never announces a WANT; '' matches no marker token (`\S+`).
    shards.map(s => ({ token: s.token ?? '', logPath: s.logPath, host: s.node.host })),
    plan.batches,
    deps.deliverBatch,
  )
  const pumped = await spawnAndPump(run, dispatch, shards)
  if (req.dropped?.aborted) return { kind: 'dropped' }
  const { codes, walls, first, pumpFault, joins, held, lost, side } = pumped
  // A rejoined check node runs two shards: one name per node.
  const host = `sharded:${[...new Set(shards.map(s => s.node.name))].join('+')}`
  const weights = `K=${run.total} weights=${formatShardWeights(shards.map(s => s.node))}`
  const demand = run.late
    ? ` SHARD_GATE_DEMAND nodes=${run.late.startNodes} shard1=${shards[0].node.name} late_join_ms=${joins.join(',') || 'never'}`
    : ''
  // A lost shard's output proves nothing and blames nobody: it stays in its own log.
  const outputs = shards.map((s, i) => (lost.has(i) ? '' : readLog(s.logPath)))
  const timing = sampleGateLog('', outputs)
  const doneBatches = dispatch.ledgers.reduce((n, l, i) => n + (lost.has(i) ? 0 : l.done.length), 0)
  // What a tests-only machine or a lost shard left that no shard was given counts as a batch nobody did.
  const moved = [...lost.values()].reduce((n, l) => n + l.batches - (l.taken ? 0 : 1), 0)
  const planned =
    plan.batches.length - pumped.dequeued + dispatch.sideBatches() + side.stranded() - moved
  const spread = Math.max(...walls) - Math.min(...walls)
  const timingLine =
    `${formatGateTiming({
      phases: Object.entries(timing?.phases ?? {}),
      selected: plan.files,
      total: plan.total,
      shardsMs: (timing?.shardFastS ?? []).map(sec => sec * 1000),
    })} ${weights} walls_ms=${walls.join(',')} spread_ms=${spread} ` +
    `batches=${doneBatches}/${planned}${demand}`
  deps.log(`merge-batch: ${timingLine}`)
  appendFileSync(req.logPath, `${timingLine}\n`)
  const placement = formatShardPlacement(shards, outputs)
  deps.log(`merge-batch: ${placement}`)
  appendFileSync(req.logPath, `${placement}\n`)
  const shared = shareLines(side.shares)
  for (const line of shared.counts) deps.log(`merge-batch: ${line} for ${req.label}`)
  for (const line of [...shared.counts, ...shared.files]) appendFileSync(req.logPath, `${line}\n`)
  recordOpenFiles(
    side.shares,
    [
      ...shards.map((s, i) => ({ node: s.node.name, output: outputs[i] })),
      ...clearedShards(held).flatMap(c =>
        c.retried.runs.map(r => ({ node: r.node.name, output: r.output })),
      ),
    ],
    { repo: req.repo, tip: req.tipSha, say: line => deps.log(`merge-batch: ${line}`) },
  )
  const section = (i: number) => {
    if (lost.has(i)) return ''
    // A held shard ended on its own.
    const note = first >= 0 && i !== first && codes[i] !== 0 && !held.has(i) ? ', cancelled' : ''
    const s = shards[i]
    const pulled = dispatch.ledgers[i].done.map(d => d.n).join(',') || '-'
    // WANT read -> inbox written per answered batch (merge-train-critpath.mts "Shard idle breakdown").
    const deliver = dispatch.ledgers[i].deliveries.map(d => `${d.n}:${d.ms}`).join(',') || '-'
    return (
      `\n==== shard ${s.spec} @ ${s.node.name} (exit ${codes[i]}${note})\n` +
      `[sharded-gate] shard ${s.spec}: head=${s.files.length} batches=${pulled} deliver_ms=${deliver}\n` +
      `${outputs[i]}\n`
    )
  }
  const result = (ok: boolean, rc: number, unavailable: boolean) => ({
    kind: 'result' as const,
    result: { ok, host, rc, logPath: req.logPath, unavailable },
  })
  // Above the sections: the timeouts another host cleared are no failure of this gate, whatever its verdict.
  const clearedLines = clearedShards(held)
    .flatMap(({ i, retried }) => {
      const { spec, node } = shards[i]
      const line = (to: string, files: readonly string[]) =>
        `${formatHostTimeoutCleared({ spec, from: node.name, to, files })}\n`
      return retried.runs.map(r => line(r.node.name, r.passed))
    })
    .join('')
  if (clearedLines) deps.log(`merge-batch: ${clearedLines.trim()} for ${req.label}`)
  const retriesOf = (is: readonly number[]) =>
    is.map(i => held.get(i)?.retried?.section ?? '').join('')
  const retrySections = retriesOf([...held.keys()])
  if (first >= 0) {
    const s = shards[first]
    // Held shards go above the failing one, with their retries once cleared (a last try follows a failed one): a reader
    // of the log's last FAILED_PHASES (merge-gate-phases.mts) then finds this failure's, never the fast-suite phase of
    // a timeout another host cleared.
    const others = shards.map((_, i) => i).filter(i => i !== first)
    const settled = clearedShards(held).map(c => c.i)
    const above =
      others
        .filter(i => held.has(i))
        .map(section)
        .join('') + retriesOf(settled)
    const rest = [first, ...others.filter(i => !held.has(i))].map(section).join('')
    const body = above + rest + retriesOf([...held.keys()].filter(i => !settled.includes(i)))
    const label = `shard ${s.spec} @ ${s.node.name}`
    const { lost: loss } = dispatch.ledgers[first]
    const v = pumpFault
      ? inconclusive('no_verdict', `${label}: ${pumpFault}`)
      : shardVerdict(loss, codes[first], outputs[first], label)
    if (v.kind === 'inconclusive') {
      const head = `[sharded-gate] INCONCLUSIVE (${v.fault}): ${v.detail}; siblings cancelled\n`
      appendFileSync(req.logPath, head + clearedLines + body)
      return result(false, codes[first] || 1, true)
    }
    const failing = outputs[first].match(FAILING_LINE_RE) ?? []
    const head =
      `[sharded-gate] FAIL: ${label} exited ${codes[first]}; siblings cancelled\n` +
      (loss ? `[sharded-gate] ${label}: ${shardLossText(loss)}; its own failure decides\n` : '') +
      lastTryNote(label, held.get(first)?.retried ?? null) +
      `${failing.map(l => `  ${l.trim()}`).join('\n')}\n`
    appendFileSync(req.logPath, head + clearedLines + body)
    if (held.has(first)) return result(false, codes[first], false) // its cross-host retry already failed
    // Evidence (a pass elsewhere blames this host, gate-worker-health); for timeouts the log does not fully account
    // for, the retry decides: all passed elsewhere -> inconclusive (unblamed), else the FAIL above is final.
    const retried = await retryFailedShardCrossHost(run, s, outputs[first], {
      first: () => run.crossHost.host(s.node, new Set(), pumped.lostNodes),
      last: null, // this gate can no longer PASS, whatever a last try says
    })
    appendFileSync(req.logPath, retried.section)
    return result(false, codes[first], crossHostShardVerdict(retried, req.logPath, s).unavailable)
  }
  const problems = [
    ...(pumpFault ? [pumpFault] : []),
    ...ledgerProblems(run, dispatch, shards, held, lost, side),
  ]
  if (problems.length > 0) {
    const lines = problems.map(p => `  ${p}`).join('\n')
    const head = `[sharded-gate] INCONCLUSIVE (no_verdict): selected files unaccounted\n${lines}\n`
    const body = shards.map((_, i) => section(i)).join('') + retrySections
    appendFileSync(req.logPath, head + clearedLines + body)
    return result(false, 1, true)
  }
  // Held shards are proven by their own files' verdicts and their retries (ledgerProblems); a shard that continued one
  // carries its spec here, so each spec names at most one run.
  const green = shards.flatMap((s, i) => (held.has(i) || lost.has(i) ? [] : [{ s, i }]))
  const expected = Object.fromEntries(
    green.map(({ s, i }) => [
      s.spec,
      s.files.length + dispatch.ledgers[i].done.reduce((n, d) => n + d.files.length, 0),
    ]),
  )
  const agg =
    green.length === 0
      ? { ok: true, errors: [] } // every shard was held or lost and left nothing to run
      : run.lib.aggregateGateShards(
          green.map(({ s, i }) => ({
            shard: s.spec,
            node: s.node.name,
            exitCode: 0,
            output: outputs[i],
          })),
          { expected },
        )
  const verdict = agg.ok ? 'PASS' : `FAIL\n${agg.errors.map(e => `  FAIL ${e}`).join('\n')}`
  appendFileSync(
    req.logPath,
    `[sharded-gate] ${verdict}\n${clearedLines}${shards.map((_, i) => section(i)).join('')}${retrySections}`,
  )
  return result(agg.ok, agg.ok ? 0 : 1, false)
}
