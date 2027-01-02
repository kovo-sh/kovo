import type { SpawnSyncReturns } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { type ExtraFiles, runExtraTests } from './pre-enqueue-extra-tests.mts'
import { deliverGateBatch, PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './gate-batch-dispatch.mts'
import { laneExecCmd } from './gate-priority-lane.mts'
import { preEnqueueCpuLane } from './pool-scheduler-priority.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { conclusive, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { newJobWait } from './pool-critical-waiter.mts'
import type { BlockingStep } from './pool-lease-hold.mts'
import { leasesDisabled } from './pool-leases.mjs'
import { loadPoolConfig } from './pool-registry.mts'
import { type SlowTest, slowTestsField } from './pre-enqueue-slow-tests.mts'
import type { PreEnqueueResult, PreEnqueueStats } from './pre-enqueue-check.mts'
import { decideFanoutStart } from './pre-enqueue-fanout-start.mts'
import { parseSentGateFailures } from './pre-enqueue-gate-failures.mts'
import type { PreEnqueuePhaseMs } from './pre-enqueue-phase-ms.mts'
import { type RetryJob, retryShard } from './pre-enqueue-shard-retry.mts'
import {
  fanoutPhases,
  formatPlanOverlapLine,
  overlapPhases,
  type ShardPlan,
  treeCommand,
  type TreeRole,
} from './pre-enqueue-plan-overlap.mts'
import {
  askForWorker,
  earlyTestClock,
  type FirstPlan,
  type MacFirst,
  planFirst,
  type PlannedFirst,
  planRefusal,
  readUnplacedRequest,
  replyToCoordinator,
  startMacFirst,
  type UnplacedRequest,
  watchForPrimary,
} from './pre-enqueue-mac-first.mts'
import { checksOnMacs, checksOnTheWorker, checksOnWorker } from './pre-enqueue-mac-checks.mts'
import { lateProbe, macPlaces } from './pre-enqueue-mac-places.mts'
import { leaseClock, macWait, takeMac } from './pre-enqueue-mac-wait.mts'
import { joinShardLine, shardLineBoard } from './pre-enqueue-shard-line.mts'
import {
  pickRetryNode,
  holdShardLease,
  type LateJoin,
  type PeerPick,
  newStreamGateId,
  placePreEnqueuePeers,
  planPreEnqueueStream,
  preEnqueuePoolLibs,
  runStreamedShards,
  type ShardResult,
  type StreamShard,
  streamToken,
} from './pre-enqueue-shard-run.mts'
import {
  attestedRan,
  fanoutReply,
  fromTestsOnly,
  readChecksPassed,
  shardVerdict,
} from './pre-enqueue-tree-result.mts'
import {
  type OpenFile,
  openFiles,
  recordSecondRun,
  testsOnlyRules,
  type TestsOnlyRules,
} from './tests-only-failures.mts'
import { treeGateArgv, treeTestsCmd } from './tests-only-gate.mts'
import { nodeTrust, sshSession } from './tests-only-trust.mts'
import { openMachineWake } from './tests-only-wake.mts'
import {
  drainsSiblings,
  failedFilesLine,
  mergeShardFailures,
  type ShardFailure,
} from './pre-enqueue-shard-failures.mts'

const { verifyExactCover } = createRequire(import.meta.url)('./remote-sharded-gate.mjs') as {
  verifyExactCover(
    files: readonly string[],
    shards: readonly (readonly string[])[],
  ): { ok: boolean; total: number }
}
const CLI = fileURLToPath(import.meta.url)
const say = (line: string) => process.stderr.write(`${line}\n`)

type Env = NodeJS.ProcessEnv
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Node = { node: string; host: string }
/** `gateFailures`: the coordinator's record for this branch; the plan on a node has no train state. */
type Request = UnplacedRequest & { readonly primary: Node }
/** Where the primary comes from: placed before the fanout (no tests-only machine in the pool), or asked for through `dir`. */
type Primary =
  | { readonly kind: 'placed'; readonly node: Node }
  | { readonly kind: 'awaited'; readonly dir: string }
/** A started fanout: the plan it ran (shard 1's node selected it beside its checks) and its verdict. */
type Fanned = { plan: ShardPlan; result: PreEnqueueResult }
type FanoutResult = InfraVerdict<Fanned | null>
type SpawnShard = typeof import('./remote-sharded-gate.mts').spawnShardProcess
type ShardHandle = ReturnType<SpawnShard>
/** What the CLI takes from its process: its stdin, the signals that cancel it, and the start of a shard's `remote-gate`. */
export interface FanoutPorts {
  readonly readStdin: () => string
  readonly signalTarget: NodeJS.EventEmitter
  readonly loadSpawn: () => Promise<SpawnShard>
}

/** The nodes a test-only shard may take beside the primary, tests-only machines included (`ordinaryNodes` drops them). */
const shardNodes = (env: Env) =>
  loadPoolConfig({ env, includeTestsOnlyNodes: true }).filter(n => !n.local && !n.interactive)
const beside = (primary: Node | null, nodes: ReturnType<typeof shardNodes>) =>
  nodes.filter(n => n.name !== primary?.node && n.host !== primary?.host)

const ordinaryNodes = <N extends { readonly testsOnly?: boolean }>(nodes: readonly N[]): N[] =>
  nodes.filter(n => n.testsOnly !== true)

const onShardLease = <T,>(id: string, run: () => Promise<T>) => holdShardLease(id, run, say)

/**
 * The fanout over the shared shard engine (`pre-enqueue-shard-run.mts`): shard 1's checks (tsc + static) start on the
 * primary at once with the test-impact plan beside them in the same checkout (`pre-enqueue-plan-overlap.mts`); once
 * the plan line arrives: headroom + floor picks, a dynamic plan, a streamed test-only tail queue with late join (the
 * primary runs a test-only stream shard too), then cross-node retries of every inconclusive shard's handed files, a
 * single-node fallback for whatever is still unattested, and an exact cover of the selection over every receipt.
 * An inconclusive checks run gets the same cross-node retry (`tree --checks-only`, `pre-enqueue-shard-retry.mts`):
 * the test-only fallback cannot attest tsc + static, so only a second inconclusive defers to the merge gate.
 *
 * Tests-only machines (pool-registry `testsOnly`) take test-only shards, late joins and test shards' retries; the checks
 * only while the primary is awaited. Files one of them failed, skipped cases of or left without a result run again at once on another pool node
 * through that same retry path (tests-only-failures.mts), beside the running siblings, and only that run counts. When no
 * other node takes them, the primary runs them after its own shard. The second run decides as any Linux run does: a file
 * it fails fails the branch, and one without a failed case is settled, whatever it skipped. When the second run gives no
 * verdict, or no receipt row for a file, the whole check stays inconclusive. What a tests-only machine printed is quoted,
 * never relayed (tests-only-trust.mts).
 *
 * An awaited primary (pre-enqueue-mac-first.mts): a tests-only machine plans, such machines start the stream, and one runs
 * the checks (pre-enqueue-mac-checks.mts). When they passed there and every file is proven, the check passes without a
 * primary. The primary is asked for (`wanted`) at once for work that needs Linux: the checks of some branches, the files
 * no such machine may run and every open file. It gets nothing else until that work has waited for a machine in vain
 * (pre-enqueue-mac-wait.mts); the queue then opens to it and to every other worker. A primary that runs the checks plans
 * beside them, and runs every file the first plan lacks.
 *
 * A branch with an open merge-gate failure of its own: once the stream is over, the tests-only machines that are free then
 * run the affected tests its plan leaves to the gate, and, after a failing file, what that left in the queue
 * (pre-enqueue-extra-tests.mts).
 */
async function dispatchPreEnqueue(
  req: UnplacedRequest,
  from: Primary,
  { loadSpawn, signalTarget }: FanoutPorts,
): Promise<FanoutResult> {
  const nodes = shardNodes(process.env)
  let primary: Node | null = from.kind === 'placed' ? from.node : null
  const pool = () => beside(primary, nodes)
  const ordinary = () => ordinaryNodes(pool())
  const configured = new Map(nodes.map(n => [n.name, n]))
  /** The primary, once it came. */
  const worker = (): Node => {
    if (!primary) throw new Error('pre-enqueue fanout: no primary yet')
    return primary
  }
  const trustOf = (n: Node) => nodeTrust(configured.get(n.node))
  const testsOnly = (n: Node) => trustOf(n).kind === 'tests-only'
  const linuxLeases = leaseClock()
  const endsAt = performance.now() + PRE_ENQUEUE_REMOTE_TIMEOUT_MS
  let extraFiles: ExtraFiles | null = null
  /** `run` under `node`'s shard lease. */
  const leased = <T,>(node: Node, id: string, run: () => Promise<T>) =>
    testsOnly(node) ? onShardLease(id, run) : linuxLeases.during(() => onShardLease(id, run))
  const machine = (n: Node) => ({ node: n.node, os: configured.get(n.node)?.os ?? 'linux' })
  if (leasesDisabled() || !pool().length) return conclusive(null)
  const lib = await preEnqueuePoolLibs()
  const spawnShardProcess = await loadSpawn()
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-pre-enqueue-shards-'))
  const stopped = new AbortController()
  const line = joinShardLine(shardLineBoard(process.env), process.env, say)
  const handles = new Set<ShardHandle>()
  const pendingLeases = new Set<string>()
  const work: Promise<unknown>[] = []
  let attempt = 0
  let primaryTsc: string | null = null
  let primaryPhases: PreEnqueuePhaseMs | null = null
  /** The node whose checks verdict counts. */
  let checksNode: string | null = null
  /** Every conclusive shard failure, in arrival order (`pre-enqueue-shard-failures.mts` merges them). */
  const failures: ShardFailure[] = []
  /** What a tests-only machine may get of the selected files, and skip in them (tests-only-failures.mts). */
  let rules: TestsOnlyRules = { keptOff: new Set(), usual: new Map() }
  /** Test runs outside the stream that hold a node now: a failed branch waits for them, so it names their files too. */
  const placedRuns = new Set<Promise<unknown>>()
  /** The primary's test runs in turn: its streamed shard, then each second run that no other node took. */
  let primaryTests: Promise<unknown> = Promise.resolve()
  /** The first second run that ended without a verdict: the check can no longer pass. */
  let unsettled: ShardResult | null = null
  /** The slow test files of every settled run, by file (a re-run replaces the run it repeats). */
  const slow = new Map<string, SlowTest>()
  /** The start on tests-only machines, while the primary is awaited. */
  let first: PlannedFirst<PeerPick> | null = null
  const earlyTests = earlyTestClock()
  let testsBeforePrimaryMs = 0
  const settledWith = (outcome: FanoutResult): FanoutResult => {
    if (outcome.kind !== 'conclusive' || !outcome.value) return outcome
    const { plan, result } = outcome.value
    const beforeMs = primary ? testsBeforePrimaryMs : earlyTests.elapsedMs()
    const macWaitMs = turns.waitedMs()
    const early = from.kind === 'awaited' ? { testsBeforePrimaryMs: beforeMs, macWaitMs } : {}
    const linuxLeaseMs = linuxLeases.ms()
    const os = checksNode === null ? null : configured.get(checksNode)?.os
    const at =
      checksNode !== null && nodes.some(n => n.testsOnly === true)
        ? { checksNodeOs: os ?? ('linux' as const) }
        : {}
    const extras = extraFiles ? { extraFiles } : {}
    const timed = { ...slowTestsField([...slow.values()]), ...early, ...at, linuxLeaseMs }
    return conclusive({ plan, result: { ...result, ...timed, ...extras } })
  }
  const cancel = () => {
    if (stopped.signal.aborted) return
    stopped.abort()
    for (const handle of handles) handle.cancel()
  }
  const cancelled = () => inconclusive('crash', 'pre-enqueue shard dispatch cancelled')
  /** The fanout's wall: on its primary once that came, else since its start. */
  const fanMsSince = (start: number) => Math.round(performance.now() - start)
  /** Checks that ran on a tests-only machine before the primary came do not overlap the fanout's wall there. */
  const phasesAt = (planMs: number, fanMs: number): PreEnqueuePhaseMs =>
    primary &&
    primaryPhases &&
    checksNode !== null &&
    configured.get(checksNode)?.testsOnly === true
      ? { ...primaryPhases, ...overlapPhases({ tsc: 0, static: 0 }, planMs, fanMs) }
      : fanoutPhases(primaryPhases, planMs, fanMs)
  /**
   * Every conclusive shard failure merged (a closure read: retries may add one after an earlier check). Its receipt
   * carries the fanout's own phases (`fanoutPhases`, exactly as a pass does), never the failing shard's.
   */
  const failedWith = (
    plan: ShardPlan,
    sharded: number,
    clock: { readonly planMs: number; readonly fanStart: number },
  ): FanoutResult | null => {
    const failure = mergeShardFailures(failures)
    if (!failure) return null
    say(failedFilesLine(failure))
    const fanMs = fanMsSince(clock.fanStart)
    const phasesMs = phasesAt(clock.planMs, fanMs)
    say(formatPlanOverlapLine('fail', clock.planMs, fanMs, phasesMs))
    return settledWith(conclusive({ plan, result: { ...failure, sharded, phasesMs } }))
  }
  signalTarget.on('SIGTERM', cancel)
  signalTarget.on('SIGINT', cancel)
  /** The primary; null: the check was cancelled before it came. */
  const arrived: Promise<Node | null> =
    from.kind === 'placed'
      ? Promise.resolve(from.node)
      : watchForPrimary(from.dir, stopped.signal, cancel).then(node => {
          primary = node
          testsBeforePrimaryMs = earlyTests.elapsedMs()
          return node
        })
  /** The check needs a worker. */
  const wanted =
    from.kind === 'awaited' ? askForWorker(from.dir, stopped.signal, say) : () => undefined
  const turns = macWait({ wanted, worker: arrived, stopped: stopped.signal })
  let queued = 0
  const queueTurn = turns.turn('files in the queue', () => queued > 0)
  /** The queue waited long enough for tests-only machines: every worker may take from it. */
  const openToAll = () => !first || queueTurn.linux.aborted

  /** `tree --test-only` over a test shard's files (streamed when `stream`), `tree --checks-only`, or the overlap. */
  const spawnTree = (node: Node, role: TreeRole, log: string) => {
    const clean = process.env.KOVO_NO_TSC_CACHE === '1' || process.env.KOVO_TSC_INCREMENTAL === '0'
    const tree =
      role.kind === 'tests' ? treeTestsCmd(req, role.files, role.stream) : treeCommand(req, role)
    // A tests-only machine runs the whole shard at the lowest priority (pool-remote-gate.mts): no lane there.
    const command = testsOnly(node)
      ? tree
      : `${clean ? 'KOVO_NO_TSC_CACHE=1 ' : ''}${laneExecCmd(preEnqueueCpuLane(process.env), tree)}`
    const handle = spawnShardProcess(
      treeGateArgv({
        repo: req.repo,
        node: { name: node.node, host: node.host },
        main: req.main,
        baseRef: 'main',
        sha: req.merged,
        cmd: command,
        testOnly: role.kind === 'tests' || role.kind === 'plan' || testsOnly(node),
      }),
      log,
    )
    // One SIGTERM per shard: the coordinator's cancel and the engine's fail-fast both land here.
    let cancelled = false
    const once: ShardHandle = {
      done: handle.done,
      cancel: () => {
        if (cancelled) return
        cancelled = true
        handle.cancel()
      },
    }
    handles.add(once)
    void handle.done.then(() => handles.delete(once))
    return once
  }
  type TreeRun = {
    readonly node: Node
    readonly files: readonly string[]
    readonly testOnly: boolean
    readonly status: number
    readonly log: string
  }
  const readTree = ({ node, files, testOnly, status, log }: TreeRun): ShardResult => {
    if (stopped.signal.aborted) return cancelled()
    const result = shardVerdict(status, readFileSync(log, 'utf8'), node.node, files, testOnly)
    if (testsOnly(node)) return fromTestsOnly(result)
    if (result.kind === 'conclusive')
      for (const s of result.value.slowTests ?? []) slow.set(s.file, s)
    return result
  }
  const settleTree = (tree: TreeRun): ShardResult => {
    const { testOnly } = tree
    const result = readTree(tree)
    if (stopped.signal.aborted) return result
    if (!testOnly) {
      const passed = result.kind === 'conclusive' && result.value.ok ? result.value : null
      primaryTsc = passed ? passed.tsc : readChecksPassed(readFileSync(tree.log, 'utf8'))
      if (result.kind === 'conclusive') checksNode = tree.node.node
      // A failing checks receipt measured its tsc / static too: a failed verdict reports them like a pass.
      primaryPhases = result.kind === 'conclusive' ? (result.value.phasesMs ?? null) : null
    }
    if (result.kind === 'conclusive' && !result.value.ok) {
      const { suites: _suites, ...failure } = result.value
      failures.push(failure)
      // A failing test shard lets its in-flight siblings finish (the stream drains its queue); anything else cancels.
      if (!testOnly || !drainsSiblings(result.value)) cancel()
    }
    return result
  }
  /** A checks-only (`'checks'`) or test-only run on `node`, outside the stream; null: cancelled before it began. */
  const run = async (node: Node, job: RetryJob): Promise<TreeRun | null> => {
    if (stopped.signal.aborted) return null
    const log = join(dir, `attempt-${++attempt}.log`)
    const role: TreeRole =
      job === 'checks' ? { kind: 'checks' } : { kind: 'tests', files: job, stream: null }
    const status = await spawnTree(node, role, log).done
    const testOnly = job !== 'checks'
    return { node, files: testOnly ? job : [], testOnly, status, log }
  }
  const runFallback = async (files: readonly string[]): Promise<ShardResult> => {
    const tree = await run(worker(), files)
    return tree ? settleTree(tree) : cancelled()
  }

  /**
   * Cross-node retries of one inconclusive shard: `'checks'` re-runs shard 1's tsc + static, else its files. `settle`
   * reads a finished run, its node's lease already released.
   */
  const retry = (
    shard: number,
    job: RetryJob,
    first: Node,
    result: ShardResult,
    candidates: typeof nodes,
    settle: (tree: TreeRun) => ShardResult,
  ): Promise<ShardResult> =>
    retryShard(first, result, {
      shard,
      job,
      pool: candidates,
      cancelled: () => stopped.signal.aborted,
      pick: async (candidates, label) => {
        if (openToAll() || candidates.some(n => n.testsOnly !== true))
          return pickRetryNode(lib, candidates, label, stopped.signal, id => pendingLeases.add(id))
        const mac = await takeMac(turns.turn('files of a lost shard'), candidates, places())
        line.leave()
        return mac
          ? { action: 'place', ...mac }
          : { action: 'wait', reason: 'no tests-only machine took it in time' }
      },
      run: async (placement, retried) => {
        pendingLeases.delete(placement.leaseId)
        const settled = leased(placement, placement.leaseId, () => run(placement, retried)).then(
          tree => (tree ? settle(tree) : cancelled()),
        )
        if (retried === 'checks') return settled
        placedRuns.add(settled)
        return settled.finally(() => placedRuns.delete(settled))
      },
      say,
    })

  /** `files` on the primary, after what it already runs. */
  const runOnPrimary = (
    files: readonly string[],
    settle: (tree: TreeRun) => ShardResult,
  ): Promise<ShardResult> => {
    const settled = primaryTests.then(async () => {
      const tree = await run(worker(), files)
      return tree ? settle(tree) : cancelled()
    })
    primaryTests = settled
    placedRuns.add(settled)
    return settled.finally(() => placedRuns.delete(settled))
  }
  /** The files no tests-only machine may run, on the primary as soon as it is there. */
  const runKeptOff = async (files: readonly string[]) => {
    wanted(`${files.length} file(s) kept off tests-only machines`)
    const at = await arrived
    const own = at ? await runOnPrimary(files, settleTree) : cancelled()
    const result = at && !attestedRan(own) ? await retryTests(1, files, at, own) : own
    return { files, result, ran: attestedRan(result) }
  }

  /** The second run of a tests-only machine's `open` files; it decides for all the files that machine was handed. */
  const runAgain = async (
    shard: number,
    tree: Pick<TreeRun, 'node' | 'files'>,
    open: readonly OpenFile[],
  ): Promise<ShardResult> => {
    const files = open.map(o => o.file)
    const why = `${files.length} of ${tree.files.length} file(s) open after tests-only node ${tree.node.node}`
    wanted(why)
    if (!(await arrived)) return cancelled()
    const started = performance.now()
    let ran = false
    const settle = (again: TreeRun): ShardResult => {
      ran = true
      const settled = settleTree(again)
      if (settled.kind === 'conclusive') {
        const { tip, merged, repo } = req
        const [first, second] = [machine(tree.node), machine(again.node)]
        const suites = settled.value.suites ?? []
        recordSecondRun({ repo, tip, merged, env: process.env, say, first, second, open, suites })
      }
      if (settled.kind === 'inconclusive' || !settled.value.ok) return settled
      // Skipped cases count here as in any Linux run; a file without a passing row has no result.
      const unproven = openFiles(settled.value, files, rules.usual).filter(o => o.why !== 'skipped')
      const missing = unproven.map(o => o.file).join(', ')
      return missing
        ? inconclusive('no_verdict', `${again.node.node} gave no result for: ${missing}`)
        : settled
    }
    const none = inconclusive('no_verdict', why)
    // A primary that came late has room for them; the wait showed that the other nodes have none.
    const other = first ? none : await retry(shard, files, tree.node, none, ordinary(), settle)
    const result = ran ? other : await runOnPrimary(files, settle)
    say(
      `PRE_ENQUEUE_SECOND_RUN shard=${shard} first=${tree.node.node} files=${files.length} ` +
        `verdict=${result.kind === 'inconclusive' ? 'none' : result.value.ok ? 'pass' : 'fail'} ` +
        `wall_ms=${Math.round(performance.now() - started)}`,
    )
    if (result.kind === 'inconclusive') return result
    return result.value.ok ? conclusive({ ...result.value, ran: [...tree.files] }) : result
  }
  /** The same for files the check has to settle. */
  const secondRun = async (shard: number, tree: TreeRun, open: readonly OpenFile[]) => {
    const result = await runAgain(shard, tree, open)
    if (result.kind === 'inconclusive') unsettled ??= result
    return result
  }
  /** What a tests-only machine's run leaves open; null: its verdict stands (all proven, or none given). */
  const openAfter = (
    tree: TreeRun,
  ): { readonly result: ShardResult; readonly open: OpenFile[] | null } => {
    const result = readTree(tree)
    const open =
      result.kind === 'conclusive' ? openFiles(result.value, tree.files, rules.usual) : []
    return { result, open: open.length ? open : null }
  }
  /** Cross-node retries of a test shard's files. */
  const retryTests = async (
    shard: number,
    files: readonly string[],
    first: Node,
    result: ShardResult,
  ): Promise<ShardResult> => {
    let second = null as { readonly tree: TreeRun; readonly open: OpenFile[] } | null
    const open = openToAll() ? pool() : pool().filter(n => n.testsOnly === true)
    const candidates = files.some(f => rules.keptOff.has(f)) ? ordinary() : open
    const again = await retry(shard, files, first, result, candidates, tree => {
      if (!testsOnly(tree.node)) return settleTree(tree)
      const once = openAfter(tree)
      if (once.open) second = { tree, open: once.open }
      return once.result
    })
    return second ? secondRun(shard, second.tree, second.open) : again
  }

  const pollMs = lib.placementTunables().pollSec * 1000
  /** The stream wants no more nodes: only the checks step may still wait in `line`. */
  let queueOver = false
  /** The places for one piece of work, which keeps one wait of its own. */
  const places = () =>
    macPlaces<(typeof nodes)[number]>({
      ...{ lib, line, say, pollMs, pending: pendingLeases },
      queueOver: () => queueOver,
    })

  try {
    const macs = nodes.filter(n => n.testsOnly === true)
    const { repo, merged: commit } = req
    const rulesFor = (tests: readonly string[]): TestsOnlyRules =>
      macs.length ? testsOnlyRules({ repo, commit, env: process.env, say }, tests) : rules
    const leaveLine = () => {
      queueOver = true
      line.leave()
    }
    const early =
      from.kind === 'placed'
        ? checksOnWorker
        : checksOnMacs({
            nodes: macs,
            req,
            turn: turns.turn('the checks step'),
            places: places(),
            run: async pick => {
              pendingLeases.delete(pick.leaseId)
              const tree = await onShardLease(pick.leaseId, () => run(pick, 'checks'))
              if (!tree || stopped.signal.aborted) return cancelled()
              return shardVerdict(tree.status, readFileSync(tree.log, 'utf8'), pick.node, [], false)
            },
            say,
          })
    /** Settles when the checks need no worker; a red one ends everything else. */
    const earlyChecks = early.done.then(step => {
      if (queueOver) line.leave()
      if (step.kind === 'worker') {
        wanted('the checks step')
        return step
      }
      checksNode = step.node
      if (step.kind === 'passed') {
        primaryTsc = step.tsc
        primaryPhases = step.phases
      } else {
        const { suites: _suites, ...failure } = step.failure
        primaryPhases = failure.phasesMs ?? null
        failures.push(failure)
        cancel()
      }
      return step
    })
    work.push(earlyChecks)
    // Shard 1's checks start before the plan resolves: the plan's wall overlaps tsc + static (critical path = max).
    const clock = { planMs: 0, fanStart: performance.now() }
    const planning: Promise<FirstPlan<PeerPick>> =
      from.kind === 'placed'
        ? Promise.resolve({ kind: 'worker' })
        : planFirst({
            nodes: macs,
            turn: turns.turn('the plan'),
            places: places(),
            run: pick => {
              const log = join(dir, `plan-${pick.node}.log`)
              const { done } = spawnTree(pick, { kind: 'plan' }, log)
              return { done, log: () => readFileSync(log, 'utf8') }
            },
            refusal: plan =>
              planRefusal(req, plan, process.env) ??
              (rulesFor(plan.tests).keptOff.size < plan.tests.length
                ? null
                : 'no file of it may run there'),
            say,
          })
    work.push(planning)
    /** No plan, and the checks already failed on tests-only machines, else `otherwise`. */
    const withoutPlan = (otherwise: FanoutResult): FanoutResult =>
      failedWith({ tests: [], selection: 'red before the plan' }, 1, clock) ?? otherwise
    const worker1 = checksOnTheWorker({
      worker: arrived,
      early,
      step: earlyChecks,
      planned: planning.then(p => p.kind === 'planned'),
      clock,
      dir,
      signal: stopped.signal,
      spawn: (node, role, log) => {
        const { done } = spawnTree(node, role, log)
        work.push(done)
        return done
      },
      settle: (node, status, log) => settleTree({ node, files: [], testOnly: false, status, log }),
      cancelled,
      say,
    })
    const { checks, plan: primaryPlan } = worker1
    work.push(checks, primaryPlan)
    const planned = await planning
    if (planned.kind === 'no_fanout') return withoutPlan(conclusive(null))
    if (planned.kind === 'planned') first = planned
    else wanted('the plan')
    if (!first && !(await arrived)) return withoutPlan(cancelled())
    const selected = first?.plan ?? (await primaryPlan)
    if (!selected) return withoutPlan(conclusive(null))
    // An inconclusive checks run (lost node, infra fault) gets the test shards' cross-node retry, checks role.
    const checked1 = checks.then(r =>
      r.kind === 'inconclusive' && !stopped.signal.aborted
        ? retry(1, 'checks', worker(), r, ordinary(), settleTree)
        : r,
    )
    work.push(checked1)
    const tests = selected.tests
    say(
      `PRE_ENQUEUE_PLAN_READY selected=${tests.length} plan_ms=${clock.planMs} ` +
        `checks=${worker1.ended() ? 'settled' : primary ? 'running' : 'unplaced'} ` +
        `wall_ms=${Math.round(performance.now() - clock.fanStart)}`,
    )
    rules = rulesFor(tests)
    const { keptOff } = rules
    const free = tests.filter(f => !keptOff.has(f))
    // Every shard starts on files a tests-only machine may run: with fewer of them than nodes, no such machine joins.
    const withMacs = first !== null || free.length > pool().length
    const peers = () => (!openToAll() ? macs : withMacs ? pool() : ordinary())
    const spread = withMacs ? free : tests
    const taken = first ? [first.planner.node] : []
    const kept = first && keptOff.size ? runKeptOff([...keptOff]) : null
    if (kept) work.push(kept)
    const shardWait = newJobWait('pre-enqueue-check', false)
    const limit = spread.length - 1
    const placed = await placePreEnqueuePeers(lib, peers(), taken, limit, line, say, shardWait)
    for (const p of placed.picks) pendingLeases.add(p.leaseId)
    const earlyFailure = failedWith(selected, 1, clock)
    if (earlyFailure) return earlyFailure
    if (stopped.signal.aborted) return cancelled()
    // One reachable node: the ordinary single-node check; a busy pool starts on the primary alone. Behind a tests-only
    // planner every other node is a late-join slot, the primary included.
    const held = [first ? first.planner : { ...worker(), leaseId: null }, ...placed.picks]
    const unplaced = first ? nodes.length - held.length : placed.unplaced
    const start = decideFanoutStart({ picks: placed.picks, unplaced }, spread.length)
    if (start.kind === 'single-node') return conclusive(null)
    const { slots } = start
    if (!placed.picks.length)
      say(
        `pre-enqueue fanout: no peer placed yet; ${held[0].node} starts, ${slots} late-join slot(s)`,
      )
    const pinned = {
      files: withMacs && !first ? [...keptOff] : [],
      shards: held.flatMap((n, i) => (testsOnly(n) ? [] : [i])),
    }
    const plan = planPreEnqueueStream(
      spread,
      start.capacities,
      slots,
      pinned,
      verifyExactCover,
      req.repo,
    )
    const gate = newStreamGateId()
    const shards: StreamShard[] = held.map((node, i) => ({
      node: { node: node.node, host: node.host },
      leaseId: node.leaseId,
      head: plan.heads[i],
      token: streamToken(gate, i + 1),
      logPath: join(dir, `shard-${i + 1}.log`),
      checks: false,
    }))
    const late: LateJoin | null = slots
      ? {
          slots,
          pollMs,
          wake: openMachineWake({ nodes: macs.map(n => n.name), env: process.env, say }),
          probe: lateProbe({
            ...{ lib, line, say, pending: pendingLeases, wait: shardWait },
            // The checks step is the longest single piece of work: a machine it waits for is not for tests.
            open: () => peers().filter(n => !early.waitsFor(n.name)),
          }),
          release: id => {
            pendingLeases.delete(id)
            work.push(onShardLease(id, async () => undefined))
          },
          done: leaveLine,
        }
      : null
    if (!late) leaveLine()
    queued = plan.batches.length
    queueTurn.ready()
    const stream = runStreamedShards({
      gate,
      shards,
      batches: plan.batches,
      late,
      primary: first
        ? {
            node: queueTurn.given.then(() => primaryTests).then(() => arrived),
            queued: batches => void (queued = batches),
          }
        : null,
      dir,
      signal: stopped.signal,
      deliver: (s, inbox, n, files) => {
        const to = nodes.find(p => (p.host ?? p.name) === s.host)
        return deliverGateBatch(s, inbox, n, files, sshSession(nodeTrust(to), process.env))
      },
      launch: s => {
        const handle = spawnTree(
          s.node,
          { kind: 'tests', files: s.head, stream: s.token },
          s.logPath,
        )
        earlyTests.ran(handle.done)
        if (!s.leaseId) {
          primaryTests = Promise.all([primaryTests, handle.done])
          return handle
        }
        pendingLeases.delete(s.leaseId)
        const done = leased(s.node, s.leaseId, () => handle.done)
        return { done, cancel: () => handle.cancel() }
      },
      refused: () => failures.length > 0,
      secondRun: (s, status, files) => {
        if (!testsOnly(s.node)) return null
        const tree = { node: s.node, files, testOnly: true, status, log: s.logPath }
        const { open } = openAfter(tree)
        if (!open) return null
        const second = secondRun(Number(s.token.split('-').at(-1)), tree, open)
        work.push(second)
        return second
      },
      verdict: (s, status, files) => {
        const tree = { node: s.node, files, testOnly: true, status, log: s.logPath }
        if (!testsOnly(s.node)) return settleTree(tree)
        // Only a shard whose stream broke gets here with open files: its files take the ordinary retry.
        const once = openAfter(tree)
        return once.open
          ? inconclusive('no_verdict', `tests-only node ${s.node.node} left files open`)
          : once.result
      },
      say,
    })
    work.push(stream)
    const { settled, pending } = await stream
    const sharded = settled.length
    const over = req.gateFailures.ownGateFailed ? (selected.extra ?? []) : []
    const extra = over.length && failures.length ? [...pending, ...over] : over
    const extras =
      extra.length && !stopped.signal.aborted
        ? runExtraTests({
            ...{ req, files: extra, dir, endsAt, signal: stopped.signal, say },
            spawn: spawnShardProcess,
            // They belong to no shard of the stream: 0.
            secondRun: (tree, open) => runAgain(0, tree, open),
          }).then(got => void (extraFiles = got))
        : Promise.resolve()
    work.push(extras)
    if (failures.length) {
      await extras
      await Promise.allSettled([...placedRuns])
    }
    const firstFailure = failedWith(selected, sharded, clock)
    if (firstFailure) return firstFailure
    if (stopped.signal.aborted) return cancelled()
    const attested: string[][] = []
    const retries = settled.map(async ({ shard, result: own, handed, second }, i) => {
      const result = testsOnly(shard.node) ? fromTestsOnly(own) : own
      const ran = attestedRan(result)
      if (ran) return { files: handed, result, ran }
      const again = await (second ?? retryTests(i + 1, [...handed], shard.node, result))
      return { files: handed, result: again, ran: attestedRan(again) }
    })
    work.push(...retries)
    const results = await Promise.all([...retries, ...(kept ? [kept] : [])])
    await extras
    const retryFailure = failedWith(selected, sharded, clock)
    if (retryFailure) return retryFailure
    if (stopped.signal.aborted) return cancelled()
    // A closure write (secondRun): TS narrows the `let` here.
    const open = unsettled as ShardResult | null
    if (open?.kind === 'inconclusive') return open
    const stranded = results.find(
      r => r.result.kind === 'inconclusive' && r.result.fault === 'stranded',
    )
    if (stranded?.result.kind === 'inconclusive') return stranded.result
    // A primary that ran the checks planned too, and its plan decides. Else the first plan stands (tests-only-trust.mts).
    const decided = (await earlyChecks).kind === 'passed' ? selected : await primaryPlan
    const checksRed = failedWith(selected, sharded, clock)
    if (checksRed) return checksRed
    if (!decided) return stopped.signal.aborted ? cancelled() : conclusive(null)
    const missed = decided.tests.filter(f => !tests.includes(f))
    if (missed.length) say(`PRE_ENQUEUE_PLAN_MISSED files=${missed.length} of the primary's plan`)
    const whole = { tests: [...tests, ...missed], selection: decided.selection }
    const remaining = [...pending, ...missed, ...results.flatMap(r => (r.ran ? [] : r.files))]
    for (const r of results) if (r.ran) attested.push(r.ran)
    if (remaining.length) {
      wanted(`${remaining.length} file(s) without a verdict`)
      if (!(await arrived)) return cancelled()
      const faults = results.flatMap(r =>
        r.result.kind === 'inconclusive' ? [r.result.detail] : [],
      )
      say(
        `pre-enqueue single-node fallback for ${remaining.length} remaining files on ${worker().node}:\n${faults.join('\n')}`,
      )
      const fallback = await runFallback(remaining)
      if (fallback.kind === 'inconclusive') return fallback
      if (!fallback.value.ok)
        return settledWith(conclusive({ plan: whole, result: { ...fallback.value, sharded } }))
      attested.push(fallback.value.ran ?? [])
    }
    const checksResult = await checked1
    const checksFailure = failedWith(selected, sharded, clock)
    if (checksFailure) return checksFailure
    if (checksResult.kind === 'inconclusive') return checksResult
    if (primaryTsc === null)
      return inconclusive('no_verdict', 'pre-enqueue fanout missing primary check')
    // `plan` / `tests`: the plan's wall beyond shard 1's overlapped checks, then the fanout wall beyond both
    // (pre-enqueue-phase-ms.mts critical path). A closure write (settleTree): TS narrows the `let` here.
    const checked = primaryPhases as PreEnqueuePhaseMs | null
    const fanMs = fanMsSince(clock.fanStart)
    const passPhases = checked ? phasesAt(clock.planMs, fanMs) : null
    if (passPhases) say(formatPlanOverlapLine('pass', clock.planMs, fanMs, passPhases))
    const phases = passPhases ? { phasesMs: passPhases } : {}
    const cover = verifyExactCover(whole.tests, attested)
    if (!cover.ok)
      return inconclusive(
        'no_verdict',
        `pre-enqueue fanout: selected files unaccounted ${JSON.stringify(cover)}`,
      )
    return settledWith(
      conclusive({
        plan: whole,
        result: {
          ok: true,
          tsc: primaryTsc,
          ran: whole.tests,
          selected: whole.tests.length,
          deferredBuild: 0,
          selection: 'sharded',
          elapsedMs: 0,
          sharded,
          ...phases,
        },
      }),
    )
  } finally {
    line.leave()
    cancel()
    await Promise.allSettled(work)
    process.removeListener('SIGTERM', cancel)
    process.removeListener('SIGINT', cancel)
    try {
      await Promise.all([...pendingLeases].map(id => onShardLease(id, async () => undefined)))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

/**
 * Null permits the ordinary unsharded check only when fanout did not start (no plan, or one reachable node). A started
 * fanout reports `sharded` = its settled shards: 1 when no busy peer freed in time to late-join the primary. The plan
 * runs inside the fanout, on the primary beside shard 1's checks (`pre-enqueue-plan-overlap.mts`).
 */
/** Start the fanout before the check asks for a primary (pre-enqueue-mac-first.mts); null: no tests-only machine. */
export const startUnplacedFanout = (
  request: UnplacedRequest,
  io: { env: Env; spawn: SpawnText; say: (line: string) => void },
): MacFirst | null => startMacFirst({ ...io, cli: CLI, request })

/** `unplaced`: the fanout that already started without `range.primary`; it takes the primary and goes on. */
export function tryPreEnqueueFanout(
  range: Request,
  stats: (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats,
  {
    spawn,
    env,
    step,
    unplaced = null,
    say: log,
  }: {
    spawn: SpawnText
    env: Env
    step: BlockingStep
    unplaced?: MacFirst | null
    say: (line: string) => void
  },
): ShardResult | null {
  if (
    env.KOVO_PRE_ENQUEUE_NO_SHARD === '1' ||
    leasesDisabled(env, []) ||
    !beside(range.primary, shardNodes(env)).length
  )
    return null
  const timeout = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
  const r = step(
    timeout,
    () =>
      unplaced?.join(range.primary, timeout) ??
      spawn(process.execPath, [CLI, 'pre-enqueue-fanout'], {
        env,
        cwd: range.repo,
        input: JSON.stringify(range),
        timeout,
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      }),
  )
  if (r.stderr) log(r.stderr.trimEnd())
  return fanoutReply(r, stats)
}

/** The CLI on `argv`; resolves with its exit code, and throws on an invalid invocation. */
export async function main(argv: readonly string[], ports: FanoutPorts): Promise<number> {
  /** `dir` set: the check waits for its primary, and request and reply are files there. */
  const [command, dir = null] = argv
  const text = dir === null ? ports.readStdin() : readUnplacedRequest(dir)
  const req = JSON.parse(text) as Request
  const isSha = (sha: string) => /^[0-9a-f]{40}$/.test(sha)
  const gateFailures = parseSentGateFailures(req.gateFailures)
  const shas = [req.main, req.tip, req.merged].every(isSha)
  if (command !== 'pre-enqueue-fanout' || !shas || !gateFailures)
    throw new Error('invalid pre-enqueue fanout invocation')
  const from: Primary = dir ? { kind: 'awaited', dir } : { kind: 'placed', node: req.primary }
  return dispatchPreEnqueue({ ...req, gateFailures }, from, ports).then(
    result => {
      if (dir !== null) replyToCoordinator(dir, JSON.stringify(result))
      else process.stdout.write(`${JSON.stringify(result)}\n`)
      return 0
    },
    err => {
      say(`pre-enqueue fanout: ${String(err)}`)
      return 1
    },
  )
}

const invokedAs = process.argv[1]
if (invokedAs && existsSync(invokedAs) && realpathSync(invokedAs) === CLI)
  void main(process.argv.slice(2), {
    readStdin: () => readFileSync(0, 'utf8'),
    signalTarget: process,
    loadSpawn: async () => (await import('./remote-sharded-gate.mts')).spawnShardProcess,
  }).then(code => {
    process.exitCode = code
  })
