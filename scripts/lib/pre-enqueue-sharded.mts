import type { SpawnSyncReturns } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  BATCH_POLL_MS,
  deliverGateBatch,
  parseShardTestList,
  PRE_ENQUEUE_REMOTE_TIMEOUT_MS,
} from './gate-batch-dispatch.mts'
import { laneExecCmd } from './gate-priority-lane.mts'
import { preEnqueueCpuLane } from './pool-scheduler-priority.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  assertNever,
  conclusive,
  inconclusive,
  type InfraVerdict,
  verdictExits,
} from './merge-infra-verdict.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import type { BlockingStep } from './pool-lease-hold.mts'
import { leasesDisabled } from './pool-leases.mjs'
import { loadPoolConfig } from './pool-registry.mts'
import { shellQuote } from './pool-remote-run.mts'
import { type SlowTest, slowTestsField } from './pre-enqueue-slow-tests.mts'
import type { PreEnqueueResult, PreEnqueueStats } from './pre-enqueue-check.mts'
import { decideFanoutStart } from './pre-enqueue-fanout-start.mts'
import { gateFailureShellArgs, parseSentGateFailures } from './pre-enqueue-gate-failures.mts'
import type { SentGateFailures } from './gate-failure-history.mts'
import type { PreEnqueuePhaseMs } from './pre-enqueue-phase-ms.mts'
import { type RetryJob, retryShard } from './pre-enqueue-shard-retry.mts'
import {
  awaitPlanLine,
  fanoutPhases,
  formatPlanOverlapLine,
  PLAN_SCRIPT,
  type ShardPlan,
} from './pre-enqueue-plan-overlap.mts'
import { joinShardLine, shardLineBoard } from './pre-enqueue-shard-line.mts'
import {
  headroomRetryPick,
  withCriticalWaitScope,
  holdShardLease,
  type LateJoin,
  newStreamGateId,
  type RetryPick,
  placePreEnqueuePeers,
  planPreEnqueueStream,
  preEnqueuePoolLibs,
  runStreamedShards,
  type ShardResult,
  type StreamShard,
  streamToken,
} from './pre-enqueue-shard-run.mts'
import { parseTreeResult, readChecksPassed, shardVerdict } from './pre-enqueue-tree-result.mts'
import { filesKeptOff, type OpenFile, openFiles, recordSecondRun } from './tests-only-failures.mts'
import { nodeTrust, quoteUntrusted, sshSession } from './tests-only-trust.mts'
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
const SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
const say = (line: string) => process.stderr.write(`${line}\n`)

type Env = NodeJS.ProcessEnv
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Node = { node: string; host: string }
type Request = {
  repo: string
  main: string
  tip: string
  merged: string
  primary: Node
  /** The coordinator's recorded gate failures for this branch: the plan on the primary has no train state. */
  gateFailures: SentGateFailures
}
/** A started fanout: the plan it ran (shard 1's node selected it beside its checks) and its verdict. */
type Fanned = { plan: ShardPlan; result: PreEnqueueResult }
type FanoutResult = InfraVerdict<Fanned | null>
type ShardHandle = ReturnType<typeof import('./remote-sharded-gate.mts').spawnShardProcess>
/** What one remote tree run checks: shard 1's plan + checks overlap, a checks-only retry, or a test-only shard. */
type TreeRole =
  | { readonly kind: 'plan-checks' }
  | { readonly kind: 'checks' }
  | { readonly kind: 'tests'; readonly files: readonly string[]; readonly stream: string | null }

/** The nodes a test-only shard may take beside the primary, tests-only machines included (`ordinaryNodes` drops them). */
const shardPeers = (primary: Node, env: Env) =>
  loadPoolConfig({ env, includeTestsOnlyNodes: true }).filter(
    n => !n.local && !n.interactive && n.name !== primary.node && n.host !== primary.host,
  )

const ordinaryNodes = <N extends { readonly testsOnly?: boolean }>(nodes: readonly N[]): N[] =>
  nodes.filter(n => n.testsOnly !== true)

const onShardLease = <T,>(id: string, run: () => Promise<T>) => holdShardLease(id, run, say)

/** A tests-only machine's result: its text is quoted, and its timings steer nothing. */
function fromTestsOnly(r: ShardResult): ShardResult {
  if (r.kind === 'inconclusive') return inconclusive(r.fault, quoteUntrusted(r.detail))
  const { slowTests: _slow, suites, ...rest } = r.value
  const rows = suites?.map(s => ({ ...s, reason: quoteUntrusted(s.reason) }))
  return conclusive({ ...rest, ...(rows ? { suites: rows } : {}) })
}

const attestedRan = (r: ShardResult): string[] | null =>
  r.kind === 'conclusive' && r.value.ok ? (r.value.ran ?? []) : null

/**
 * The fanout over the shared shard engine (`pre-enqueue-shard-run.mts`): shard 1's checks (tsc + static) start on the
 * primary at once with the test-impact plan beside them in the same checkout (`pre-enqueue-plan-overlap.mts`); once
 * the plan line arrives: headroom + floor picks, a dynamic plan, a streamed test-only tail queue with late join (the
 * primary runs a test-only stream shard too), then cross-node retries of every inconclusive shard's handed files, a
 * single-node fallback for whatever is still unattested, and an exact cover of the selection over every receipt.
 * An inconclusive checks run gets the same cross-node retry (`tree --checks-only`, `pre-enqueue-shard-retry.mts`):
 * the test-only fallback cannot attest tsc + static, so only a second inconclusive defers to the merge gate.
 *
 * Tests-only machines (pool-registry `testsOnly`) take test-only shards, late joins and test shards' retries; never the
 * checks. Files one of them failed, skipped cases of or left without a result run again at once on another pool node
 * through that same retry path (tests-only-failures.mts), beside the running siblings, and only that run counts. When no
 * other node takes them, the primary runs them after its own shard. A file it fails fails the branch; one it skips cases
 * of too stays open. When the second run gives no verdict the whole check stays inconclusive. A result that rests on one
 * of them for any file says so (`testsOnlyPassed`), and what it printed is quoted, never relayed (tests-only-trust.mts).
 */
async function dispatchPreEnqueue(req: Request): Promise<FanoutResult> {
  const pool = shardPeers(req.primary, process.env)
  const ordinary = ordinaryNodes(pool)
  const configured = new Map(pool.map(n => [n.name, n]))
  const trustOf = (n: Node) => nodeTrust(configured.get(n.node))
  const testsOnly = (n: Node) => trustOf(n).kind === 'tests-only'
  /** Files whose only pass is a tests-only machine's word: named in the result, no proof for a landing. */
  const provenThere = new Set<string>()
  const machine = (n: Node) => ({ node: n.node, os: configured.get(n.node)?.os ?? 'linux' })
  if (leasesDisabled() || !pool.length) return conclusive(null)
  const lib = await preEnqueuePoolLibs()
  const { spawnShardProcess } = await import('./remote-sharded-gate.mts')
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-pre-enqueue-shards-'))
  const stopped = new AbortController()
  const line = joinShardLine(shardLineBoard(process.env), process.env, say)
  const handles = new Set<ShardHandle>()
  const pendingLeases = new Set<string>()
  const work: Promise<unknown>[] = []
  let attempt = 0
  let primaryTsc: string | null = null
  let primaryPhases: PreEnqueuePhaseMs | null = null
  /** Every conclusive shard failure, in arrival order (`pre-enqueue-shard-failures.mts` merges them). */
  const failures: ShardFailure[] = []
  /** The selected files a tests-only machine must not get (tests-only-failures.mts). */
  let keptOff: ReadonlySet<string> = new Set()
  /** Test runs outside the stream that hold a node now: a failed branch waits for them, so it names their files too. */
  const placedRuns = new Set<Promise<unknown>>()
  /** The primary's test runs in turn: its streamed shard, then each second run that no other node took. */
  let primaryTests: Promise<unknown> = Promise.resolve()
  /** The first second run that ended without a verdict: the check can no longer pass. */
  let unsettled: ShardResult | null = null
  /** The slow test files of every settled run, by file (a re-run replaces the run it repeats). */
  const slow = new Map<string, SlowTest>()
  const settledWith = (outcome: FanoutResult): FanoutResult => {
    if (outcome.kind !== 'conclusive' || !outcome.value) return outcome
    const { plan, result } = outcome.value
    const there = provenThere.size ? { testsOnlyPassed: [...provenThere].sort() } : {}
    return conclusive({
      plan,
      result: { ...result, ...slowTestsField([...slow.values()]), ...there },
    })
  }
  const cancel = () => {
    if (stopped.signal.aborted) return
    stopped.abort()
    for (const handle of handles) handle.cancel()
  }
  const cancelled = () => inconclusive('crash', 'pre-enqueue shard dispatch cancelled')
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
    const fanMs = Math.round(performance.now() - clock.fanStart)
    const phasesMs = fanoutPhases(primaryPhases, clock.planMs, fanMs)
    say(formatPlanOverlapLine('fail', clock.planMs, fanMs, phasesMs))
    return settledWith(conclusive({ plan, result: { ...failure, sharded, phasesMs } }))
  }
  process.on('SIGTERM', cancel)
  process.on('SIGINT', cancel)

  /** `tree --test-only` over a test shard's files (streamed when `stream`), `tree --checks-only`, or the overlap. */
  const spawnTree = (node: Node, role: TreeRole, log: string) => {
    const clean = process.env.KOVO_NO_TSC_CACHE === '1' || process.env.KOVO_TSC_INCREMENTAL === '0'
    const range = `--main ${req.main} --tip ${req.tip}`
    const treeCmd = `node scripts/lib/pre-enqueue-check.mts tree ${range}`
    let tree: string
    switch (role.kind) {
      case 'plan-checks':
        tree = `node ${PLAN_SCRIPT} ${range} --checks${gateFailureShellArgs(req.gateFailures)}`
        break
      case 'checks':
        tree = `${treeCmd} --checks-only`
        break
      case 'tests':
        tree =
          `${treeCmd} --files ${shellQuote(JSON.stringify(role.files))} --test-only` +
          (role.stream ? ` --files-stream ${role.stream}` : '')
        break
      default:
        return assertNever(role)
    }
    // A tests-only machine runs the whole shard at the lowest priority (pool-remote-gate.mts): no lane there.
    const command = testsOnly(node)
      ? tree
      : `${clean ? 'KOVO_NO_TSC_CACHE=1 ' : ''}${laneExecCmd(preEnqueueCpuLane(process.env), tree)}`
    const handle = spawnShardProcess(
      [
        process.execPath,
        SCHEDULER,
        'remote-gate',
        '--repo',
        req.repo,
        '--host',
        node.host,
        '--node-name',
        node.node,
        '--sha',
        req.merged,
        '--base-sha',
        req.main,
        '--base-ref',
        'main',
        '--gate-cmd',
        command,
        '--gate-role',
        'pre-enqueue',
        ...(role.kind === 'tests' ? ['--test-only-shard'] : []),
        '--json',
      ],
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
      // A failing checks receipt measured its tsc / static too: a failed verdict reports them like a pass.
      primaryPhases = result.kind === 'conclusive' ? (result.value.phasesMs ?? null) : null
    }
    if (result.kind === 'conclusive' && result.value.ok)
      for (const f of tree.files) provenThere.delete(f)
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
    const tree = await run(req.primary, files)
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
    candidates: typeof pool,
    settle: (tree: TreeRun) => ShardResult,
  ): Promise<ShardResult> =>
    retryShard(first, result, {
      shard,
      job,
      pool: candidates,
      cancelled: () => stopped.signal.aborted,
      pick: (candidates, label) =>
        withCriticalWaitScope(lib, () =>
          lib.pickWithBoundedWait(
            async (): Promise<RetryPick> => {
              if (stopped.signal.aborted) return { action: 'wait', reason: 'cancelled' }
              const state = await lib.probePool({ nodes: candidates })
              if (stopped.signal.aborted) return { action: 'wait', reason: 'cancelled' }
              const next = headroomRetryPick(lib, state.nodes)
              if (next.action === 'place') pendingLeases.add(next.leaseId)
              return next
            },
            {
              tag: `pre-enqueue retry ${label}`,
              sleep: async (ms: number) => {
                try {
                  await delay(ms, undefined, { signal: stopped.signal })
                } catch (err) {
                  if (!stopped.signal.aborted) throw err
                }
              },
            },
          ),
        ),
      run: async (placement, retried) => {
        pendingLeases.delete(placement.leaseId)
        const settled = onShardLease(placement.leaseId, () => run(placement, retried)).then(tree =>
          tree ? settle(tree) : cancelled(),
        )
        if (retried === 'checks') return settled
        placedRuns.add(settled)
        return settled.finally(() => placedRuns.delete(settled))
      },
      say,
    })

  /** `files` on the primary, after its own shard; a file it leaves open as well is no verdict. */
  const secondRunOnPrimary = (
    files: readonly string[],
    settle: (tree: TreeRun) => ShardResult,
  ): Promise<ShardResult> => {
    const settled = primaryTests.then(async () => {
      const tree = await run(req.primary, files)
      if (!tree) return cancelled()
      const result = settle(tree)
      if (result.kind === 'inconclusive' || !result.value.ok) return result
      const still = openFiles(result.value, files).map(o => o.file)
      return still.length
        ? inconclusive('no_verdict', `${req.primary.node} left open too: ${still.join(', ')}`)
        : result
    })
    primaryTests = settled
    placedRuns.add(settled)
    return settled.finally(() => placedRuns.delete(settled))
  }

  /** The second run of a tests-only machine's `open` files; it decides for all the files that machine was handed. */
  const secondRun = async (
    shard: number,
    tree: TreeRun,
    open: readonly OpenFile[],
  ): Promise<ShardResult> => {
    const files = open.map(o => o.file)
    const why = `${files.length} of ${tree.files.length} file(s) open after tests-only node ${tree.node.node}`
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
      return settled
    }
    const none = inconclusive('no_verdict', why)
    const other = await retry(shard, files, tree.node, none, ordinary, settle)
    const result = ran ? other : await secondRunOnPrimary(files, settle)
    say(
      `PRE_ENQUEUE_SECOND_RUN shard=${shard} first=${tree.node.node} files=${files.length} ` +
        `verdict=${result.kind === 'inconclusive' ? 'none' : result.value.ok ? 'pass' : 'fail'} ` +
        `wall_ms=${Math.round(performance.now() - started)}`,
    )
    if (result.kind === 'inconclusive') {
      unsettled ??= result
      return result
    }
    return result.value.ok ? conclusive({ ...result.value, ran: [...tree.files] }) : result
  }
  /** What a tests-only machine's run leaves open; null: its verdict stands (all proven, or none given). */
  const openAfter = (
    tree: TreeRun,
  ): { readonly result: ShardResult; readonly open: OpenFile[] | null } => {
    const result = readTree(tree)
    const open = result.kind === 'conclusive' ? openFiles(result.value, tree.files) : []
    if (result.kind === 'conclusive') {
      const left = new Set(open.map(o => o.file))
      for (const f of tree.files) if (!left.has(f)) provenThere.add(f)
    }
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
    const candidates = files.some(f => keptOff.has(f)) ? ordinary : pool
    const again = await retry(shard, files, first, result, candidates, tree => {
      if (!testsOnly(tree.node)) return settleTree(tree)
      const once = openAfter(tree)
      if (once.open) second = { tree, open: once.open }
      return once.result
    })
    return second ? secondRun(shard, second.tree, second.open) : again
  }

  try {
    // Shard 1's checks start before the plan resolves: the plan's wall overlaps tsc + static (critical path = max).
    const fanStart = performance.now()
    const checksLog = join(dir, 'shard-1-checks.log')
    let checksExited = false
    const checks = spawnTree(req.primary, { kind: 'plan-checks' }, checksLog).done.then(status => {
      checksExited = true
      return settleTree({
        node: req.primary,
        files: [],
        testOnly: false,
        status,
        log: checksLog,
      })
    })
    work.push(checks)
    const arrival = await awaitPlanLine({
      logPath: checksLog,
      exited: () => checksExited,
      signal: stopped.signal,
      pollMs: BATCH_POLL_MS,
    })
    if (arrival.kind === 'no-fanout') {
      say(
        `[pre-enqueue] PRE_ENQUEUE_PLAN_REMOTE host=${req.primary.host} ${arrival.detail}: ` +
          'no fanout (the single-node remote check selects on its node)',
      )
      return conclusive(null)
    }
    const { plan: selected, planMs } = arrival
    const clock = { planMs, fanStart }
    // An inconclusive checks run (lost node, infra fault) gets the test shards' cross-node retry, checks role.
    const checked1 = checks.then(r =>
      r.kind === 'inconclusive' ? retry(1, 'checks', req.primary, r, ordinary, settleTree) : r,
    )
    work.push(checked1)
    const tests = selected.tests
    say(
      `PRE_ENQUEUE_PLAN_READY selected=${tests.length} plan_ms=${planMs} ` +
        `checks=${checksExited ? 'settled' : 'running'} wall_ms=${Math.round(performance.now() - fanStart)}`,
    )
    const { repo, merged: commit } = req
    if (ordinary.length < pool.length)
      keptOff = filesKeptOff({ repo, commit, env: process.env, say }, tests)
    const free = tests.filter(f => !keptOff.has(f))
    // Every shard starts on files a tests-only machine may run: with fewer of them than nodes, no such machine joins.
    const peers = free.length > pool.length ? pool : ordinary
    const spread = peers === pool ? free : tests
    const placed = await placePreEnqueuePeers(lib, peers, [], spread.length - 1, line, say)
    for (const p of placed.picks) pendingLeases.add(p.leaseId)
    const earlyFailure = failedWith(selected, 1, clock)
    if (earlyFailure) return earlyFailure
    if (stopped.signal.aborted) return cancelled()
    // Literally one reachable node: the ordinary single-node check; a busy pool starts on the primary alone.
    const start = decideFanoutStart(placed, spread.length)
    if (start.kind === 'single-node') return conclusive(null)
    const { slots } = start
    if (!placed.picks.length)
      say(
        `pre-enqueue fanout: no peer placed yet; ${req.primary.node} starts, ${slots} late-join slot(s)`,
      )
    const held: Node[] = [req.primary, ...placed.picks]
    const pinned = {
      files: peers === pool ? [...keptOff] : [],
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
      leaseId: i === 0 ? null : placed.picks[i - 1].leaseId,
      head: plan.heads[i],
      token: streamToken(gate, i + 1),
      logPath: join(dir, `shard-${i + 1}.log`),
      checks: false,
    }))
    const late: LateJoin | null = slots
      ? {
          slots,
          pollMs: lib.placementTunables().pollSec * 1000,
          probe: async taken => {
            const next = (await placePreEnqueuePeers(lib, peers, taken, 1, line, say)).picks[0]
            if (!next) return null
            pendingLeases.add(next.leaseId)
            return { node: { node: next.node, host: next.host }, leaseId: next.leaseId }
          },
          release: id => {
            pendingLeases.delete(id)
            work.push(onShardLease(id, async () => undefined))
          },
          done: line.leave,
        }
      : null
    if (!late) line.leave()
    const stream = runStreamedShards({
      gate,
      shards,
      batches: plan.batches,
      late,
      dir,
      signal: stopped.signal,
      deliver: (s, inbox, n, files) => {
        const to = pool.find(p => (p.host ?? p.name) === s.host)
        return deliverGateBatch(s, inbox, n, files, sshSession(nodeTrust(to), process.env))
      },
      launch: s => {
        const handle = spawnTree(
          s.node,
          { kind: 'tests', files: s.head, stream: s.token },
          s.logPath,
        )
        if (!s.leaseId) {
          primaryTests = handle.done
          return handle
        }
        pendingLeases.delete(s.leaseId)
        return { done: onShardLease(s.leaseId, () => handle.done), cancel: () => handle.cancel() }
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
    if (failures.length) await Promise.allSettled([...placedRuns])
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
    const results = await Promise.all(retries)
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
    const remaining = [...pending, ...results.flatMap(r => (r.ran ? [] : r.files))]
    for (const r of results) if (r.ran) attested.push(r.ran)
    if (remaining.length) {
      const faults = results.flatMap(r =>
        r.result.kind === 'inconclusive' ? [r.result.detail] : [],
      )
      say(
        `pre-enqueue single-node fallback for ${remaining.length} remaining files on ${req.primary.node}:\n${faults.join('\n')}`,
      )
      const fallback = await runFallback(remaining)
      if (fallback.kind === 'inconclusive') return fallback
      if (!fallback.value.ok)
        return settledWith(conclusive({ plan: selected, result: { ...fallback.value, sharded } }))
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
    const fanMs = Math.round(performance.now() - fanStart)
    const passPhases = checked ? fanoutPhases(checked, planMs, fanMs) : null
    if (passPhases) say(formatPlanOverlapLine('pass', planMs, fanMs, passPhases))
    const phases = passPhases ? { phasesMs: passPhases } : {}
    const cover = verifyExactCover(tests, attested)
    if (!cover.ok)
      return inconclusive(
        'no_verdict',
        `pre-enqueue fanout: selected files unaccounted ${JSON.stringify(cover)}`,
      )
    return settledWith(
      conclusive({
        plan: selected,
        result: {
          ok: true,
          tsc: primaryTsc,
          ran: tests,
          selected: tests.length,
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
export function tryPreEnqueueFanout(
  range: Request,
  stats: (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats,
  {
    spawn,
    env,
    step,
    say: log,
  }: {
    spawn: SpawnText
    env: Env
    step: BlockingStep
    say: (line: string) => void
  },
): ShardResult | null {
  if (
    env.KOVO_PRE_ENQUEUE_NO_SHARD === '1' ||
    leasesDisabled(env, []) ||
    !shardPeers(range.primary, env).length
  )
    return null
  const timeout = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
  const r = step(timeout, () =>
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
  // The fanout CLI's only reply exit is 0 (its verdict is the stdout JSON); 1 (a rejected run) names none.
  const exit = syncGateVerdict(r, 'pre-enqueue fanout', verdictExits({ 0: 'replied' }))
  if (exit.kind === 'inconclusive') return inconclusive(exit.fault, `${exit.detail}: ${r.stderr}`)
  let outcome: InfraVerdict<{
    plan?: unknown
    result?: { testsOnlyPassed?: string[] }
  } | null>
  try {
    outcome = JSON.parse(r.stdout) as typeof outcome
  } catch (err) {
    return inconclusive('no_verdict', `pre-enqueue fanout returned invalid JSON: ${String(err)}`)
  }
  if (outcome?.kind === 'inconclusive' && typeof outcome.detail === 'string') return outcome
  if (outcome?.kind !== 'conclusive')
    return inconclusive('no_verdict', 'pre-enqueue fanout returned no outcome')
  if (outcome.value === null) return null
  const plan = outcome.value.plan as Partial<ShardPlan> | null | undefined
  const tests = plan ? parseShardTestList(JSON.stringify(plan.tests)) : null
  const result = parseTreeResult(JSON.stringify(outcome.value.result))
  const there = outcome.value.result?.testsOnlyPassed
  if (
    !tests ||
    typeof plan?.selection !== 'string' ||
    !result ||
    !result.sharded ||
    (result.ok && (!result.ran || !verifyExactCover(tests, [result.ran]).ok))
  )
    return inconclusive('no_verdict', 'pre-enqueue fanout returned an incomplete result')
  return conclusive({
    ...result,
    ...stats(tests.length, 0, plan.selection),
    sharded: result.sharded,
    ...(there?.length ? { testsOnlyPassed: there } : {}),
  })
}

const invokedAs = process.argv[1]
if (invokedAs && existsSync(invokedAs) && realpathSync(invokedAs) === CLI) {
  const req = JSON.parse(readFileSync(0, 'utf8')) as Request
  const isSha = (sha: string) => /^[0-9a-f]{40}$/.test(sha)
  const gateFailures = parseSentGateFailures(req.gateFailures)
  const shas = [req.main, req.tip, req.merged].every(isSha)
  if (process.argv[2] !== 'pre-enqueue-fanout' || !shas || !gateFailures)
    throw new Error('invalid pre-enqueue fanout invocation')
  dispatchPreEnqueue({ ...req, gateFailures }).then(
    result => process.stdout.write(`${JSON.stringify(result)}\n`),
    err => {
      say(`pre-enqueue fanout: ${String(err)}`)
      process.exitCode = 1
    },
  )
}
