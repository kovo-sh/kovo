/**
 * Cross-host retry of a sharded merge gate's failed files (TRAIN-SLO-3 b). A sharded gate runs each file on exactly one
 * host and its isolated retry (`FLAKE_RETRY_FAIL`), where it gets one, re-runs on that same host, so
 * `gate-worker-health-evidence.mts` never saw a same-commit pass elsewhere and could never blame a slow / loaded host. After a shard's conclusive FAIL its
 * failing test files re-run at the same tip, with the same shard spec, on another pool host (`CrossHostRetry.host`: a
 * node this gate already holds, one without a running shard first, else a fresh shard placement; never the
 * coordinator's local worktree, never the failing host). The retry's output becomes its own
 * `==== shard <spec> @ <node> (exit N, cross-host retry of <failed>)` section of the gate log, after every shard's own,
 * so the evidence recorder
 * classes the failure `hostSpecific` for the first host when the files pass there, `real` when they fail again.
 * No host to retry on: `GATE_CROSS_HOST_RETRY_SKIPPED reason=<why>` and nothing runs. The retry pulls no tail batch
 * (its dispatch queue is empty: every WANT is answered END). A retry that breaks the batch protocol is cancelled; one
 * whose delivery failed ends on its own, and only its own conclusive failure counts (`settleLostShard`).
 * This is THE retry of a timed-out file: run-fast-tests.sh never re-runs a timed-out file on an overloaded shard host,
 * by any of its retries (contended-timeout-retry.mts `overloadedHandOff`; `CONTENDED_RETRY_CROSS_HOST`, counted
 * `overloaded=`), and a loaded host below that threshold kills it at one of its limits (`<timeout> — TIMEOUT (>Ns) ...` / `TEST_TIMEOUT tests/<file>:` verdicts, counted
 * `timed_out=`), or a node:test case times out (`test timed out after Nms`, its cancelled-by-parent cascades beside
 * it). For those files the retry decides the gate: when EVERY failing file was a hand-off or a timeout by the shared
 * all-timeout classifier (`gateTimeoutFiles`: every failing case a timeout or a shard CPU-budget overrun, no
 * assertion / open-handle hang / other failure anywhere for it; fail closed), or beside one a file the shard's own
 * isolated retry already passed (`FLAKY_PASS:`, never a gate failure by itself), and the retry gate passed (a conclusive
 * `worker-gate: PASS`, exit 0, not lost) with each of them run and passing, the outcome is `host_cleared`. Anything else
 * (skip, lost, failed again, any other failure, one no test file names included) is `fail_stands`: the conclusive FAIL is final (fail closed).
 * A file's FAIL row shows its first run only. The runner's typed cause (`GATE_FILE_FAIL_CAUSE`, flake-ledger-sink.mts:
 * node:test failure types and the wall-cap kill, never a message text) covers its re-runs too, so a file that timed out
 * and then failed an assertion in its isolated re-run is no timeout. In a log that names causes a file needs `timeout`
 * there as well; a timeout the test threw itself (a child's, a CPU budget's) is a failure to the runner and keeps its
 * row's word (`thrownTimeoutFiles`).
 *
 * The last try: two loaded nodes can both starve a slow file. When both nodes' runs failed on timeouts and nothing else
 * (`timedOutShard`), and the runner's typed cause of every failing file on both is `timeout` (a log that names none, or a
 * timeout the test threw, is not enough here), the files that passed on neither run once more, one at a time
 * (`Shard.alone`), on a calm node that runs nothing else of this gate; it may be one of the two. Calm: its whole load
 * plus this one task is at or under one runnable task per core (pool-shard-floor-foreign.mts `checkFloorLoad`,
 * `LAST_TRY_CORES`). No node is calm: it waits for one, never taking the least loaded instead (`createRetryNodes`), and
 * the node it gets takes no other shard or retry meanwhile. It decides like the first retry (`try=last` on its line):
 * all pass -> `host_cleared`, anything else -> `fail_stands`, but for one case. A last try that only timed out as well, on
 * a node that other work had overloaded by its end (`ShardedGateDeps.othersLoad`: no room for one task beside it), settles nothing but the files
 * it passed: the rest try again on a calm node. A node's load is unknown, or the try's own: the timeout stands.
 * The wait ends with the gate. Nothing else ends a landing gate's, so it also ends at the wall ceiling of the remote gate
 * it waits to start (`remoteGateWallMs`): `unsettled`, and the gate is inconclusive, neither failed nor passed.
 * A try whose node was lost (exit 75: it never got there, or its checkout failed) says nothing of the files: a lost first
 * retry goes on to the last try with all of them, a lost last try is `unsettled`. Recorded 2027-01-02: a worker that did
 * not answer ssh made two timeouts the failure of a group of three branches.
 * A shard spec gets one last try per gate, however often it repeats. A shard whose log leaves something unexplained gets
 * none: no pass elsewhere could make its gate PASS.
 *
 * Every file counts once, on the node that passed it (`CountedRun`): a run that passed some of its files and timed out on
 * the others counts for those its own per-file verdicts pass, as the shard itself does.
 *
 * What `host_cleared` means depends on when the retry ran (sharded-gate-run.mts):
 *   - the shard failed on its timeouts and nothing else, and its log accounts for every file it was handed
 *     (`timedOutShard`): the gate keeps its other shards running during the retry and then goes on. The cleared files
 *     count as passed on the retry host, the files the shard passed stand, and the files it never ran (a failed pool
 *     abandons its queue) run in a new shard. The gate can PASS;
 *   - any other failure cancelled the siblings at once, so the retry is evidence. Should it still clear every file (all
 *     timeouts, but the log leaves a file without a verdict), the gate is inconclusive and unblamed, never
 *     a PASS (`crossHostShardVerdict`).
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import {
  BATCH_POLL_MS,
  createBatchDispatch,
  settleLostShard,
  shardLossText,
} from './gate-batch-dispatch.mts'
import { namesFailCauses, timeoutCausedFiles } from './flake-ledger-sink.mts'
import { type GateFileManifest, readGateFileManifest } from './gate-file-manifest.mts'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import { thrownTimeoutFiles, gateTimeoutFiles } from './kovo-dispatch-unrelated-flake.mts'
import { nonTestGatePhases, runCoverageGap } from './merge-batch-flake-attribution.mts'
import { readGateFailures } from './gate-failure-naming.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import {
  assertNever,
  gateVerdict,
  inconclusive,
  verdictExitsReading,
  WORKER_GATE_EXITS,
} from './merge-infra-verdict.mts'
import { CPU_STEADY_WINDOW_MS } from './pool-psi-probe.mts'
import {
  type CheckFloorLoad,
  type ForeignLoadCheck,
  type ForeignLoadProbe,
  othersLoadCheck,
} from './pool-shard-floor-foreign.mts'
import type { Shard, ShardedGateDeps, ShardNode } from './remote-sharded-gate.mts'
import type { ShardRun, ShardRunLibs } from './sharded-gate-run.mts'
const { parseGateShardOutput } = createRequire(import.meta.url)('./remote-sharded-gate.mjs') as {
  /** Counts summed over the output's `Fast-test summary` lines. */
  parseGateShardOutput(output: string): {
    readonly fast: { readonly passedFiles: number; readonly failedFiles: number }
  }
}

/** Where a failed shard's files re-run. Node sets are names. */
export interface CrossHostRetry {
  /** A pool host other than `failed`, never one in `closed`, one not in `busy` (it runs a shard or a retry) first when
   *  the gate holds one, or null (none free). */
  host(
    failed: Pick<ShardNode, 'name'>,
    busy: ReadonlySet<string>,
    closed: ReadonlySet<string>,
  ): Promise<ShardNode | null>
  /** A calm node outside `busy`, held by the gate or not, or what kept the others from being one. */
  idle(busy: ReadonlySet<string>): Promise<CalmPick>
}

/** One look for the node of a last try. `over`: the nodes one more task would overload (none: no node could take it). */
export type CalmPick =
  | { readonly kind: 'calm'; readonly node: ShardNode; readonly load: CheckFloorLoad }
  | { readonly kind: 'none_calm'; readonly over: readonly CheckFloorLoad[] }

/** The node of a last try, or why there is none. */
type LastTryNode =
  | { readonly kind: 'placed'; readonly node: ShardNode }
  | { readonly kind: 'none'; readonly reason: 'no_calm_host' | 'gate_over' }

/** The nodes of one failed shard's retries. `last` null: it gets no last try; else asked again for each repeat. */
export interface TryNodes {
  first(): Promise<ShardNode | null>
  readonly last: (() => Promise<LastTryNode>) | null
}

/** What a retry runs for: a held shard's index, or the name of a list a tests-only machine left (tests-only-gate.mts). */
type RetryKey = number | string

/** One gate's retries: the node each runs on, and whether it must have that node to itself. */
export interface RetryNodes {
  first(i: RetryKey, failed: Pick<ShardNode, 'name'>): Promise<ShardNode | null>
  /** `spec`: the shard its log lines name. */
  last(i: RetryKey, spec: string): Promise<LastTryNode>
  /** `i` is settled: its retry's node is free again. */
  done(i: RetryKey): void
}

/** `running`: the names of the nodes with a running shard. `lost`: those that lost one, never used again. `over`: the gate failed or was dropped, nothing waits. */
export function createRetryNodes(o: {
  readonly crossHost: CrossHostRetry
  running(): readonly string[]
  readonly lost: ReadonlySet<string>
  over(): boolean
  /** How often a last try looks for a calm node, and the clock of its wait. */
  readonly deps: Pick<ShardedGateDeps, 'attachPollMs' | 'now'>
  log(line: string): void
}): RetryNodes {
  const { deps } = o
  /** The ceiling of one wait for a calm node (see the header). */
  const maxMs = resolveMergeGateHangBudget('remoteGateWallMs', process.env)
  const retries = new Map<RetryKey, { readonly node: string; readonly alone: boolean }>()
  const busy = () => new Set([...o.running(), ...o.lost, ...[...retries.values()].map(r => r.node)])
  const closed = () => new Set([...retries.values()].filter(r => r.alone).map(r => r.node))
  /** Until a node of `was` left the set (at once when one already did), or the clock reads `at`. */
  const freed = async (
    was: ReadonlySet<string>,
    now: () => ReadonlySet<string>,
    at = Number.POSITIVE_INFINITY,
  ) => {
    while (!o.over() && deps.now() < at && [...was].every(n => now().has(n))) await tick()
  }
  return {
    async first(i, failed) {
      for (;;) {
        const node = await o.crossHost.host(failed, busy(), new Set([...closed(), ...o.lost]))
        const shut = closed() // read again: a last try may have taken the node during the await
        if (node && o.lost.has(node.name)) continue // lost during the await
        if (node && !shut.has(node.name)) {
          retries.set(i, { node: node.name, alone: false })
          return node
        }
        if (shut.size === 0 || o.over()) return null
        await freed(shut, closed)
      }
    },
    async last(i, spec) {
      retries.delete(i) // its earlier retry is over
      const since = deps.now()
      for (let waits = false; ;) {
        const at = busy()
        const pick = o.over() ? null : await o.crossHost.idle(at)
        if (pick === null || o.over()) return { kind: 'none', reason: 'gate_over' }
        const waited = deps.now() - since
        if (pick.kind === 'calm') {
          const { node, load } = pick
          if (busy().has(node.name)) continue // taken meanwhile: `busy` names it now
          retries.set(i, { node: node.name, alone: true })
          o.log(
            `SHARD_GATE_LAST_TRY_NODE shard=${spec}@${node.name} load_cores=${load.loadCores} ` +
              `with_shard_per_core=${load.withShardPerCore} waited_ms=${Math.round(waited)}`,
          )
          return { kind: 'placed', node }
        }
        if (waited >= maxMs) return { kind: 'none', reason: 'no_calm_host' }
        if (!waits) {
          const over = pick.over.map(c => `${c.node}:${c.withShardPerCore}`).join(',')
          o.log(
            `SHARD_GATE_LAST_TRY_WAIT shard=${spec} own=${[...at].join(',') || '-'} ` +
              `with_shard_per_core=${over || '-'}`,
          )
        }
        waits = true
        await freed(at, busy, deps.now() + (await deps.attachPollMs()))
      }
    },
    done: i => void retries.delete(i),
  }
}

/** One re-run of a cleared shard's files that counts: the files it passed, of those it was handed. */
export interface CountedRun {
  readonly node: ShardNode
  readonly handed: readonly string[]
  readonly passed: readonly string[]
  readonly output: string
}

/** Whether the cross-host retry decides a failed shard (see the header). `section`: its part of the gate log. */
export type CrossHostRetryOutcome =
  | {
      readonly kind: 'host_cleared'
      readonly files: readonly string[]
      /** The node of the last of `runs`. */
      readonly to: ShardNode
      /** A disjoint cover of `files`, each with the gate output that must prove it (`countedRunProblems`). */
      readonly runs: readonly CountedRun[]
      readonly section: string
    }
  | {
      readonly kind: 'fail_stands'
      /** The node its last try failed on; null: it had none. */
      readonly lastTry: ShardNode | null
      readonly section: string
    }
  /** No node ever became calm for its last try, or that node was lost: no verdict. */
  | { readonly kind: 'unsettled'; readonly why: string; readonly section: string }

/** What a shard that failed on timeouts alone settled of the files it was handed (a disjoint cover of them). */
export interface TimedOutShard {
  /** Its failing files: only a pass on another host settles them. */
  readonly failing: readonly string[]
  /** Its own per-file verdict is a pass. */
  readonly passed: readonly string[]
  /** Everything else: handed to it and never run to a verdict. */
  readonly rest: readonly string[]
}

const PASS_RE = /^worker-gate: PASS \(\d+s\)\s*$/m
const FAIL_RE = /^worker-gate: FAIL \(\d+s\)\s*$/m
const tick = () => new Promise(resolveP => setTimeout(resolveP, BATCH_POLL_MS))
/** contended-timeout-retry.mts hand-off line of a timed-out file the overloaded host did not re-run. */
const OVERLOADED_HANDOFF_RE = /\bCONTENDED_RETRY_CROSS_HOST file=(\S+) /g
/** A file that failed under load and passed its isolated retry in the same shard: no failure of the gate. */
const FLAKY_PASS_RE = /^\s*FLAKY_PASS: (?:\[[^\]]*\] )?(tests\/\S+)/gm
/** worker-gate.sh `phase_summary` log-tail lines: they repeat a failed phase's last lines (its summary too). */
const PHASE_TAIL_RE = /^ {3}\|.*$/gm
const readLog = (path: string) => (existsSync(path) ? readFileSync(path, 'utf8') : '')

/** One finished re-run of a failed shard's `files`. */
interface TryRun {
  readonly node: ShardNode
  readonly handed: readonly string[]
  readonly code: number
  readonly out: string
  /** The files that ran and passed. */
  readonly passed: readonly string[]
  readonly verdict: 'pass' | 'fail' | 'none'
  readonly lost: string | null
  /** Its node was lost before it said anything of a file. */
  readonly unreached: boolean
}

/** Run `shard` (a failed shard's files) to its end. It pulls no tail: every WANT is answered END. */
async function runTry(run: Pick<ShardRun, 'deps' | 'spawn'>, shard: Shard): Promise<TryRun> {
  const { deps } = run
  const { node, files } = shard
  const dispatch = createBatchDispatch(
    [{ token: shard.token ?? '', logPath: shard.logPath, host: node.host }],
    [],
    deps.deliverBatch,
  )
  const handle = run.spawn(shard)
  let exited = false
  let pumpFault: string | null = null
  const done = handle.done.finally(() => void (exited = true))
  try {
    while (!exited) {
      if ((await dispatch.poll()).length > 0) handle.cancel()
      await tick()
    }
    await dispatch.poll() // markers printed right before the exit
  } catch (err) {
    pumpFault = `batch dispatch failed: ${(err as Error)?.message ?? err}`
    handle.cancel()
  }
  const code = await done
  const out = readLog(shard.logPath)
  const failures = readGateFailures(out, 'log')
  const again = new Set(failures.named)
  const ran = harvestGateFileMs(out)
  const label = `cross-host retry ${shard.spec} @ ${node.name}`
  const own = () =>
    gateVerdict(
      code,
      label,
      verdictExitsReading(WORKER_GATE_EXITS.codes, c =>
        c === 0 && PASS_RE.test(out) ? 'pass' : FAIL_RE.test(out) ? 'fail' : null,
      ),
    )
  const loss = dispatch.ledgers[0].lost
  const v = pumpFault
    ? inconclusive('no_verdict', `${label}: ${pumpFault}`)
    : settleLostShard(loss, label, own, r => r === 'fail')
  return {
    node,
    handed: files,
    code,
    out,
    passed: files.filter(f => ran.has(f) && !again.has(f)),
    verdict: v.kind === 'conclusive' ? v.value : 'none',
    lost: pumpFault ?? (loss && shardLossText(loss)),
    unreached:
      v.kind === 'inconclusive' &&
      v.fault === 'setup' &&
      ran.size + failures.named.length + failures.unattributed.length === 0,
  }
}

/** Re-run `failed`'s failing test files (from its gate `output`) on another host, then, when both hosts only timed out,
 *  those neither passed once more alone (see the header). The caller writes the `section`. */
export async function retryFailedShardCrossHost(
  run: Pick<ShardRun, 'req' | 'deps' | 'spawn'>,
  failed: Shard,
  output: string,
  nodes: TryNodes,
): Promise<CrossHostRetryOutcome> {
  const { req, deps } = run
  const skipped = (reason: string): string => {
    const line = `GATE_CROSS_HOST_RETRY_SKIPPED shard=${failed.spec}@${failed.node.name} reason=${reason}`
    deps.log(`merge-batch: ${line} for ${req.label}`)
    return `\n[sharded-gate] ${line}\n`
  }
  const stands = (section: string, lastTry: ShardNode | null = null): CrossHostRetryOutcome => ({
    kind: 'fail_stands',
    lastTry,
    section,
  })
  const placementFailed = (err: unknown) =>
    `placement_failed:${String((err as Error)?.message ?? err).split('\n')[0]}`
  const files = readGateFailures(output, 'log').named
  if (files.length === 0) return stands(skipped('no_failed_test_files'))
  const { handedOff, timedOut } = crossHostRetryEvidence(output)
  /** The runs that count so far, each for the files it passed. */
  const runs: CountedRun[] = []
  const count = ({ node, handed, out }: TryRun, passed: readonly string[]) =>
    void (passed.length > 0 && runs.push({ node, handed, passed, output: out }))
  const clears = (t: TryRun) => {
    const passed = [...runs.flatMap(r => r.passed), ...t.passed]
    return crossHostRetryClears(output, files, passed, t.verdict === 'pass')
  }
  const cleared = (t: TryRun, section: string): CrossHostRetryOutcome => {
    count(t, t.passed)
    return { kind: 'host_cleared', files, to: t.node, runs, section }
  }
  /** What a run that only timed out, or never ran, leaves to run, the files it passed counted; null: it failed otherwise. */
  const leftBy = (t: TryRun): readonly string[] | null => {
    if (t.unreached) return t.handed
    if (t.verdict !== 'fail' || t.lost !== null || !onlyTypedTimeouts(t.out)) return null
    const settled = timedOutShard(t.out, t.handed)
    if (settled === null) return null
    count(t, settled.passed)
    return t.handed.filter(f => !settled.passed.includes(f))
  }
  /** The retry's own gate log section. `from` is never the node it ran on (`kernel-branch-flake-retry.mts` reads it). */
  const report = (t: TryRun, from: ShardNode, decides: string): string => {
    const again = new Set(readGateFailures(t.out, 'log').named)
    const line =
      `GATE_CROSS_HOST_RETRY shard=${failed.spec} from=${from.name} to=${t.node.name} exit=${t.code} ` +
      `files=${t.handed.length} passed=${t.passed.length} failed_again=${t.handed.filter(f => again.has(f)).length}` +
      ` overloaded=${t.handed.filter(f => handedOff.has(f)).length}` +
      ` timed_out=${t.handed.filter(f => timedOut.has(f)).length}` +
      ` decides=${decides}` +
      (t.lost ? ` lost=${JSON.stringify(t.lost)}` : '')
    deps.log(`merge-batch: ${line} for ${req.label}`)
    return (
      `\n==== shard ${failed.spec} @ ${t.node.name} (exit ${t.code}, cross-host retry of ${from.name})\n` +
      `[sharded-gate] ${line}\n${t.out}\n`
    )
  }

  let node: ShardNode | null
  try {
    node = await nodes.first()
  } catch (err) {
    return stands(skipped(placementFailed(err)))
  }
  if (!node) return stands(skipped('no_free_host'))
  if (node.name === failed.node.name) return stands(skipped(`same_host:${node.name}`))
  const retry = await runTry(run, {
    node,
    spec: failed.spec,
    role: failed.role,
    logPath: `${failed.logPath}.retry`,
    token: failed.token === null ? null : `${failed.token}-retry`, // a check lane retry pulls no tail either
    files,
    alone: false,
  })
  if (clears(retry)) return cleared(retry, report(retry, failed.node, 'host_cleared'))
  const { last } = nodes
  let left = last !== null && onlyTypedTimeouts(output) ? leftBy(retry) : null
  let section = report(retry, failed.node, left ? 'last_try' : 'fail_stands')
  if (last === null || left === null) return stands(section)
  for (let n = 1; ; n++) {
    let at: LastTryNode
    try {
      at = await last()
    } catch (err) {
      return stands(section + skipped(`${placementFailed(err)} try=last`))
    }
    if (at.kind === 'none') {
      section += skipped(`${at.reason} try=last`)
      if (at.reason === 'gate_over') return stands(section)
      return { kind: 'unsettled', why: 'no machine was calm enough', section }
    }
    const t = await runTry(run, {
      node: at.node,
      spec: failed.spec,
      role: 'tests', // a 1/N lead would run its checks beside the tests; they passed on the shard itself
      logPath: `${failed.logPath}.last-try-${n}`,
      token: failed.token === null ? null : `${failed.token}-last-${n}`,
      files: left,
      alone: true,
    })
    const from = at.node.name === node.name ? failed.node : node
    if (clears(t)) return cleared(t, section + report(t, from, 'host_cleared try=last'))
    if (t.unreached) {
      section += report(t, from, 'unsettled try=last')
      return { kind: 'unsettled', why: `${at.node.name} was lost`, section }
    }
    left = leftBy(t)
    const others = left && (await deps.othersLoad(at.node, req.dropped))
    const seen = others
      ? ` other_cores=${others.foreignCores ?? 'unknown'} with_shard_per_core=${others.withShardPerCore ?? 'unknown'}`
      : ''
    if (left === null || others?.verdict !== 'over')
      return stands(section + report(t, from, `fail_stands try=last${seen}`), at.node)
    section += report(t, from, `unsettled try=last${seen}`)
  }
}

/**
 * Production `othersLoad`: the second of two probes, each a CPU window after the last. The first one leaves a sample that is
 * younger than the try's end whatever other probes did, so the second's window holds nothing of the try.
 */
export async function othersLoadAfter(
  lib: {
    loadPoolConfig(): readonly { readonly name: string }[]
    probePool(o: { nodes: readonly object[] }): Promise<{ nodes: readonly ForeignLoadProbe[] }>
  },
  node: ShardNode,
  dropped: AbortSignal | null,
  io: { sleep: ShardedGateDeps['sleep']; say(line: string): void },
): Promise<ForeignLoadCheck> {
  const signal = dropped ?? new AbortController().signal
  let row: ForeignLoadProbe | undefined
  try {
    for (let n = 0; n < 2; n++) {
      await io.sleep(CPU_STEADY_WINDOW_MS, signal)
      if (signal.aborted) break
      const nodes = lib.loadPoolConfig().filter(c => c.name === node.name)
      row = (await lib.probePool({ nodes })).nodes[0]
    }
  } catch (err) {
    io.say(
      `merge-batch: load of ${node.name} after its last try unread (${String((err as Error)?.message ?? err).split('\n')[0]})`,
    )
    row = undefined
  }
  return othersLoadCheck(row ?? { name: node.name })
}

/** Why a cleared shard's `runs` do not prove the files they count for (empty: they do). A run that passed all it was
 *  handed is a clean gate of exactly those; any other proves its passes the way a held shard does (`timedOutShard`). */
export function countedRunProblems(
  spec: string,
  runs: readonly CountedRun[],
  aggregate: ShardRunLibs['aggregateGateShards'],
): string[] {
  return runs.flatMap(({ node, handed, passed, output }) => {
    if (passed.length === handed.length)
      return aggregate([{ shard: spec, node: node.name, exitCode: 0, output }], {
        expected: { [spec]: handed.length },
      }).errors.map(e => `cross-host retry of ${e}`)
    const proven = timedOutShard(output, handed)?.passed ?? []
    const bare = passed.filter(f => !proven.includes(f))
    return bare.length === 0
      ? []
      : [`cross-host retry of shard ${spec}@${node.name}: no proven pass of ${bare.join(',')}`]
  })
}

/** The runner's typed cause of every failing file of the gate `output` is a time limit (see the header). Pure. */
function onlyTypedTimeouts(output: string): boolean {
  const { flakyPassed } = crossHostRetryEvidence(output)
  const typed = timeoutCausedFiles(output)
  return readGateFailures(output, 'log').named.every(f => typed.has(f) || flakyPassed.has(f))
}

/** The failed gate `output`'s overloaded hand-offs, all-timeout files (`gateTimeoutFiles`) and flaky passes. Pure. */
function crossHostRetryEvidence(output: string): {
  readonly handedOff: ReadonlySet<string>
  readonly timedOut: ReadonlySet<string>
  readonly flakyPassed: ReadonlySet<string>
} {
  return {
    handedOff: new Set([...output.matchAll(OVERLOADED_HANDOFF_RE)].map(m => m[1])),
    timedOut: gateTimeoutFiles(output),
    flakyPassed: new Set([...output.matchAll(FLAKY_PASS_RE)].map(m => m[1])),
  }
}

/**
 * Whether a cross-host retry decides `host_cleared` (see the header): the retry gate passed (`retryPassed`), every
 * failing file of the failed gate `output` ran and passed there (`passed`), and in `output` each was a hand-off or a
 * timeout by `gateTimeoutFiles` (a shard CPU-budget overrun included; at least one), or a `FLAKY_PASS`, and every failure
 * of `output` names a file: no pass elsewhere clears a STALE entry or a bare `FAIL:`. Pure.
 */
export function crossHostRetryClears(
  output: string,
  files: readonly string[],
  passed: readonly string[],
  retryPassed: boolean,
): boolean {
  if (!retryPassed || readGateFailures(output, 'log').unattributed.length > 0) return false
  return files.every(f => passed.includes(f)) && onlyTimeouts(output, files)
}

/** Each of the failed gate `output`'s failing `files` was a hand-off or a timeout (at least one), or a `FLAKY_PASS`, and
 *  no typed cause says that one of its runs failed otherwise (see the header). */
function onlyTimeouts(output: string, files: readonly string[]): boolean {
  const { handedOff, timedOut, flakyPassed } = crossHostRetryEvidence(output)
  const typed = namesFailCauses(output)
    ? new Set([...timeoutCausedFiles(output), ...thrownTimeoutFiles(output)])
    : null
  const timing = (f: string) =>
    (handedOff.has(f) || timedOut.has(f)) && (typed === null || typed.has(f))
  return files.some(timing) && files.every(f => timing(f) || flakyPassed.has(f))
}

/** The gate `output`'s manifest, or null when it is corrupt (it proves nothing then; a hand-off line names its files
 *  without it, so `onlyTimeouts` alone does not rule that out). */
function readableManifest(output: string): GateFileManifest | null {
  try {
    return readGateFileManifest(output)
  } catch {
    return null
  }
}

/**
 * What a failed shard settled of `handed` (its head and every batch it was given), when timeouts are its ONLY failure
 * and its log says so completely, else null (the gate fails fast). All of:
 *   - every failing file is a timeout by the same rule that can end in `host_cleared` (`onlyTimeouts`);
 *   - no failed, killed or aborted phase but the fast suites, no stale quarantine entry, no runner-level failure, and
 *     every fast run it started printed its summary (merge-batch-flake-attribution.mts, the flaky-landing proof);
 *   - its per-file manifest agrees with those summaries: as many files passed and failed as they count, none it was not
 *     handed, and no failed file the log does not name.
 * A file counts as `passed` only by its own `GATE_FILE_VERDICT` pass; a file with no verdict is `rest`. Pure.
 */
export function timedOutShard(output: string, handed: readonly string[]): TimedOutShard | null {
  const { named: failing, unattributed } = readGateFailures(output, 'log')
  if (!onlyTimeouts(output, failing)) return null
  if (parseFailedPhases(output).length === 0 || nonTestGatePhases(output).length > 0) return null
  if (unattributed.length > 0 || runCoverageGap(output, true) !== null) return null
  const m = readableManifest(output)
  if (m === null) return null
  const red = [...m.fail, ...m.timeout]
  const known = new Set(handed)
  const named = new Set(failing)
  if (![...m.planned, ...m.pass, ...red, ...failing].every(f => known.has(f))) return null
  if (!red.every(f => named.has(f))) return null
  const { passedFiles, failedFiles } = parseGateShardOutput(output.replace(PHASE_TAIL_RE, '')).fast
  if (m.pass.length !== passedFiles || red.length !== failedFiles) return null
  const passed = m.pass.filter(f => !named.has(f))
  const settled = new Set([...passed, ...failing])
  return { failing, passed, rest: handed.filter(f => !settled.has(f)) }
}

/** The result of a gate that already failed fast on `failed`, after its cross-host retry: `host_cleared` -> inconclusive
 *  (`unavailable`, logged `[sharded-gate] INCONCLUSIVE (host_timeout)`: its cancelled siblings left the selection
 *  unverified), `fail_stands` -> the conclusive FAIL. */
export function crossHostShardVerdict(
  retried: CrossHostRetryOutcome,
  logPath: string,
  failed: Shard,
): { readonly unavailable: boolean } {
  switch (retried.kind) {
    case 'host_cleared':
      appendFileSync(
        logPath,
        `[sharded-gate] INCONCLUSIVE (host_timeout): shard ${failed.spec} @ ${failed.node.name} timed out ` +
          `${retried.files.join(',')}; all passed on ${retried.to.name}; siblings cancelled\n`,
      )
      return { unavailable: true }
    case 'unsettled':
      return { unavailable: true }
    case 'fail_stands':
      return { unavailable: false }
    default:
      return assertNever(retried)
  }
}
