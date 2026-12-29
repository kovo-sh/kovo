/**
 * Cross-host retry of a sharded merge gate's failed files (TRAIN-SLO-3 b). A sharded gate runs each file on exactly one
 * host and its isolation retry (`FLAKE_RETRY_FAIL`) re-runs on that same host, so `gate-worker-health-evidence.mts`
 * never saw a same-commit pass elsewhere and could never blame a slow / loaded host. After a shard's conclusive FAIL its
 * failing test files re-run at the same tip, with the same shard spec, on another pool host (`CrossHostRetry.host`: a
 * node this gate already holds, one without a running shard first, else a fresh shard placement; never the
 * coordinator's local worktree, never the failing host). The retry's output becomes its own
 * `==== shard <spec> @ <node> (exit N, cross-host retry of <failed>)` section of the gate log, after every shard's own,
 * so the evidence recorder
 * classes the failure `hostSpecific` for the first host when the files pass there, `real` when they fail again.
 * No host to retry on: `GATE_CROSS_HOST_RETRY_SKIPPED reason=<why>` and nothing runs. The retry pulls no tail batch
 * (its dispatch queue is empty: every WANT is answered END). A retry that breaks the batch protocol is cancelled; one
 * whose delivery failed ends on its own, and only its own conclusive failure counts (`settleLostShard`).
 * This is THE retry of a timed-out file: run-fast-tests.sh never re-runs a timed-out file on an overloaded shard host
 * (contended-timeout-retry.mts `CONTENDED_RETRY_CROSS_HOST`, counted `overloaded=`), and a loaded host below that
 * threshold kills it at its wall cap (`<timeout> — TIMEOUT (>Ns)` / `TEST_TIMEOUT tests/<file>:` verdicts, counted
 * `timed_out=`), or a node:test case times out (`test timed out after Nms`, its cancelled-by-parent cascades beside
 * it). For those files the retry decides the gate: when EVERY failing file was a hand-off or a timeout by the shared
 * all-timeout classifier (`gateTimeoutFiles`: every failing case a timeout or a shard CPU-budget overrun, no
 * assertion / open-handle hang / other failure anywhere for it; fail closed), or beside one a file the shard's own
 * isolated retry already passed (`FLAKY_PASS:`, never a gate failure by itself), and the retry gate passed (a conclusive
 * `worker-gate: PASS`, exit 0, not lost) with each of them run and passing, the outcome is `host_cleared`. Anything else
 * (skip, lost, failed again, any other failure) is `fail_stands`: the conclusive FAIL is final (fail closed).
 *
 * What `host_cleared` means depends on when the retry ran (sharded-gate-run.mts):
 *   - the shard failed on its timeouts and nothing else, and its log accounts for every file it was handed
 *     (`timedOutShard`): the gate keeps its other shards running during the retry and then goes on. The cleared files
 *     count as passed on the retry host, the files the shard passed stand, and the files it never ran (a failed pool
 *     abandons its queue) run in a new shard. The gate can PASS;
 *   - any other failure cancelled the siblings at once, so the retry is evidence. Should it still clear every file (all
 *     timeouts, but the log leaves a file or another failure unexplained), the gate is inconclusive and unblamed, never
 *     a PASS (`crossHostShardVerdict`).
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import {
  BATCH_POLL_MS,
  createBatchDispatch,
  settleLostShard,
  shardLossText,
} from './gate-batch-dispatch.mts'
import { readGateFileManifest } from './gate-file-manifest.mts'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import { gateTimeoutFiles } from './kovo-dispatch-unrelated-flake.mts'
import {
  nonTestGatePhases,
  runCoverageGap,
  unnamedGateFailures,
} from './merge-batch-flake-attribution.mts'
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import {
  assertNever,
  gateVerdict,
  inconclusive,
  verdictExitsReading,
  WORKER_GATE_EXITS,
} from './merge-infra-verdict.mts'
import type { Shard, ShardNode } from './remote-sharded-gate.mts'
import type { ShardRun } from './sharded-gate-run.mts'
const { parseGateShardOutput } = createRequire(import.meta.url)('./remote-sharded-gate.mjs') as {
  /** Counts summed over the output's `Fast-test summary` lines. */
  parseGateShardOutput(output: string): {
    readonly fast: { readonly passedFiles: number; readonly failedFiles: number }
  }
}

/** Where a failed shard's files re-run: a pool host other than `failed` (one not in `busy`, the names of the nodes
 *  with a running shard, when the gate holds one), or null (none free). */
export interface CrossHostRetry {
  host(failed: ShardNode, busy: ReadonlySet<string>): Promise<ShardNode | null>
}

/** Whether the cross-host retry decides a failed shard (see the header). `section`: its part of the gate log. */
export type CrossHostRetryOutcome =
  | {
      readonly kind: 'host_cleared'
      readonly files: readonly string[]
      readonly to: ShardNode
      /** The retry gate's own output: it must prove a clean run of exactly `files`. */
      readonly output: string
      readonly section: string
    }
  | { readonly kind: 'fail_stands'; readonly section: string }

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

/** Re-run `failed`'s failing test files (from its gate `output`) on another host. The caller writes the `section`. */
export async function retryFailedShardCrossHost(
  run: Pick<ShardRun, 'req' | 'deps' | 'spawn' | 'crossHost'>,
  failed: Shard,
  output: string,
  busy: ReadonlySet<string>,
): Promise<CrossHostRetryOutcome> {
  const { req, deps } = run
  const skip = (reason: string): CrossHostRetryOutcome => {
    const line = `GATE_CROSS_HOST_RETRY_SKIPPED shard=${failed.spec}@${failed.node.name} reason=${reason}`
    deps.log(`merge-batch: ${line} for ${req.label}`)
    return { kind: 'fail_stands', section: `\n[sharded-gate] ${line}\n` }
  }
  const files = failingTestFilesFromGateLog(output)
  if (files.length === 0) return skip('no_failed_test_files')
  let node: ShardNode | null
  try {
    node = await run.crossHost.host(failed.node, busy)
  } catch (err) {
    return skip(`placement_failed:${String((err as Error)?.message ?? err).split('\n')[0]}`)
  }
  if (!node) return skip('no_free_host')
  if (node.name === failed.node.name) return skip(`same_host:${node.name}`)
  const shard: Shard = {
    node,
    spec: failed.spec,
    role: failed.role,
    logPath: `${failed.logPath}.retry`,
    token: failed.token === null ? null : `${failed.token}-retry`, // a check lane retry pulls no tail either
    files,
  }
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
  const again = new Set(failingTestFilesFromGateLog(out))
  const ran = harvestGateFileMs(out)
  const passed = files.filter(f => ran.has(f) && !again.has(f))
  const { handedOff, timedOut } = crossHostRetryEvidence(output)
  const label = `cross-host retry ${failed.spec} @ ${node.name}`
  const own = () =>
    gateVerdict(
      code,
      label,
      verdictExitsReading(WORKER_GATE_EXITS.codes, c =>
        c === 0 && PASS_RE.test(out) ? 'pass' : FAIL_RE.test(out) ? 'fail' : null,
      ),
    )
  const loss = dispatch.ledgers[0].lost
  const lost = pumpFault ?? (loss && shardLossText(loss))
  const v = pumpFault
    ? inconclusive('no_verdict', `${label}: ${pumpFault}`)
    : settleLostShard(loss, label, own, r => r === 'fail')
  const cleared = crossHostRetryClears(
    output,
    files,
    passed,
    v.kind === 'conclusive' && v.value === 'pass',
  )
  const line =
    `GATE_CROSS_HOST_RETRY shard=${failed.spec} from=${failed.node.name} to=${node.name} exit=${code} ` +
    `files=${files.length} passed=${passed.length} failed_again=${files.filter(f => again.has(f)).length}` +
    ` overloaded=${files.filter(f => handedOff.has(f)).length}` +
    ` timed_out=${files.filter(f => timedOut.has(f)).length}` +
    ` decides=${cleared ? 'host_cleared' : 'fail_stands'}` +
    (lost ? ` lost=${JSON.stringify(lost)}` : '')
  deps.log(`merge-batch: ${line} for ${req.label}`)
  const section =
    `\n==== shard ${failed.spec} @ ${node.name} (exit ${code}, cross-host retry of ${failed.node.name})\n` +
    `[sharded-gate] ${line}\n${out}\n`
  return cleared
    ? { kind: 'host_cleared', files, to: node, output: out, section }
    : { kind: 'fail_stands', section }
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
 * timeout by `gateTimeoutFiles` (a shard CPU-budget overrun included; at least one), or a `FLAKY_PASS`. Pure.
 */
export function crossHostRetryClears(
  output: string,
  files: readonly string[],
  passed: readonly string[],
  retryPassed: boolean,
): boolean {
  return retryPassed && files.every(f => passed.includes(f)) && onlyTimeouts(output, files)
}

/** Each of the failed gate `output`'s failing `files` was a hand-off or a timeout (at least one), or a `FLAKY_PASS`. */
function onlyTimeouts(output: string, files: readonly string[]): boolean {
  const { handedOff, timedOut, flakyPassed } = crossHostRetryEvidence(output)
  const timing = (f: string) => handedOff.has(f) || timedOut.has(f)
  return files.some(timing) && files.every(f => timing(f) || flakyPassed.has(f))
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
  const failing = failingTestFilesFromGateLog(output)
  if (!onlyTimeouts(output, failing)) return null
  if (parseFailedPhases(output).length === 0 || nonTestGatePhases(output).length > 0) return null
  if (unnamedGateFailures(output).length > 0 || runCoverageGap(output, true) !== null) return null
  // onlyTimeouts read this manifest already: a corrupt one is no timeout evidence.
  const m = readGateFileManifest(output)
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
    case 'fail_stands':
      return { unavailable: false }
    default:
      return assertNever(retried)
  }
}
