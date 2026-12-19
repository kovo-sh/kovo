/**
 * Cross-host retry of a sharded merge gate's failed files (TRAIN-SLO-3 b). A sharded gate runs each file on exactly one
 * host and its isolation retry (`FLAKE_RETRY_FAIL`) re-runs on that same host, so `gate-worker-health-evidence.mts`
 * never saw a same-commit pass elsewhere and could never blame a slow / loaded host. After a shard's conclusive FAIL
 * (the verdict is already settled and written: this never changes it), its failing test files re-run at the same tip,
 * with the same shard spec, on another pool host (`CrossHostRetry.host`: a node this gate already holds, else a fresh
 * shard placement; never the coordinator's local worktree, never the failing host). The retry's output becomes its own
 * `==== shard <spec> @ <node> (exit N, cross-host retry of <failed>)` section of the gate log, so the evidence recorder
 * classes the failure `hostSpecific` for the first host when the files pass there, `real` when they fail again.
 * No host to retry on: `GATE_CROSS_HOST_RETRY_SKIPPED reason=<why>` and nothing runs. The retry pulls no tail batch
 * (its dispatch queue is empty: every WANT is answered END) and a lost retry is cancelled (inconclusive evidence).
 * This is THE retry of a timed-out file: run-fast-tests.sh never re-runs a timed-out file on an overloaded shard host
 * (contended-timeout-retry.mts `CONTENDED_RETRY_CROSS_HOST`, counted `overloaded=`), and a loaded host below that
 * threshold kills it at its wall cap (`<timeout> — TIMEOUT (>Ns)` / `TEST_TIMEOUT tests/<file>:` verdicts, counted
 * `timed_out=`). For those files the retry decides the gate: when EVERY failing file was a hand-off or a wall-cap
 * timeout (`hostTimeoutFiles`: no assertion, open-handle hang or other verdict line names it) and the retry gate
 * passed (a conclusive `worker-gate: PASS`, exit 0, not lost) with each of them run and passing, the outcome is
 * `host_cleared` (the caller turns the FAIL into an inconclusive, unblamed gate: its cancelled siblings left the
 * selection unverified, so it is never a PASS). Anything else (skip, lost, failed again, any other failure) is
 * `fail_stands`: the conclusive FAIL is final (fail closed).
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { BATCH_POLL_MS, createBatchDispatch } from './gate-batch-dispatch.mts'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import { failingTestFilesFromGateLog, scopedFileVerdicts } from './merge-batch-main-red.mts'
import { assertNever, gateVerdict } from './merge-infra-verdict.mts'
import { gateFailFile } from './merge-train-red-lock.mts'
import type { Shard, ShardNode } from './remote-sharded-gate.mts'
import type { ShardRun } from './sharded-gate-run.mts'

/** Where a failed shard's files re-run: a pool host other than `failed`, or null (none free). */
export interface CrossHostRetry {
  host(failed: ShardNode): Promise<ShardNode | null>
}

/** Whether the cross-host retry decides a failed shard (see the header). */
export type CrossHostRetryOutcome =
  | { readonly kind: 'host_cleared'; readonly files: readonly string[]; readonly to: string }
  | { readonly kind: 'fail_stands' }

const PASS_RE = /^worker-gate: PASS \(\d+s\)\s*$/m
const FAIL_RE = /^worker-gate: FAIL \(\d+s\)\s*$/m
const tick = () => new Promise(resolveP => setTimeout(resolveP, BATCH_POLL_MS))
/** contended-timeout-retry.mts hand-off line of a timed-out file the overloaded host did not re-run. */
const OVERLOADED_HANDOFF_RE = /\bCONTENDED_RETRY_CROSS_HOST file=(\S+) /g
const readLog = (path: string) => (existsSync(path) ? readFileSync(path, 'utf8') : '')
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** run-fast-tests.sh's wall-cap kill as a FAIL verdict reason: its `<timeout>` case leads (`— <timeout> — TIMEOUT
 *  (>Ns)`), whatever case failed before the kill. Read after the verdict line's file. */
const WALL_CAP_REASON_RE = /^[^—]*— <timeout> — TIMEOUT \(>\d+s\)/
/** run-fast-tests.mjs isolated-retry summary: names the file, carries no failure cause of its own. */
const RETRY_SUMMARY_RE = /^\s*FLAKE_RETRY_FAIL: /

/**
 * Failing files of a gate `output` whose every runner verdict line (`gateFailFile`) is a wall-cap timeout: the
 * `<timeout> — TIMEOUT (>Ns)` reason or a scoped `TEST_TIMEOUT tests/<file>:` verdict (`scopedFileVerdicts`), beside
 * at most the cause-free `FLAKE_RETRY_FAIL:` summary. One assertion, `OPEN_HANDLE_HANG` or other verdict line for a
 * file disqualifies it (fail closed). Pure.
 */
function hostTimeoutFiles(output: string): ReadonlySet<string> {
  const timedOut = new Set<string>()
  const other = new Set<string>()
  for (const raw of output.split('\n')) {
    const line = raw.replace(ANSI_RE, '')
    const file = gateFailFile(line)
    if (!file || RETRY_SUMMARY_RE.test(line)) continue
    const scoped = scopedFileVerdicts(line.trim())
    const verdict = Object.hasOwn(scoped, file) ? scoped[file] : null
    const wallCap =
      (verdict?.kind === 'inconclusive' && verdict.detail.startsWith('TEST_TIMEOUT')) ||
      WALL_CAP_REASON_RE.test(line.slice(line.indexOf(file) + file.length))
    ;(wallCap ? timedOut : other).add(file)
  }
  return new Set([...timedOut].filter(f => !other.has(f)))
}

/** Re-run `failed`'s failing test files (from its gate `output`) on another host; appends the evidence section. */
export async function retryFailedShardCrossHost(
  run: Pick<ShardRun, 'req' | 'deps' | 'spawn' | 'crossHost'>,
  failed: Shard,
  output: string,
): Promise<CrossHostRetryOutcome> {
  const { req, deps } = run
  const skip = (reason: string): CrossHostRetryOutcome => {
    const line = `GATE_CROSS_HOST_RETRY_SKIPPED shard=${failed.spec}@${failed.node.name} reason=${reason}`
    deps.log(`merge-batch: ${line} for ${req.label}`)
    appendFileSync(req.logPath, `\n[sharded-gate] ${line}\n`)
    return { kind: 'fail_stands' }
  }
  const files = failingTestFilesFromGateLog(output)
  if (files.length === 0) return skip('no_failed_test_files')
  let node: ShardNode | null
  try {
    node = await run.crossHost.host(failed.node)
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
  let lost: string | null = null
  const done = handle.done.finally(() => void (exited = true))
  try {
    while (!exited) {
      if ((await dispatch.poll()).length > 0) {
        lost = dispatch.ledgers[0].lost
        handle.cancel()
      }
      await tick()
    }
  } catch (err) {
    lost = `batch dispatch failed: ${(err as Error)?.message ?? err}`
    handle.cancel()
  }
  const code = await done
  const out = readLog(shard.logPath)
  const again = new Set(failingTestFilesFromGateLog(out))
  const ran = harvestGateFileMs(out)
  const passed = files.filter(f => ran.has(f) && !again.has(f))
  const handedOff = new Set([...output.matchAll(OVERLOADED_HANDOFF_RE)].map(m => m[1]))
  const timedOut = hostTimeoutFiles(output)
  const label = `cross-host retry ${failed.spec} @ ${node.name}`
  const v = lost
    ? { kind: 'inconclusive' as const }
    : gateVerdict(code, label, c =>
        c === 0 && PASS_RE.test(out) ? 'pass' : FAIL_RE.test(out) ? 'fail' : null,
      )
  const cleared =
    v.kind === 'conclusive' &&
    v.value === 'pass' &&
    passed.length === files.length &&
    files.every(f => handedOff.has(f) || timedOut.has(f))
  const line =
    `GATE_CROSS_HOST_RETRY shard=${failed.spec} from=${failed.node.name} to=${node.name} exit=${code} ` +
    `files=${files.length} passed=${passed.length} failed_again=${files.filter(f => again.has(f)).length}` +
    ` overloaded=${files.filter(f => handedOff.has(f)).length}` +
    ` timed_out=${files.filter(f => timedOut.has(f)).length}` +
    ` decides=${cleared ? 'host_cleared' : 'fail_stands'}` +
    (lost ? ` lost=${JSON.stringify(lost)}` : '')
  deps.log(`merge-batch: ${line} for ${req.label}`)
  appendFileSync(
    req.logPath,
    `\n==== shard ${failed.spec} @ ${node.name} (exit ${code}, cross-host retry of ${failed.node.name})\n` +
      `[sharded-gate] ${line}\n${out}\n`,
  )
  return cleared ? { kind: 'host_cleared', files, to: node.name } : { kind: 'fail_stands' }
}

/** The failed shard's final result after its cross-host retry (`retried`): `host_cleared` -> inconclusive
 *  (`unavailable`, logged `[sharded-gate] INCONCLUSIVE (host_timeout)`), `fail_stands` -> the conclusive FAIL. */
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
          `${retried.files.join(',')}; all passed on ${retried.to}; siblings cancelled\n`,
      )
      return { unavailable: true }
    case 'fail_stands':
      return { unavailable: false }
    default:
      return assertNever(retried)
  }
}
