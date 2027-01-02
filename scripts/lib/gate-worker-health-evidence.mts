/**
 * Gate worker health evidence (TRAIN-RELIABILITY f; the ledger, circuit breaker and placement filter live in the
 * dependency-light lib/gate-worker-health.mts that pool-scheduler imports). One merge-batch run = one evidence window:
 * every gate it ran is split into per-host runs from its log (`==== shard <spec> @ <node>` sections of a sharded gate,
 * else the `GATE_PLACEMENT node=` header) with the files that failed (lib/merge-batch-main-red.mts
 * `failingTestFilesFromGateLog`: `FAIL`, `FLAKE_RETRY_FAIL:` = failed again in isolation on that host, scoped-runner
 * verdicts) and the files it ran (`GATE_FILE_MS`). Each MAIN_RED / FLAKY base re-run adds the host it ran on
 * (lib/merge-batch-remote-rerun.mts `observe`). Every run carries the commit it tested (gate tip, or the re-run's
 * base). A file that failed on host X is
 *   - `real` when it also failed on another host in the batch, on any commit (a failure elsewhere, e.g. on the base,
 *     only ever withholds host-specific blame: branch- or base-caused);
 *   - `hostSpecific` evidence for X when it failed only on X and passed on another host that tested the SAME commit
 *     (another shard / retry of that tip: a failed shard's files re-run on another host as their own
 *     `==== shard <spec> @ <node> (exit N, cross-host retry of <X>)` section, lib/sharded-gate-cross-host-retry.mts).
 *     A pass on another tree (the base re-run, a bisect half or solo gate without
 *     the culprit) says nothing about X: the failing tree differs;
 *   - neither otherwise.
 * A tests-only machine's share of a gate (tests-only-gate.mts) is no run here: a file that fails there and passes on a pool
 * node is expected, so the gate log holds none of its output and gives it no section.
 * A file that only timed out on a host is no machine fault: `flush()` leaves it out of that host's `hostSpecific` files
 * (`timedOutFiles`, the runner's typed cause) and appends one `gate_run` row per per-host gate run that has any left.
 */
import { existsSync, readFileSync } from 'node:fs'
import { namesFailCauses, timeoutCausedFiles } from './flake-ledger-sink.mts'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import {
  type GateNodeLike,
  type HealthRow,
  appendHealthRows,
  matchesNode,
} from './gate-worker-health.mts'
import { manifestTimeouts } from './kovo-dispatch-unrelated-flake.mts'
import { type BaseRerun, failingTestFilesFromGateLog } from './merge-batch-main-red.mts'

type Say = (line: string) => void

/** One host's share of one gate (or one base re-run): the commit it tested, the files it ran (null: unknown) and the
 *  files that failed. */
export interface HostRun {
  readonly node: string
  readonly sha: string
  readonly ran: readonly string[] | null
  readonly failed: readonly string[]
  /** The files whose typed cause in the gate log is a time limit. */
  readonly timedOut: ReadonlySet<string>
  /** A merge gate vs a base re-run (evidence only). */
  readonly gate: boolean
}

const SHARD_HEAD_RE = /^==== shard \S+ @ (\S+) \(exit /m
const PLACEMENT_RE = /^GATE_PLACEMENT node=(\S+)/m

/** The files `text` types as timed out: its `GATE_FILE_FAIL_CAUSE` lines, which cover every run of a file, else (a log
 *  that names no cause) the last `GATE_FILE_VERDICT` of each file; none when that manifest is corrupt. */
const timedOutFiles = (text: string): ReadonlySet<string> =>
  namesFailCauses(text)
    ? timeoutCausedFiles(text)
    : new Set(manifestTimeouts(text.split('\n')) ?? [])

const runOf = (node: string, sha: string, text: string): HostRun => {
  const ms = harvestGateFileMs(text)
  return {
    node,
    sha,
    ran: ms.size ? [...ms.keys()] : null,
    failed: failingTestFilesFromGateLog(text),
    timedOut: timedOutFiles(text),
    gate: true,
  }
}

/**
 * Per-host runs of one gate log. The newest `GATE_PLACEMENT node=` header names the host (`fallbackNode` without
 * one); a sharded gate (`node=sharded:<a>+<b>`) yields one run per `==== shard <spec> @ <node>` section. A sharded
 * gate that never ran a shard (plan invalid) names no host: no runs. `sha`: the commit the gate tested.
 */
export function gateLogHostRuns(text: string, fallbackNode: string, sha: string): HostRun[] {
  const node = PLACEMENT_RE.exec(text)?.[1] ?? fallbackNode
  const parts = String(text || '').split(/^(?===== shard \S+ @ \S+ \(exit )/m)
  const shards = parts.filter(p => SHARD_HEAD_RE.test(p))
  if (node.startsWith('sharded') || (!PLACEMENT_RE.test(text) && shards.length))
    return shards.map(p => runOf(SHARD_HEAD_RE.exec(p)?.[1] ?? '', sha, p)).filter(r => r.node)
  return node ? [runOf(node, sha, text)] : []
}

/** Per gate run of one batch, in order: its host-specific and real (multi-host) failing files, timeouts included. Pure. */
export function classifyBatchEvidence(
  runs: readonly HostRun[],
): Array<{ node: string; hostSpecific: string[]; real: string[] }> {
  return runs
    .filter(r => r.gate)
    .map(r => {
      const others = runs.filter(o => o.node !== r.node)
      const real = r.failed.filter(f => others.some(o => o.failed.includes(f)))
      const hostSpecific = r.failed.filter(
        f =>
          !real.includes(f) &&
          others.some(o => o.sha === r.sha && !!o.ran?.includes(f) && !o.failed.includes(f)),
      )
      return { node: r.node, hostSpecific, real }
    })
}

/**
 * One merge-batch run's evidence: `gate()` per gate result, `rerun()` per base re-run (lib/merge-batch-remote-rerun.mts
 * `observe`), `flush()` once at the end -> classified rows appended.
 */
export function createGateHealthRecorder(opts: {
  readonly stateDir: string
  readonly dryRun: boolean
  readonly now: () => number
  readonly say: Say
  /** Pool nodes (name <-> ssh host aliases: base re-runs report the ssh host, gate logs the node name). */
  readonly nodes: () => readonly GateNodeLike[]
}) {
  const runs: HostRun[] = []
  return {
    /** One gate result (`sha`: the tip it gated); a cache hit, an unavailable gate (no verdict) or a missing log is not
     *  a gate run. */
    gate(g: {
      readonly host: string
      readonly sha: string
      readonly logPath: string
      readonly unavailable: boolean
    }): void {
      if (g.unavailable || !g.logPath || g.host === 'cache' || !existsSync(g.logPath)) return
      runs.push(...gateLogHostRuns(readFileSync(g.logPath, 'utf8'), g.host, g.sha))
    },
    /** One base re-run (`sha`: the base it re-ran). */
    rerun(o: {
      readonly host: string
      readonly sha: string
      readonly files: readonly string[]
      readonly verdict: BaseRerun
    }): void {
      if (o.verdict.kind !== 'conclusive') return
      const reproduced = o.verdict.value
      runs.push({
        node: o.host,
        sha: o.sha,
        ran: o.files,
        failed: o.files.filter(f => Object.hasOwn(reproduced, f)),
        timedOut: new Set(),
        gate: false,
      })
    },
    flush(): void {
      const gates = runs.filter(r => r.gate)
      if (opts.dryRun || !gates.length) return
      let nodes: readonly GateNodeLike[] = []
      try {
        nodes = opts.nodes()
      } catch (err) {
        opts.say(
          `GATE_WORKER_HEALTH: pool config unreadable (${(err as Error).message}); hosts kept as logged`,
        )
      }
      const canon = (id: string) => nodes.find(n => matchesNode(n, id))?.name ?? id
      const at = new Date(opts.now()).toISOString()
      const evidence = classifyBatchEvidence(runs.map(r => ({ ...r, node: canon(r.node) })))
        .map((e, i) => ({
          ...e,
          hostSpecific: e.hostSpecific.filter(f => !gates[i].timedOut.has(f)),
        }))
        .filter(e => e.hostSpecific.length)
      const rows: HealthRow[] = evidence.map(e => ({ kind: 'gate_run', at, ...e }))
      for (const e of evidence)
        opts.say(
          `GATE_HOST_SPECIFIC node=${e.node} files=${e.hostSpecific.join(',')} (passed on another host)`,
        )
      appendHealthRows(opts.stateDir, rows, opts.say, Date.parse(at))
      runs.length = 0
    },
  }
}
