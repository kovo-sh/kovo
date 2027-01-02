/**
 * merge-batch FLAKY lane (FLAKY-TESTS rules a/b/c), one tracker per batch run:
 *
 *   note(hits)          FLAKY hits from the MAIN_RED classifier (scripts/lib/merge-batch-main-red.mts), deduped by
 *                       test + base; each gets its flaky ledger id up front. A hit is never quarantined
 *                       (tests/QUARANTINE.json `maxQuarantinedCases: 0`): its de-flake owner gets it in finish.
 *   attributeUnreachable(res)  a failed gate whose every failing test is an open-FLAKY test no member reaches
 *                       (merge-batch-flake-attribution.mts): one `FLAKY_UNREACHABLE` line + a ledger hit per test
 *                       (never quarantined; its de-flake owner gets it in finish) and the landing note; `unanswered`
 *                       (nobody computed the reach that decides) is an infrastructure fault; `keep` blames / splits.
 *   finish(landed)      after the run: ledger `flaky_fix_landed` for landed fix-flaky owner streams, then one
 *                       `flaky_test` row per hit (quarantine outcome) plus the recurring flake-ledger rows
 *                       (scripts/lib/flaky-flake-recurrence.mts) and the rule-b action per test
 *                       (scripts/lib/flaky-test-dispatch.mts: live-owner claims, recurrence rank, pool-headroom
 *                       pacing; earlier deferrals are retried every run). Dry-runs only report.
 */
import { type FlakyHit } from './merge-batch-main-red.mts'
import {
  type FlakyTestRow,
  appendFlakyRows,
  flakyStream,
  recordFlakyFixLandings,
} from './flaky-test-ledger.mts'
import type { FlakeCause } from './flake-ledger-sink.mts'
import { sweepFlakeRecurrence } from './flaky-flake-recurrence.mts'
import { readGateFileManifest } from './gate-file-manifest.mts'
import { gateTimeoutFiles } from './kovo-dispatch-unrelated-flake.mts'
import { readFileSync } from 'node:fs'
import { assertNever } from './merge-infra-verdict.mts'
import {
  attributeGateFailure,
  defaultFlakeAttributionIo,
  FLAKY_UNREACHABLE_QUARANTINE,
  formatFlakyUnreachableLine,
  type GateFlakeVerdict,
  testReachIn,
} from './merge-batch-flake-attribution.mts'
import {
  type FlakyDispatchDeps,
  type FlakyDispatchOutcome,
  handleFlakyRows,
} from './flaky-test-dispatch.mts'

interface Tracked {
  readonly hit: FlakyHit
  readonly id: string
  /** The ledger row's quarantine outcome: always a skip (quarantine is capped at zero cases). */
  readonly quarantine: string
  /** Why its failing runs failed (the ledger row's `cause`). */
  readonly cause: FlakeCause
}

/** `GateFlakeVerdict` for the settle step: an attributed gate is ledgered here, so only its landing note is left. */
type UnreachableVerdict =
  | { readonly kind: 'attributed'; readonly note: string }
  | Exclude<GateFlakeVerdict, { readonly kind: 'attributed' }>

/**
 * The failed gate's timed-out files: the runner settled the file `timeout` (`GATE_FILE_VERDICT`, its wall-cap kill) and
 * the shared all-timeout classifier found no other failure of it (nor any corrupt manifest). Pure.
 */
function timedOutInGate(log: string): ReadonlySet<string> {
  const timeouts = gateTimeoutFiles(log)
  return timeouts.size
    ? new Set(readGateFileManifest(log).timeout.filter(f => timeouts.has(f)))
    : timeouts
}

export function createFlakyTracker(opts: {
  readonly repo: string
  readonly stateDir: string
  /** Merge-train queue dir holding the run-fast-tests flake ledger (lib/kovo-state-dir.mts `resolveMergeTrainQueueDir`). */
  readonly queueDir: string
  readonly dryRun: boolean
  readonly isKernelTest: (file: string) => boolean
  readonly now: () => number
  readonly say: (line: string) => void
  readonly dispatch: FlakyDispatchDeps
}) {
  const tracked = new Map<string, Tracked>()
  const slug = (test: string) => flakyStream(test).replace(/^fix-flaky-/, '')

  function note(hits: readonly FlakyHit[]): void {
    for (const hit of hits) {
      const key = `${hit.test}\0${hit.baseSha}`
      if (tracked.has(key)) continue
      const id = `flaky-${slug(hit.test)}-${hit.baseSha.slice(0, 8)}-${opts.now()}`
      tracked.set(key, {
        hit,
        id,
        quarantine: opts.dryRun ? 'skipped:dry-run' : 'skipped:cap_zero',
        // Base reproduced it as `TEST_FAIL`, a file that ended by itself (a wall-cap kill there is no verdict at all);
        // that line names the failed cases, not whether one of them hit its own time limit.
        cause: 'unknown',
      })
      opts.say(
        `FLAKY test=${hit.test} base=${hit.baseSha.slice(0, 8)} fails=${hit.fails}/${hit.runs} id=${id}`,
      )
    }
  }

  /** FLAKY_UNREACHABLE: `attributed` (with the landing note) when every failing test of the failed gate `res` is. */
  function attributeUnreachable(res: {
    readonly group: readonly { readonly name: string; readonly sha: string }[]
    readonly baseSha: string
    readonly logPath: string
  }): UnreachableVerdict {
    let log: string
    try {
      log = res.logPath ? readFileSync(res.logPath, 'utf8') : ''
    } catch (err) {
      const reason = `gate log unreadable (${(err as Error).message})`
      opts.say(`merge-batch: FLAKY_UNREACHABLE not checked: ${reason}`)
      return { kind: 'keep', reason }
    }
    const io = defaultFlakeAttributionIo({
      ...opts,
      baseSha: res.baseSha,
      reach: testReachIn(opts.repo),
    })
    const v = attributeGateFailure(log, res.group, io)
    switch (v.kind) {
      case 'keep':
      case 'unanswered':
        return v
      case 'attributed':
        break
      default:
        return assertNever(v)
    }
    const batch = res.group.map(b => b.name)
    const timedOut = timedOutInGate(log)
    for (const { test, cases } of v.tests) {
      opts.say(formatFlakyUnreachableLine(test, batch))
      const key = `${test}\0${res.baseSha}`
      if (tracked.has(key)) continue // already a base-flaky hit of this run: its own ledger row stands
      const id = `flaky-${slug(test)}-${res.baseSha.slice(0, 8)}-${opts.now()}`
      // fails/runs 1/1: the gate's own failing run (base never reproduced it).
      const hit = { test, cases, baseSha: res.baseSha, fails: 1, runs: 1, logPath: res.logPath }
      const cause = timedOut.has(test) ? 'timeout' : 'unknown'
      tracked.set(key, { hit, id, quarantine: FLAKY_UNREACHABLE_QUARANTINE, cause })
    }
    const tests = v.tests.map(t => t.test).join(',')
    return {
      kind: 'attributed',
      note: `${v.tests.length} failing test(s) attributed away: FLAKY_UNREACHABLE ${tests}`,
    }
  }

  async function finish(landed: {
    readonly branches: readonly string[]
    readonly sha: string
  }): Promise<FlakyDispatchOutcome[]> {
    const ts = new Date(opts.now()).toISOString()
    if (opts.dryRun) return []
    if (landed.branches.length) {
      for (const test of recordFlakyFixLandings(
        opts.stateDir,
        landed.branches,
        landed.sha,
        new Date(opts.now()),
      ))
        opts.say(`FLAKY_FIX_LANDED test=${test} sha=${landed.sha.slice(0, 8)}`)
    }
    const rows: FlakyTestRow[] = [...tracked.values()].map(t => ({
      kind: 'flaky_test',
      origin: 'gate_rerun',
      id: t.id,
      test: t.hit.test,
      cases: t.hit.cases,
      baseSha: t.hit.baseSha,
      fails: t.hit.fails,
      runs: t.hit.runs,
      cause: t.cause,
      log: t.hit.logPath,
      quarantine: t.quarantine,
      ts,
    }))
    appendFlakyRows(opts.stateDir, rows)
    // Chronic retry-pass flakes (FLAKY_PASS on >= 2 base SHAs) join the same one-owner / structural path.
    const recurring = sweepFlakeRecurrence(opts.stateDir, {
      queueDir: opts.queueDir,
      now: new Date(opts.now()),
      say: opts.say,
    })
    // Always run: tests deferred for pool headroom by an earlier run are retried without a fresh row.
    return handleFlakyRows(
      { repo: opts.repo, stateDir: opts.stateDir, baseSha: landed.sha },
      [...rows, ...recurring],
      opts.dispatch,
    )
  }

  return { note, attributeUnreachable, finish }
}
