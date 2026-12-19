/**
 * merge-batch FLAKY lane (FLAKY-TESTS rules a/b/c), one tracker per batch run:
 *
 *   note(hits)          FLAKY hits from the MAIN_RED classifier (scripts/lib/merge-batch-main-red.mts), deduped by
 *                       test + base; each gets its flaky ledger id up front. A hit is never quarantined
 *                       (tests/QUARANTINE.json `maxQuarantinedCases: 0`): its de-flake owner gets it in finish.
 *   attributeUnreachable(res)  a failed gate whose every failing test is an open-FLAKY test no member reaches
 *                       (merge-batch-flake-attribution.mts): one `FLAKY_UNREACHABLE` line + a ledger hit per test
 *                       (never quarantined; its de-flake owner gets it in finish) and the landing note; null keeps
 *                       today's blame / split.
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
import { sweepFlakeRecurrence } from './flaky-flake-recurrence.mts'
import { readFileSync } from 'node:fs'
import {
  attributeGateFailure,
  defaultFlakeAttributionIo,
  FLAKY_UNREACHABLE_QUARANTINE,
  formatFlakyUnreachableLine,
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
      })
      opts.say(
        `FLAKY test=${hit.test} base=${hit.baseSha.slice(0, 8)} fails=${hit.fails}/${hit.runs} id=${id}`,
      )
    }
  }

  /** FLAKY_UNREACHABLE: the landing note when every failing test of the failed gate `res` is attributed away. */
  function attributeUnreachable(res: {
    readonly group: readonly { readonly name: string; readonly sha: string }[]
    readonly baseSha: string
    readonly logPath: string
  }): string | null {
    let log: string
    try {
      log = res.logPath ? readFileSync(res.logPath, 'utf8') : ''
    } catch (err) {
      opts.say(
        `merge-batch: FLAKY_UNREACHABLE not checked: gate log unreadable (${(err as Error).message})`,
      )
      return null
    }
    const io = defaultFlakeAttributionIo({
      ...opts,
      baseSha: res.baseSha,
      reach: testReachIn(opts.repo),
    })
    const v = attributeGateFailure(log, res.group, io)
    if (v.kind === 'keep') return null
    const batch = res.group.map(b => b.name)
    for (const { test, cases } of v.tests) {
      opts.say(formatFlakyUnreachableLine(test, batch))
      const key = `${test}\0${res.baseSha}`
      if (tracked.has(key)) continue // already a base-flaky hit of this run: its own ledger row stands
      const id = `flaky-${slug(test)}-${res.baseSha.slice(0, 8)}-${opts.now()}`
      // fails/runs 1/1: the gate's own failing run (base never reproduced it).
      const hit = { test, cases, baseSha: res.baseSha, fails: 1, runs: 1, logPath: res.logPath }
      tracked.set(key, { hit, id, quarantine: FLAKY_UNREACHABLE_QUARANTINE })
    }
    return `${v.tests.length} failing test(s) attributed away: FLAKY_UNREACHABLE ${v.tests.map(t => t.test).join(',')}`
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
