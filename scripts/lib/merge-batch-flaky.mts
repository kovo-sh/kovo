/**
 * merge-batch FLAKY lane (FLAKY-TESTS rules a/b/c), one tracker per batch run:
 *
 *   note(hits)          FLAKY hits from the MAIN_RED classifier (scripts/lib/merge-batch-main-red.mts), deduped by
 *                       test + base; each gets its flaky ledger id up front (the quarantine entry's ledgerRef).
 *   quarantineOnto(tip) before a landing: commit every still-pending hit's auto-quarantine entries on top of the
 *                       landing tip (scripts/lib/flaky-auto-quarantine.mts); merge-batch lands the returned commit.
 *   confirmLanded(tip)  the landing of `tip` was published: its entries are quarantined at that sha. A landing that
 *                       never publishes leaves its hits pending for the next landing of this run.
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
  type AutoQuarantineHit,
  commitAutoQuarantine,
  planAutoQuarantine,
  readQuarantineAt,
} from './flaky-auto-quarantine.mts'
import {
  type FlakyTestRow,
  FLAKY_LEDGER_FILE,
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
  /** `pending` until a landing carries (or skips) its entries. */
  quarantine: string
}

export function createFlakyTracker(opts: {
  readonly repo: string
  readonly stateDir: string
  /** Merge-train queue dir holding the run-fast-tests flake ledger (lib/kovo-state-dir.mts `resolveMergeTrainQueueDir`). */
  readonly queueDir: string
  readonly dryRun: boolean
  readonly identityEnv: NodeJS.ProcessEnv
  readonly isKernelTest: (file: string) => boolean
  readonly now: () => number
  readonly say: (line: string) => void
  readonly dispatch: FlakyDispatchDeps
}) {
  const tracked = new Map<string, Tracked>()
  const inFlight = new Map<string, Tracked[]>() // quarantine commit -> hits it carries
  const slug = (test: string) => flakyStream(test).replace(/^fix-flaky-/, '')

  function note(hits: readonly FlakyHit[]): void {
    for (const hit of hits) {
      const key = `${hit.test}\0${hit.baseSha}`
      if (tracked.has(key)) continue
      const id = `flaky-${slug(hit.test)}-${hit.baseSha.slice(0, 8)}-${opts.now()}`
      tracked.set(key, { hit, id, quarantine: opts.dryRun ? 'skipped:dry-run' : 'pending' })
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
      if (tracked.has(key)) continue // already a base-flaky hit of this run: its own quarantine path stands
      const id = `flaky-${slug(test)}-${res.baseSha.slice(0, 8)}-${opts.now()}`
      // fails/runs 1/1: the gate's own failing run (base never reproduced it); never auto-quarantined.
      const hit = { test, cases, baseSha: res.baseSha, fails: 1, runs: 1, logPath: res.logPath }
      tracked.set(key, { hit, id, quarantine: FLAKY_UNREACHABLE_QUARANTINE })
    }
    return `${v.tests.length} failing test(s) attributed away: FLAKY_UNREACHABLE ${v.tests.map(t => t.test).join(',')}`
  }

  function quarantineOnto(tip: string): string {
    const pending = [...tracked.values()].filter(t => t.quarantine === 'pending')
    if (!pending.length) return tip
    const hits: AutoQuarantineHit[] = pending.map(t => ({
      ...t.hit,
      ownerStream: flakyStream(t.hit.test),
      ledgerRef: `${FLAKY_LEDGER_FILE}#${t.id}`,
    }))
    const plan = planAutoQuarantine(readQuarantineAt(opts.repo, tip), hits, {
      nowMs: opts.now(),
      isKernelTest: opts.isKernelTest,
    })
    for (const s of plan.skipped)
      for (const t of pending) if (t.hit.test === s.test) t.quarantine = `skipped:${s.reason}`
    const carried = pending.filter(t => t.quarantine === 'pending')
    if (!plan.added.length) return tip
    const names = [...new Set(plan.added.map(e => e.file))].join(',')
    const next = commitAutoQuarantine(
      opts.repo,
      tip,
      plan.doc,
      `test: auto-quarantine FLAKY ${names} (24h)\n\nmerge-batch FLAKY-TESTS rule c; ledger ${carried.map(t => t.id).join(', ')}`,
      opts.identityEnv,
    )
    inFlight.set(next, carried)
    opts.say(
      `merge-batch: auto-quarantine ${plan.added.length} case(s) of ${names} rides landing ${next.slice(0, 8)}`,
    )
    return next
  }

  function confirmLanded(tip: string): void {
    for (const t of inFlight.get(tip) ?? []) t.quarantine = `quarantined@${tip.slice(0, 12)}`
    inFlight.delete(tip)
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
      quarantine: t.quarantine === 'pending' ? 'not-landed' : t.quarantine,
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

  return { note, attributeUnreachable, quarantineOnto, confirmLanded, finish }
}
