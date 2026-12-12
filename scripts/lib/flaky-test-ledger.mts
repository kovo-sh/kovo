/**
 * Flaky-test ledger (FLAKY-TESTS rules a/b/c): `<state>/flaky-tests.jsonl`, append-only JSONL.
 *
 *   flaky_test            one flaky observation, `origin`:
 *                           gate_rerun    merge-batch classified a gate-failing file FLAKY on base (fails/runs < red
 *                                         threshold): test, failing cases, base sha, fails/runs, gate log, quarantine.
 *                           flake_ledger  a recurring FLAKY_PASS file of `<state>/flake-ledger.jsonl` (failed under
 *                                         gate concurrency, passed its isolated retry) on >= 2 distinct base SHAs;
 *                                         one row per SHA (flaky-flake-recurrence.mts). The gate passed: no quarantine.
 *   flaky_dispatched      the ONE fix worker owning the test (stream `fix-flaky-<slug>`, P1 lane).
 *   flaky_dispatch_error  a dispatch attempt failed (the next flaky row retries; never silent).
 *   flaky_deferred        an unowned test waits for pool headroom (pool-scheduler wait reason); every later
 *                         merge-batch run retries it in recurrence rank order until a dispatch starts.
 *   flaky_fix_landed      the owner stream's branch landed through merge-batch.
 *   flaky_structural      the test went FLAKY again after its fix landed: a structural ticket line was written to
 *                         `<state>/merge-logs/flaky-structural-tickets.log` (AGENTS.md rule 6), never a 2nd worker.
 *
 * `merge-queue-daemon.mjs --status` renders collectFlakyStatus() / flakyStatusLines().
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

export const FLAKY_LEDGER_FILE = 'flaky-tests.jsonl'
export const flakyLedgerPath = (stateDir: string): string => join(stateDir, FLAKY_LEDGER_FILE)
export const flakyStructuralLogPath = (stateDir: string): string =>
  join(stateDir, 'merge-logs', 'flaky-structural-tickets.log')

export type FlakyOrigin = 'gate_rerun' | 'flake_ledger'
export interface FlakyTestRow {
  readonly kind: 'flaky_test'
  readonly origin: FlakyOrigin
  readonly id: string
  readonly test: string
  readonly cases: readonly string[]
  readonly baseSha: string
  readonly fails: number
  readonly runs: number
  readonly log: string
  /** Auto-quarantine outcome: `quarantined` (rides the next landing) or why not. */
  readonly quarantine: string
  readonly ts: string
}
export type FlakyRow =
  | FlakyTestRow
  | {
      readonly kind: 'flaky_dispatched'
      readonly test: string
      readonly stream: string
      readonly pid: number
      readonly log: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_dispatch_error'
      readonly test: string
      readonly stream: string
      readonly reason: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_deferred'
      readonly test: string
      readonly stream: string
      readonly reason: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_fix_landed'
      readonly test: string
      readonly stream: string
      readonly sha: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_structural'
      readonly test: string
      readonly fixedBy: string
      readonly flakyId: string
      readonly ts: string
    }

const KINDS = new Set([
  'flaky_test',
  'flaky_dispatched',
  'flaky_dispatch_error',
  'flaky_deferred',
  'flaky_fix_landed',
  'flaky_structural',
])

export function appendFlakyRows(stateDir: string, rows: readonly FlakyRow[]): void {
  if (!rows.length) return
  const file = flakyLedgerPath(stateDir)
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
}

/** Rows in append order. A malformed line throws (fail closed: dedupe never runs on a corrupt ledger). */
export function readFlakyRows(stateDir: string): FlakyRow[] {
  const file = flakyLedgerPath(stateDir)
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter(l => l.trim())
    .map((l, i) => {
      const row = JSON.parse(l) as FlakyRow
      if (!row || !KINDS.has(row.kind) || typeof row.test !== 'string')
        throw new Error(`${file}:${i + 1}: not a flaky ledger row`)
      if (row.kind !== 'flaky_test') return row
      // Rows written before `origin` existed all came from the gate re-run classifier (its only producer then).
      const origin = (row as { origin?: unknown }).origin ?? 'gate_rerun'
      if (origin !== 'gate_rerun' && origin !== 'flake_ledger')
        throw new Error(`${file}:${i + 1}: unknown flaky_test origin ${JSON.stringify(origin)}`)
      return { ...row, origin }
    })
}

/** Per-test fold: occurrences, current owner, landed fix and structural escalation. */
export interface FlakyTestState {
  readonly test: string
  readonly occurrences: number
  readonly last: FlakyTestRow | null
  readonly owner: { readonly stream: string; readonly pid: number; readonly ts: string } | null
  readonly lastDispatchError: string
  /** Waiting for pool headroom since the latest dispatch / landed fix (null = not deferred). */
  readonly deferred: { readonly reason: string; readonly ts: string } | null
  readonly fixLanded: { readonly stream: string; readonly sha: string; readonly ts: string } | null
  /** flaky_test rows after the latest landed fix. */
  readonly repeatsAfterFix: number
  readonly structural: { readonly fixedBy: string; readonly ts: string } | null
}

export function foldFlakyLedger(rows: readonly FlakyRow[]): Map<string, FlakyTestState> {
  const out = new Map<string, FlakyTestState>()
  for (const r of rows) {
    const s: FlakyTestState = out.get(r.test) ?? {
      test: r.test,
      occurrences: 0,
      last: null,
      owner: null,
      lastDispatchError: '',
      deferred: null,
      fixLanded: null,
      repeatsAfterFix: 0,
      structural: null,
    }
    switch (r.kind) {
      case 'flaky_test':
        out.set(r.test, {
          ...s,
          occurrences: s.occurrences + 1,
          last: r,
          repeatsAfterFix: s.fixLanded ? s.repeatsAfterFix + 1 : 0,
        })
        break
      case 'flaky_dispatched':
        out.set(r.test, {
          ...s,
          owner: { stream: r.stream, pid: r.pid, ts: r.ts },
          lastDispatchError: '',
          deferred: null,
        })
        break
      case 'flaky_dispatch_error':
        out.set(r.test, { ...s, lastDispatchError: r.reason })
        break
      case 'flaky_deferred':
        out.set(r.test, { ...s, deferred: { reason: r.reason, ts: r.ts } })
        break
      case 'flaky_fix_landed':
        out.set(r.test, {
          ...s,
          fixLanded: { stream: r.stream, sha: r.sha, ts: r.ts },
          deferred: null,
          repeatsAfterFix: 0,
          structural: null,
        })
        break
      case 'flaky_structural':
        out.set(r.test, { ...s, structural: { fixedBy: r.fixedBy, ts: r.ts } })
        break
      default:
        assertNever(r)
    }
  }
  return out
}

function assertNever(x: never): never {
  throw new Error(`unhandled flaky ledger row: ${JSON.stringify(x)}`)
}

/** The fix-worker stream owning a flaky test file. Pure. */
export function flakyStream(test: string): string {
  const slug = test
    .replace(/^tests\//, '')
    .replace(/\.test\.[cm]?[jt]sx?$/, '')
    .replace(/[^A-Za-z0-9]+/g, '-')
  return `fix-flaky-${slug.replace(/^-+|-+$/g, '').toLowerCase()}`
}

/**
 * Ledger `flaky_fix_landed` for every landed branch that is an open flaky owner's `agents/<stream>` (or `<stream>`).
 * Returns the tests whose fix landed.
 */
export function recordFlakyFixLandings(
  stateDir: string,
  landed: readonly string[],
  sha: string,
  now = new Date(),
): string[] {
  const names = new Set(landed.map(b => b.replace(/^agents\//, '')))
  const rows: FlakyRow[] = []
  for (const s of foldFlakyLedger(readFlakyRows(stateDir)).values()) {
    if (!s.owner || !names.has(s.owner.stream)) continue
    if (s.fixLanded && s.fixLanded.ts >= s.owner.ts) continue // this owner's landing is already recorded
    rows.push({
      kind: 'flaky_fix_landed',
      test: s.test,
      stream: s.owner.stream,
      sha,
      ts: now.toISOString(),
    })
  }
  appendFlakyRows(stateDir, rows)
  return rows.map(r => r.test)
}

export interface FlakyStatus {
  readonly test: string
  readonly occurrences: number
  readonly lastAt: string
  readonly lastBase: string
  readonly lastTally: string
  readonly quarantine: string
  readonly owner: string
  readonly fixLanded: string
  readonly structural: boolean
  readonly lastDispatchError: string
  readonly deferred: string
}

export function collectFlakyStatus(stateDir: string): FlakyStatus[] {
  return [...foldFlakyLedger(readFlakyRows(stateDir)).values()]
    .filter(s => s.last)
    .map(s => ({
      test: s.test,
      occurrences: s.occurrences,
      lastAt: s.last?.ts ?? '',
      lastBase: (s.last?.baseSha ?? '').slice(0, 8),
      lastTally: `${s.last?.fails}/${s.last?.runs}`,
      quarantine: s.last?.quarantine ?? '',
      owner: s.owner?.stream ?? '',
      fixLanded: s.fixLanded?.sha.slice(0, 8) ?? '',
      structural: s.structural !== null,
      lastDispatchError: s.lastDispatchError,
      deferred: s.deferred?.reason ?? '',
    }))
    .sort((a, b) => b.lastAt.localeCompare(a.lastAt))
}

export function flakyStatusLines(rows: readonly FlakyStatus[]): string[] {
  if (!rows.length) return ['  flaky_tests:         -']
  return [
    `  flaky_tests:         ${rows.length}`,
    ...rows.map(
      r =>
        `    ${r.test} x${r.occurrences} last=${r.lastAt} base=${r.lastBase} fails=${r.lastTally} ` +
        `quarantine=${r.quarantine || '-'} owner=${r.owner || '-'}${r.fixLanded ? ` fix_landed=${r.fixLanded}` : ''}` +
        `${r.structural ? ' STRUCTURAL' : ''}${r.lastDispatchError ? ` dispatch_error=${r.lastDispatchError}` : ''}` +
        `${r.deferred ? ` deferred=${r.deferred}` : ''}`,
    ),
  ]
}
