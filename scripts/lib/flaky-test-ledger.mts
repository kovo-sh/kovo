/**
 * Flaky-test ledger (FLAKY-TESTS rules a/b/c): `<state>/flaky-tests.jsonl`, append-only JSONL.
 *
 *   flaky_test            one flaky observation, `origin`:
 *                           gate_rerun    merge-batch classified a gate-failing file FLAKY on base (fails/runs < red
 *                                         threshold): test, failing cases, base sha, fails/runs, gate log, quarantine.
 *                           flake_ledger  a recurring FLAKY_PASS file of `<state>/flake-ledger.jsonl` (failed under
 *                                         gate concurrency, passed its isolated retry) on >= 2 distinct base SHAs;
 *                                         one row per SHA (flaky-flake-recurrence.mts). The gate passed: no quarantine.
 *                         `cause` (flake-ledger-sink.mts `FlakeCause`): `timeout` when every failing run ended at a time
 *                         limit, `failure` when one failed an assertion or crashed, else `unknown`. Rows from before the
 *                         field say nothing either way: thousands of them would start a worker for
 *                         every slow test. While every row with a cause since the latest landed fix is `timeout` the test is
 *                         `load_only`: a busy host, no fix worker (flaky-test-dispatch.mts).
 *   flaky_spawned         a fix dispatcher was spawned detached (pid, dispatch log, byte offset where this attempt's
 *                         lines start): it owns the test from the spawn on, its start still unverified. Never awaited
 *                         under the merge lock; the next sweep reads the attempt's start marker (flaky-test-dispatch.mts
 *                         `settleFlakyStarts`) and ledgers `flaky_dispatched` or `flaky_dispatch_error`.
 *   flaky_dispatched      the ONE fix worker owning the test (stream `fix-flaky-<slug>`, P1 lane), start verified.
 *   flaky_dispatch_error  a dispatch attempt failed (the next flaky row retries; never silent). After a
 *                         `flaky_spawned` it settles that attempt: the owner reverts to the one before it.
 *   flaky_deferred        an unowned test waits for pool headroom (pool-scheduler wait reason); every later
 *                         merge-batch run retries it in recurrence rank order until a dispatch starts.
 *   flaky_fix_landed      the owner stream's branch landed through merge-batch.
 *   flaky_structural      the test went FLAKY again after its fix landed: a structural ticket line was written to
 *                         `<state>/merge-logs/flaky-structural-tickets.log` (AGENTS.md rule 6), never a 2nd worker.
 *   flaky_dispatch_failed the quarantine sweep found the dispatched owner `pid` dead with no landed fix (reason = its
 *                         dispatcher's last DONE / *FAILED line, log = its dispatch log); once per owner.
 *   flaky_redispatch      one quarantine-sweep re-dispatch attempt for the auto-quarantine generation `expiresAt`.
 *   flaky_escalated       the sweep filed post-merge P0 `p0Id` for that generation (flaky-quarantine-sweep.mts).
 *   flaky_quarantined     scripts/auto-quarantine-tooling-tests.mts quarantined these `cases` (AUTO-QUARANTINE: b, first
 *                         strike); a later qualification of the same case is its second strike.
 *   flaky_hatcheted       the second strike cut these `cases` with scripts/test-hatchet.mts (SYSTEMATIC-HATCHET: c): never
 *                         processed again, and the test's pending de-flake intent (`deferred`) is cleared.
 *
 * `merge-queue-daemon.mjs --status` renders collectFlakyStatus() / flakyStatusLines().
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { type BootIdentity, parseBootIdentity } from './boot-safe-lock.mts'
import { type FlakeCause, readFlakeCause } from './flake-ledger-sink.mts'
import { compactStreamSlug } from './merge-train-stream-key.mts'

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
  /** Why the failing runs failed; null: a row from before the field. */
  readonly cause: FlakeCause | null
  readonly log: string
  /** Auto-quarantine outcome: `quarantined` (rides the next landing) or why not. */
  readonly quarantine: string
  readonly ts: string
}
/** A detached dispatch attempt awaiting start verification; `logOffset` = its first byte in `log`. */
export interface FlakySpawnedRow {
  readonly kind: 'flaky_spawned'
  readonly test: string
  readonly stream: string
  readonly pid: number
  /** `pid`'s boot-safe identity (null: a legacy row, judged by the PID probe alone). */
  readonly owner: BootIdentity | null
  readonly log: string
  readonly logOffset: number
  readonly ts: string
}
export type FlakyRow =
  | FlakyTestRow
  | FlakySpawnedRow
  | {
      readonly kind: 'flaky_dispatched'
      readonly test: string
      readonly stream: string
      readonly pid: number
      readonly owner: BootIdentity | null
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
  | {
      readonly kind: 'flaky_dispatch_failed'
      readonly test: string
      readonly stream: string
      readonly pid: number
      readonly reason: string
      readonly log: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_redispatch'
      readonly test: string
      readonly stream: string
      readonly expiresAt: string
      readonly attempt: number
      readonly outcome: 'dispatch' | 'error'
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_escalated'
      readonly test: string
      readonly expiresAt: string
      readonly p0Id: string
      readonly reason: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_quarantined'
      readonly test: string
      readonly cases: readonly string[]
      readonly expiresAt: string
      readonly ts: string
    }
  | {
      readonly kind: 'flaky_hatcheted'
      readonly test: string
      readonly cases: readonly string[]
      readonly policy: typeof SYSTEMATIC_HATCHET_POLICY
      readonly ts: string
    }

export const SYSTEMATIC_HATCHET_POLICY = 'SYSTEMATIC-HATCHET: c'

const KINDS = new Set([
  'flaky_test',
  'flaky_spawned',
  'flaky_dispatched',
  'flaky_dispatch_error',
  'flaky_deferred',
  'flaky_fix_landed',
  'flaky_structural',
  'flaky_dispatch_failed',
  'flaky_redispatch',
  'flaky_escalated',
  'flaky_quarantined',
  'flaky_hatcheted',
])

/**
 * Ends the line of a row whose write was cut short (ENOSPC, process death). It goes on the fragment's own line, before
 * the newline, so a cut inside the marker leaves an unterminated line again. JSON rows end with `}`, never with this.
 */
const TORN_ROW_MARK = '#torn-row'

const parses = (line: string): boolean => {
  try {
    JSON.parse(line)
    return true
  } catch {
    return false
  }
}

/** What must precede the next append so that it starts on its own line ('' for a cleanly terminated ledger). */
function tailTerminator(file: string): string {
  if (!existsSync(file)) return ''
  const text = readFileSync(file, 'utf8')
  const tail = text.slice(text.lastIndexOf('\n') + 1)
  if (tail === '') return ''
  if (parses(tail)) return '\n' // only the newline was lost: the row is whole
  process.stderr.write(`FLAKY_LEDGER_TORN_ROW file=${file} fragment=${JSON.stringify(tail)}\n`)
  return `${TORN_ROW_MARK}\n`
}

export function appendFlakyRows(stateDir: string, rows: readonly FlakyRow[]): void {
  if (!rows.length) return
  const file = flakyLedgerPath(stateDir)
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, tailTerminator(file) + rows.map(r => `${JSON.stringify(r)}\n`).join(''))
}

/**
 * Rows in append order. A row cut short mid-write is skipped: the unterminated last line, or one a later append marked
 * `TORN_ROW_MARK` (and reported). Any other malformed line throws (fail closed: dedupe never runs on a corrupt ledger).
 */
export function readFlakyRows(stateDir: string): FlakyRow[] {
  const file = flakyLedgerPath(stateDir)
  if (!existsSync(file)) return []
  const lines = readFileSync(file, 'utf8').split('\n')
  const tail = lines.at(-1) ?? ''
  if (tail.trim() && !parses(tail)) lines.pop()
  return lines
    .filter(l => l.trim() && !l.endsWith(TORN_ROW_MARK))
    .map((l, i) => {
      const row = JSON.parse(l) as FlakyRow
      if (!row || !KINDS.has(row.kind) || typeof row.test !== 'string')
        throw new Error(`${file}:${i + 1}: not a flaky ledger row`)
      // Owner identity at the parse boundary: rows written before it (or malformed) carry null (PID probe only).
      if (row.kind === 'flaky_spawned' || row.kind === 'flaky_dispatched')
        return { ...row, owner: parseBootIdentity(row.owner) }
      if (row.kind !== 'flaky_test') return row
      // Rows written before `origin` existed all came from the gate re-run classifier (its only producer then).
      const origin = (row as { origin?: unknown }).origin ?? 'gate_rerun'
      if (origin !== 'gate_rerun' && origin !== 'flake_ledger')
        throw new Error(`${file}:${i + 1}: unknown flaky_test origin ${JSON.stringify(origin)}`)
      return { ...row, origin, cause: row.cause === undefined ? null : readFlakeCause(row.cause) }
    })
}

type FlakyOwner = {
  readonly stream: string
  readonly pid: number
  readonly owner: BootIdentity | null
  readonly ts: string
}

/** Per-test fold: occurrences, current owner, landed fix and structural escalation. */
export interface FlakyTestState {
  readonly test: string
  readonly occurrences: number
  readonly last: FlakyTestRow | null
  readonly owner: FlakyOwner | null
  /** The owner's spawn whose start marker no sweep has read yet; `prior` owns again if that start fails. */
  readonly startPending: (FlakySpawnedRow & { readonly prior: FlakyOwner | null }) | null
  readonly lastDispatchError: string
  /** Waiting for pool headroom since the latest dispatch / landed fix (null = not deferred). */
  readonly deferred: { readonly reason: string; readonly ts: string } | null
  readonly fixLanded: { readonly stream: string; readonly sha: string; readonly ts: string } | null
  /** flaky_test rows after the latest landed fix. */
  readonly repeatsAfterFix: number
  /** flaky_test rows with a cause after the latest landed fix (all when none landed), and how many are `timeout`. */
  readonly sinceFix: { readonly rows: number; readonly timeouts: number }
  readonly structural: { readonly fixedBy: string; readonly ts: string } | null
  /** Latest dead owner the quarantine sweep recorded since the latest landed fix. */
  readonly dispatchFailed: {
    readonly pid: number
    readonly reason: string
    readonly log: string
  } | null
  /** Latest P0 the quarantine sweep filed since the latest landed fix. */
  readonly escalated: { readonly p0Id: string; readonly expiresAt: string } | null
}

export function foldFlakyLedger(rows: readonly FlakyRow[]): Map<string, FlakyTestState> {
  const out = new Map<string, FlakyTestState>()
  for (const r of rows) {
    const s: FlakyTestState = out.get(r.test) ?? {
      test: r.test,
      occurrences: 0,
      last: null,
      owner: null,
      startPending: null,
      lastDispatchError: '',
      deferred: null,
      fixLanded: null,
      repeatsAfterFix: 0,
      sinceFix: { rows: 0, timeouts: 0 },
      structural: null,
      dispatchFailed: null,
      escalated: null,
    }
    switch (r.kind) {
      case 'flaky_test':
        out.set(r.test, {
          ...s,
          occurrences: s.occurrences + 1,
          last: r,
          repeatsAfterFix: s.fixLanded ? s.repeatsAfterFix + 1 : 0,
          sinceFix: {
            rows: s.sinceFix.rows + (r.cause === null ? 0 : 1),
            timeouts: s.sinceFix.timeouts + (r.cause === 'timeout' ? 1 : 0),
          },
        })
        break
      case 'flaky_spawned':
        out.set(r.test, {
          ...s,
          owner: { stream: r.stream, pid: r.pid, owner: r.owner, ts: r.ts },
          startPending: { ...r, prior: s.owner },
          lastDispatchError: '',
          deferred: null,
        })
        break
      case 'flaky_dispatched':
        out.set(r.test, {
          ...s,
          owner: { stream: r.stream, pid: r.pid, owner: r.owner, ts: r.ts },
          startPending: null,
          lastDispatchError: '',
          deferred: null,
        })
        break
      case 'flaky_dispatch_error':
        out.set(r.test, {
          ...s,
          lastDispatchError: r.reason,
          ...(s.startPending ? { owner: s.startPending.prior, startPending: null } : {}),
        })
        break
      case 'flaky_deferred':
        out.set(r.test, { ...s, deferred: { reason: r.reason, ts: r.ts } })
        break
      case 'flaky_fix_landed':
        out.set(r.test, {
          ...s,
          fixLanded: { stream: r.stream, sha: r.sha, ts: r.ts },
          startPending: null,
          deferred: null,
          repeatsAfterFix: 0,
          sinceFix: { rows: 0, timeouts: 0 },
          structural: null,
          dispatchFailed: null,
          escalated: null,
        })
        break
      case 'flaky_structural':
        out.set(r.test, { ...s, structural: { fixedBy: r.fixedBy, ts: r.ts } })
        break
      case 'flaky_dispatch_failed':
        out.set(r.test, { ...s, dispatchFailed: { pid: r.pid, reason: r.reason, log: r.log } })
        break
      case 'flaky_redispatch':
        out.set(r.test, s)
        break
      case 'flaky_escalated':
        out.set(r.test, { ...s, escalated: { p0Id: r.p0Id, expiresAt: r.expiresAt } })
        break
      case 'flaky_quarantined':
        out.set(r.test, s)
        break
      case 'flaky_hatcheted':
        out.set(r.test, { ...s, deferred: null })
        break
      default:
        assertNever(r)
    }
  }
  return out
}

/** Every flaky_test row with a cause since the latest landed fix only timed out (>= 1 row): load, not a test to fix. */
export const isLoadOnly = ({ sinceFix }: FlakyTestState): boolean =>
  sinceFix.rows > 0 && sinceFix.timeouts === sinceFix.rows

/** The `--status` owner text: `load_only` for a load-only test without an owner whose fix is still open. */
function ownerText(s: FlakyTestState): string {
  const open = s.owner && !(s.fixLanded && s.fixLanded.ts >= s.owner.ts)
  return isLoadOnly(s) && !open && !s.structural ? 'load_only' : (s.owner?.stream ?? '')
}

function assertNever(x: never): never {
  throw new Error(`unhandled flaky ledger row: ${JSON.stringify(x)}`)
}

const FLAKY_STREAM_PREFIX = 'fix-flaky-'

/**
 * The fix-worker stream owning a flaky test file, bounded to kovo-dispatch's stream grammar (a long test path is
 * compacted to a head + digest by compactStreamSlug; QA 11d6fa5bb). Pure.
 */
export function flakyStream(test: string): string {
  const slug = test
    .replace(/^tests\//, '')
    .replace(/\.test\.[cm]?[jt]sx?$/, '')
    .replace(/[^A-Za-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .toLowerCase()
  return `${FLAKY_STREAM_PREFIX}${compactStreamSlug(FLAKY_STREAM_PREFIX, slug)}`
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
  readonly dispatchFailed: string
  readonly escalated: string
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
      owner: ownerText(s),
      fixLanded: s.fixLanded?.sha.slice(0, 8) ?? '',
      structural: s.structural !== null,
      lastDispatchError: s.lastDispatchError,
      deferred: s.deferred?.reason ?? '',
      dispatchFailed: s.dispatchFailed
        ? `pid ${s.dispatchFailed.pid}: ${s.dispatchFailed.reason} log=${s.dispatchFailed.log}`
        : '',
      escalated: s.escalated ? `${s.escalated.p0Id}@${s.escalated.expiresAt}` : '',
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
        `${r.deferred ? ` deferred=${r.deferred}` : ''}` +
        `${r.dispatchFailed ? ` dispatch_failed=${r.dispatchFailed}` : ''}${r.escalated ? ` escalated=${r.escalated}` : ''}`,
    ),
  ]
}
