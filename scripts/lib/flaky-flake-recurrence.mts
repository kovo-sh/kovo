/**
 * Chronic retry-pass flakes get one owner (FLAKY-TESTS a+b). `run-fast-tests.sh` appends a FLAKY_PASS row to
 * `<queue dir>/flake-ledger.jsonl` (`{ ts, sha, file, reason, cause }`, scripts/run-fast-tests.mjs) for every file
 * that failed under gate concurrency and passed its isolated retry. The gate stays green, so merge-batch's MAIN_RED
 * classifier never sees these files and they would never get a fix owner.
 *
 * `sweepFlakeRecurrence` lifts a file into the flaky ledger once it RECURS: FLAKY_PASS on >= 2 distinct base SHAs
 * since its latest landed fix (`flaky_fix_landed`; the whole ledger when none landed). Each such SHA not yet ledgered
 * becomes one `flaky_test` row (`origin: 'flake_ledger'`, no quarantine: the gate passed). merge-batch's flaky
 * tracker feeds the returned rows to `handleFlakyRows` (flaky-test-dispatch.mts), the one dispatch path:
 *
 *   no owner yet                    -> exactly one `fix-flaky-<slug>` worker (`flaky_dispatched`)
 *   owner recorded, fix not landed  -> `owned` (a new SHA adds evidence, never a second worker)
 *   recurs again after its fix      -> the existing `flaky_structural` ticket rule
 *   only ever timed out             -> `load_only`, no worker
 *
 * A row's `cause` folds the causes of its SHA's entries. When a SHA already ledgered `timeout` later fails for another
 * reason (another gate of the same commit), those entries become one more row, so the failure is never hidden.
 *
 * Both ledgers live in the host state dir (`~/.config/kovo` unless overridden), so the reader takes merge-batch's
 * state dir. A torn flake-ledger line (concurrent gate appends) is skipped with a visible FLAKE_LEDGER_MALFORMED
 * line; the remaining rows still sweep.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { type FlakeCause, foldFlakeCauses, readFlakeCause } from './flake-ledger-sink.mts'
import {
  type FlakyTestRow,
  appendFlakyRows,
  flakyStream,
  foldFlakyLedger,
  readFlakyRows,
} from './flaky-test-ledger.mts'

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { FLAKE_LEDGER_FILE } = (await import(sibling('../run-fast-tests.mjs'))) as {
  FLAKE_LEDGER_FILE: string
}

/** Recurrence, not a count cap: the same file flaked on two different commits. */
const RECURRENCE_DISTINCT_SHAS = 2

interface FlakePassEntry {
  readonly ts: string
  readonly sha: string
  readonly file: string
  readonly reason: string
  readonly cause: FlakeCause
}

const isEntry = (v: unknown): v is Omit<FlakePassEntry, 'cause'> & { readonly cause?: unknown } => {
  const e = v as Partial<FlakePassEntry> | null
  return (
    !!e &&
    typeof e.ts === 'string' &&
    typeof e.file === 'string' &&
    e.file.length > 0 &&
    typeof e.reason === 'string' &&
    typeof e.sha === 'string' &&
    /^[0-9a-f]{7,64}$/i.test(e.sha)
  )
}

/** Parsed FLAKY_PASS rows; `malformed` counts torn / foreign lines and rows without a resolvable sha. */
function readFlakePassLedger(file: string): {
  entries: FlakePassEntry[]
  malformed: number
} {
  if (!existsSync(file)) return { entries: [], malformed: 0 }
  const entries: FlakePassEntry[] = []
  let malformed = 0
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch {
      malformed += 1
      continue
    }
    if (isEntry(parsed)) entries.push({ ...parsed, cause: readFlakeCause(parsed.cause) })
    else malformed += 1
  }
  return { entries, malformed }
}

const CASE_PREFIX = /^contention_fail_isolated_pass:\s*/

/**
 * New `flaky_test` rows for recurring flake-ledger files. Pure over (ledger rows, flake entries).
 * Ids are deterministic per (test, sha), so a re-sweep never duplicates a row.
 */
function planFlakeRecurrenceRows(
  flakyRows: ReturnType<typeof readFlakyRows>,
  entries: readonly FlakePassEntry[],
  { now, ledgerPath }: { readonly now: Date; readonly ledgerPath: string },
): FlakyTestRow[] {
  const folded = foldFlakyLedger(flakyRows)
  const seen = new Map(
    flakyRows.flatMap(r =>
      r.kind === 'flaky_test' && r.origin === 'flake_ledger' ? [[r.id, r.cause] as const] : [],
    ),
  )
  const byFile = new Map<string, FlakePassEntry[]>()
  for (const e of entries) byFile.set(e.file, [...(byFile.get(e.file) ?? []), e])
  const out: FlakyTestRow[] = []
  for (const [test, all] of byFile) {
    const fixedAt = folded.get(test)?.fixLanded?.ts ?? ''
    const window = all.filter(e => e.ts > fixedAt)
    const shas = [...new Set(window.map(e => e.sha))]
    if (shas.length < RECURRENCE_DISTINCT_SHAS) continue
    const slug = flakyStream(test).replace(/^fix-flaky-/, '')
    for (const sha of shas) {
      const shaId = `flake-${slug}-${sha.slice(0, 12)}`
      const ledgered = seen.get(shaId)
      const id = ledgered === 'timeout' ? `${shaId}-not-timeout` : shaId
      if (seen.has(id)) continue
      const onSha = window.filter(
        e => e.sha === sha && (ledgered === undefined || e.cause !== 'timeout'),
      )
      if (!onSha.length) continue
      out.push({
        kind: 'flaky_test',
        origin: 'flake_ledger',
        id,
        test,
        cases: [...new Set(onSha.map(e => e.reason.replace(CASE_PREFIX, '')))],
        baseSha: sha,
        fails: onSha.length,
        runs: onSha.length * 2,
        cause: foldFlakeCauses(onSha.map(e => e.cause)),
        log: ledgerPath,
        quarantine: 'none:gate-passed',
        ts: now.toISOString(),
      })
    }
  }
  return out
}

/**
 * Ledger the recurring rows of `<queueDir>/flake-ledger.jsonl` (the run-fast-tests writer's dir) into
 * `<stateDir>/flaky-tests.jsonl` and return them for dispatch.
 */
export function sweepFlakeRecurrence(
  stateDir: string,
  {
    queueDir,
    now,
    say,
  }: { readonly queueDir: string; readonly now: Date; readonly say: (line: string) => void },
): FlakyTestRow[] {
  const ledgerPath = join(queueDir, FLAKE_LEDGER_FILE)
  const { entries, malformed } = readFlakePassLedger(ledgerPath)
  if (malformed)
    say(`FLAKE_LEDGER_MALFORMED file=${ledgerPath} skipped=${malformed} (torn or sha-less rows)`)
  const rows = planFlakeRecurrenceRows(readFlakyRows(stateDir), entries, { now, ledgerPath })
  appendFlakyRows(stateDir, rows)
  for (const r of rows)
    say(
      `FLAKY_RECURRING test=${r.test} base=${r.baseSha.slice(0, 8)} flaky_pass=${r.fails} id=${r.id}`,
    )
  return rows
}
