/**
 * `<state>/post-merge-full-sweep.jsonl`: the post-merge full-sweep obligation ledger (post-merge-full-sweep.mts).
 *
 * Every append and every rewrite holds the ledger lock (`<ledger>.lock`, file-lock.mts `withFileLockSync`), so a
 * landing's `scheduled` append can never be lost under the runner's compaction rewrite (tmp + rename).
 *
 * - A `scheduled` row whose commit object is gone (`git cat-file -e <sha>` exits 1: gc pruned an unreachable tip)
 *   can never be swept nor contained by a base head: it reads as retired (`FULL_SWEEP_ROW_RETIRED`), and a `retired`
 *   row is ledgered once so the object check never repeats for it. Every other git fault throws (fail closed).
 * - Compaction (`appendConclusiveSweepRow`): a conclusive row (`passed` / `regression` / `not_reproduced`) for a
 *   swept head drops every `scheduled` row it covers (an ancestor of that head, or retired) and every `retired` row;
 *   every still-owed `scheduled` row and every history row is kept verbatim.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withFileLockSync } from './file-lock.mts'
import { assertNever, childVerdict, closeExit } from './merge-infra-verdict.mts'

const LEDGER_FILE = 'post-merge-full-sweep.jsonl'
const LEDGER_LOCK_STALE_MS = 120_000
const LEDGER_LOCK_TIMEOUT_MS = 30_000
const LEDGER_LOCK_RETRY_MS = 10

/** One ledger row. `passed` / `regression` / `not_reproduced` cover their `sha`; `retired` voids its `scheduled`. */
export type SweepRecord = { readonly at: string; readonly sha: string } & (
  | { readonly event: 'scheduled'; readonly base: string }
  | { readonly event: 'coalesced'; readonly holder: string }
  | { readonly event: 'started'; readonly logPath: string }
  | { readonly event: 'passed'; readonly logPath: string }
  | {
      readonly event: 'regression'
      readonly tests: readonly string[]
      readonly lockFile: string
      readonly note: string
    }
  | { readonly event: 'not_reproduced'; readonly tests: readonly string[]; readonly note: string }
  | { readonly event: 'inconclusive'; readonly detail: string }
  /** No executor took the sweep (`local` disabled, no pool node placed): nothing ran, the obligation stays owed. */
  | { readonly event: 'unplaced'; readonly detail: string }
  /** The scheduled tip's commit object no longer exists (gc pruned an unpublished tip): it owes nothing. */
  | { readonly event: 'retired'; readonly reason: 'missing_object' }
)
export type SweepEvent = SweepRecord['event']
type DistOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never
export type RecordBody = DistOmit<SweepRecord, 'at' | 'sha'>
/** A `scheduled` ledger row: one landing's owed full sweep. */
export type ScheduledSweep = Extract<SweepRecord, { readonly event: 'scheduled' }>
type ConclusiveBody = Extract<
  RecordBody,
  { readonly event: 'passed' | 'regression' | 'not_reproduced' }
>

const ledgerOf = (stateDir: string) => join(stateDir, LEDGER_FILE)
const rowLine = (sha: string, body: RecordBody) =>
  `${JSON.stringify({ at: new Date().toISOString(), sha, ...body })}\n`

function withLedgerLock<T>(stateDir: string, fn: () => T): T {
  return withFileLockSync(ledgerOf(stateDir), fn, {
    staleMs: LEDGER_LOCK_STALE_MS,
    timeoutMs: LEDGER_LOCK_TIMEOUT_MS,
    retryMs: LEDGER_LOCK_RETRY_MS,
    label: 'post-merge-full-sweep ledger',
    busyCode: 'FULL_SWEEP_LEDGER_BUSY',
  })
}

function readRows(stateDir: string): SweepRecord[] {
  const file = ledgerOf(stateDir)
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter(l => l.trim())
    .map((l, n) => {
      const row = JSON.parse(l) as SweepRecord
      if (typeof row?.sha !== 'string' || typeof row.event !== 'string')
        throw new Error(`${file}:${n + 1}: not a sweep record`)
      return row
    })
}

/** Append one row under the ledger lock. */
export function appendSweepRow(stateDir: string, sha: string, body: RecordBody): void {
  withLedgerLock(stateDir, () => {
    const file = ledgerOf(stateDir)
    writeFileSync(file, rowLine(sha, body), { flag: 'a' })
  })
}

const git = (repo: string, args: readonly string[]) =>
  spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: ensureKovoTmpEnv({ ...process.env }) })

/** `git merge-base --is-ancestor`: a git fault throws (the runner fails closed, nothing locked). */
export function containsCommit(repo: string, ancestor: string, tip: string): boolean {
  const r = git(repo, ['merge-base', '--is-ancestor', ancestor, tip])
  const v = childVerdict(
    r.error ? { kind: 'spawn_error', message: r.error.message } : closeExit(r.status, r.signal, ''),
    'merge-base --is-ancestor',
    code => (code === 0 ? true : code === 1 ? false : null),
  )
  if (v.kind === 'inconclusive') throw new Error(`${v.detail}: ${(r.stderr || '').trim()}`)
  return v.value
}

/** `git cat-file -e <sha>`: exit 0 present, exit 1 missing object; any other fault throws (fail closed). */
function objectPresent(repo: string, sha: string): boolean {
  if (!/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(sha))
    throw new Error(`scheduled row sha ${JSON.stringify(sha)} is not a full object name`)
  const r = git(repo, ['cat-file', '-e', sha])
  const v = childVerdict(
    r.error ? { kind: 'spawn_error', message: r.error.message } : closeExit(r.status, r.signal, ''),
    'cat-file -e',
    code => (code === 0 ? true : code === 1 ? false : null),
  )
  if (v.kind === 'inconclusive') throw new Error(`${v.detail}: ${(r.stderr || '').trim()}`)
  return v.value
}

const sayRetired = (sha: string) =>
  void process.stderr.write(`FULL_SWEEP_ROW_RETIRED sha=${sha} reason=missing_object\n`)

/**
 * The ledger with every `scheduled` row whose commit object is missing retired: one `retired` row is ledgered (and
 * one FULL_SWEEP_ROW_RETIRED line logged) per such sha, under the ledger lock. Returns the rows as now ledgered.
 */
export function readSweepLedger(repo: string, stateDir: string): SweepRecord[] {
  const isRetirable = (rows: readonly SweepRecord[]) => {
    const retired = new Set(rows.filter(r => r.event === 'retired').map(r => r.sha))
    const shas = new Set(
      rows.filter(r => r.event === 'scheduled' && !retired.has(r.sha)).map(r => r.sha),
    )
    return [...shas].filter(sha => !objectPresent(repo, sha))
  }
  const rows = readRows(stateDir)
  if (!isRetirable(rows).length) return rows
  return withLedgerLock(stateDir, () => {
    const now = readRows(stateDir)
    const missing = isRetirable(now)
    if (!missing.length) return now
    const lines = missing.map(sha => rowLine(sha, { event: 'retired', reason: 'missing_object' }))
    writeFileSync(ledgerOf(stateDir), lines.join(''), { flag: 'a' })
    for (const sha of missing) sayRetired(sha)
    return readRows(stateDir)
  })
}

/**
 * Append a conclusive row for the swept head `sha`, then compact under the same ledger lock hold: drop every
 * `scheduled` row it covers (an ancestor of `sha`), retired or whose object is missing, and every `retired` row.
 * The rewrite is atomic (tmp + rename); a git fault throws before anything is rewritten.
 */
export function appendConclusiveSweepRow(
  repo: string,
  stateDir: string,
  sha: string,
  body: ConclusiveBody,
): void {
  withLedgerLock(stateDir, () => {
    const file = ledgerOf(stateDir)
    writeFileSync(file, rowLine(sha, body), { flag: 'a' })
    const rows = readRows(stateDir)
    const retired = new Set(rows.filter(r => r.event === 'retired').map(r => r.sha))
    const keep = (r: SweepRecord): boolean => {
      switch (r.event) {
        case 'scheduled': {
          if (retired.has(r.sha)) return false
          if (!objectPresent(repo, r.sha)) {
            sayRetired(r.sha)
            return false
          }
          return !containsCommit(repo, r.sha, sha)
        }
        case 'retired':
          return false
        case 'coalesced':
        case 'started':
        case 'passed':
        case 'regression':
        case 'not_reproduced':
        case 'inconclusive':
        case 'unplaced':
          return true
        default:
          return assertNever(r)
      }
    }
    const kept = rows.filter(keep)
    if (kept.length === rows.length) return
    const tmp = `${file}.compact-${process.pid}`
    writeFileSync(tmp, kept.map(r => `${JSON.stringify(r)}\n`).join(''))
    renameSync(tmp, file)
  })
}
