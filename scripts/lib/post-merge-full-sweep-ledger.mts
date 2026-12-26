/**
 * `<state>/post-merge-full-sweep.jsonl`: the post-merge full-sweep obligation ledger (post-merge-full-sweep.mts).
 *
 * Two runners settle it: a completed GitHub Verify run on main (`github_verify`, ci-heal-sweep-settle.mts) and, while
 * its timer is installed, the local sweep (`passed` / `regression` / `not_reproduced`).
 *
 * Every append and every rewrite holds the ledger lock (`<ledger>.lock`, file-lock.mts `withFileLockSync`), so a
 * landing's `scheduled` append can never be lost under the runner's compaction rewrite (tmp + rename).
 *
 * - A `scheduled` or conclusive row whose commit object is gone (`git cat-file --batch-check` answers `missing`: gc
 *   pruned an unreachable tip, e.g. a local-only base head swept before local `<base>` was reset to origin) can never
 *   be swept, contained by a base head, nor walked by `git rev-list`: it reads as retired (`FULL_SWEEP_ROW_RETIRED`),
 *   and a `retired` row is ledgered once so the object check never repeats for it. A retired sha covers nothing, so
 *   no conclusive head handed to `reachableFrom` is ever a missing object. Every other git fault throws (fail closed).
 * - Compaction (`appendConclusiveSweepRow`): after a conclusive row (`isConclusive`) lands,
 *   the ledger keeps only what a read still needs, so the owed read stays flat as landings accumulate:
 *   - a `scheduled` row is dropped once covered (an ancestor of any conclusive head), retired or its object missing;
 *     a conclusive row (`regression` included) is dropped once retired or its object missing; every `retired` row
 *     is dropped;
 *   - a `passed` / `not_reproduced` / `github_verify` row is dropped when a strict descendant conclusive row exists (that head covers
 *     everything it covered, transitively) or a later conclusive row names the same sha; `regression` rows are kept;
 *   - a history row (`started` / `coalesced` / `inconclusive` / `unplaced`) is dropped once its sha is covered or
 *     retired (or it names no sha); a still-owed sha keeps its history.
 *   The covered set (reachable from the conclusive heads) is therefore unchanged by compaction.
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

/** A `regression` row's lock outcome: stamped on the swept head, or not (the base no longer sits on it). */
export type SweepRedLock =
  | { readonly kind: 'locked'; readonly file: string }
  | { readonly kind: 'not_locked'; readonly reason: string; readonly heads: readonly string[] }

/** One ledger row. `passed` / `regression` / `not_reproduced` / `github_verify` cover their `sha`; `retired` voids every row of its sha. */
export type SweepRecord = { readonly at: string; readonly sha: string } & (
  | { readonly event: 'scheduled'; readonly base: string }
  | { readonly event: 'coalesced'; readonly holder: string }
  | { readonly event: 'started'; readonly logPath: string }
  | { readonly event: 'passed'; readonly logPath: string }
  | {
      readonly event: 'regression'
      readonly tests: readonly string[]
      /** post-merge-full-sweep-red-lock.mts: stamped only while the swept head is still a base head. */
      readonly lock: SweepRedLock
      readonly note: string
    }
  | { readonly event: 'not_reproduced'; readonly tests: readonly string[]; readonly note: string }
  /** A completed GitHub Verify run on `sha` whose every fast-test shard reached a verdict; `red` stays with CI heal. */
  | {
      readonly event: 'github_verify'
      readonly runId: string
      readonly verdict: 'green' | 'red'
    }
  | { readonly event: 'inconclusive'; readonly detail: string }
  /** No executor took the sweep (`local` disabled, no pool node placed): nothing ran, the obligation stays owed. */
  | { readonly event: 'unplaced'; readonly detail: string }
  /** The sha's commit object no longer exists (gc pruned an unpublished tip): it owes and covers nothing. */
  | { readonly event: 'retired'; readonly reason: 'missing_object' }
)
export type SweepEvent = SweepRecord['event']
type DistOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never
export type RecordBody = DistOmit<SweepRecord, 'at' | 'sha'>
/** A `scheduled` ledger row: one landing's owed full sweep. */
export type ScheduledSweep = Extract<SweepRecord, { readonly event: 'scheduled' }>
type ConclusiveBody = Extract<
  RecordBody,
  { readonly event: 'passed' | 'regression' | 'not_reproduced' | 'github_verify' }
>

/** `<state>/post-merge-full-sweep.jsonl`. */
export const sweepLedgerPath = (stateDir: string) => join(stateDir, LEDGER_FILE)
const ledgerOf = sweepLedgerPath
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

const verdictOf = (r: ReturnType<typeof git>, what: string): string => {
  const v = childVerdict(
    r.error ? { kind: 'spawn_error', message: r.error.message } : closeExit(r.status, r.signal, ''),
    what,
    code => (code === 0 ? r.stdout : null),
  )
  if (v.kind === 'inconclusive') throw new Error(`${v.detail}: ${(r.stderr || '').trim()}`)
  return v.value
}

/**
 * The ledgered shas whose commit object is missing, in one `git cat-file --batch-check` spawn (`<sha> missing`
 * per absent object). A malformed sha, a git fault, or an answer that does not name every asked sha throws.
 */
function missingObjects(repo: string, shas: readonly string[]): string[] {
  if (!shas.length) return []
  for (const sha of shas)
    if (!/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(sha))
      throw new Error(`ledger row sha ${JSON.stringify(sha)} is not a full object name`)
  const r = spawnSync('git', ['cat-file', '--batch-check=%(objectname)'], {
    cwd: repo,
    encoding: 'utf8',
    input: `${shas.join('\n')}\n`,
    env: ensureKovoTmpEnv({ ...process.env }),
    maxBuffer: Infinity,
  })
  const lines = verdictOf(r, 'cat-file --batch-check').split('\n').filter(Boolean)
  if (lines.length !== shas.length)
    throw new Error(`cat-file --batch-check answered ${lines.length} of ${shas.length} shas`)
  return shas.filter((sha, i) => {
    if (lines[i] === `${sha} missing`) return true
    if (lines[i] === sha) return false
    throw new Error(
      `cat-file --batch-check: unexpected answer ${JSON.stringify(lines[i])} for ${sha}`,
    )
  })
}

/**
 * Every commit reachable from `heads` (heads included) as full object names, in one `git rev-list --stdin` walk:
 * one spawn however many rows ask, so an ancestry check per (row, head) pair is a set lookup. An empty head name or a
 * git fault (an unknown head included) throws (fail closed).
 */
export function reachableFrom(repo: string, heads: readonly string[]): ReadonlySet<string> {
  const unique = [...new Set(heads)]
  if (!unique.length) return new Set()
  if (unique.some(h => !h.trim())) throw new Error('rev-list: empty head name in sweep ledger')
  const r = spawnSync('git', ['rev-list', '--stdin'], {
    cwd: repo,
    encoding: 'utf8',
    input: `${unique.join('\n')}\n`,
    env: ensureKovoTmpEnv({ ...process.env }),
    maxBuffer: Infinity,
  })
  return new Set(verdictOf(r, 'rev-list --stdin').split('\n').filter(Boolean))
}

const sayRetired = (sha: string) =>
  void process.stderr.write(`FULL_SWEEP_ROW_RETIRED sha=${sha} reason=missing_object\n`)

/** The not-yet-retired shas of every `scheduled` and conclusive row (the rows a read hands to git). */
function liveShas(rows: readonly SweepRecord[]): string[] {
  const retired = new Set(rows.filter(r => r.event === 'retired').map(r => r.sha))
  return [
    ...new Set(
      rows
        .filter(r => (r.event === 'scheduled' || isConclusive(r)) && !retired.has(r.sha))
        .map(r => r.sha),
    ),
  ]
}

/**
 * The ledger with every `scheduled` and conclusive row whose commit object is missing retired: one `retired` row is ledgered (and
 * one FULL_SWEEP_ROW_RETIRED line logged) per such sha, under the ledger lock. Returns the rows as now ledgered.
 */
export function readSweepLedger(repo: string, stateDir: string): SweepRecord[] {
  const isRetirable = (rows: readonly SweepRecord[]) => missingObjects(repo, liveShas(rows))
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
 * Append a conclusive row for the swept head `sha`, then compact under the same ledger lock hold (rules in the
 * header). The rewrite is atomic (tmp + rename); a git fault throws before anything is rewritten.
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
    const missing = new Set(missingObjects(repo, liveShas(rows)))
    for (const m of missing) sayRetired(m)
    const gone = (sha: string) => retired.has(sha) || missing.has(sha)
    const heads = [...new Set(rows.filter(r => isConclusive(r) && !gone(r.sha)).map(r => r.sha))]
    const covered = reachableFrom(repo, heads)
    // Strict ancestors of some conclusive head: `<sha>^@` names every parent (none for a root commit).
    const below = reachableFrom(
      repo,
      heads.map(h => `${h}^@`),
    )
    const lastConclusive = new Map<string, number>()
    rows.forEach((r, i) => isConclusive(r) && lastConclusive.set(r.sha, i))
    const keep = (r: SweepRecord, i: number): boolean => {
      switch (r.event) {
        case 'scheduled':
          return !gone(r.sha) && !covered.has(r.sha)
        case 'retired':
          return false
        case 'regression':
          return !gone(r.sha)
        case 'passed':
        case 'not_reproduced':
        case 'github_verify':
          return !gone(r.sha) && !below.has(r.sha) && lastConclusive.get(r.sha) === i
        case 'coalesced':
        case 'started':
        case 'inconclusive':
        case 'unplaced':
          return !!r.sha && !gone(r.sha) && !covered.has(r.sha)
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

/** A row that settles every owed landing its `sha` contains. */
export const isConclusive = (r: SweepRecord): r is SweepRecord & ConclusiveBody =>
  r.event === 'passed' ||
  r.event === 'regression' ||
  r.event === 'not_reproduced' ||
  r.event === 'github_verify'

/** What the newest covering runs say about the base: the gate unit cache consult latch follows it. */
export type SweepBackstop =
  | { readonly kind: 'green' }
  | { readonly kind: 'red'; readonly sha: string; readonly runId: string }
  /** No covering run yet, or the newest is a local `regression` (its own latch is the operator's to clear). */
  | { readonly kind: 'none' }

/**
 * The verdict of the newest covering heads (those no other covering head descends from; the last row of a sha counts,
 * so a re-run of the same GitHub run replaces its verdict). Any red one is red. A git fault throws.
 */
export function sweepBackstop(repo: string, rows: readonly SweepRecord[]): SweepBackstop {
  const last = new Map(rows.filter(isConclusive).map(r => [r.sha, r]))
  for (const r of rows) if (r.event === 'retired') last.delete(r.sha)
  if (!last.size) return { kind: 'none' }
  const below = reachableFrom(
    repo,
    [...last.keys()].map(h => `${h}^@`),
  )
  let regressed = false
  for (const r of last.values()) {
    if (below.has(r.sha)) continue
    if (r.event === 'github_verify' && r.verdict === 'red')
      return { kind: 'red', sha: r.sha, runId: r.runId }
    regressed ||= r.event === 'regression'
  }
  return { kind: regressed ? 'none' : 'green' }
}
