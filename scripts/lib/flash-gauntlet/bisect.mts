/**
 * Flash gauntlet bisector (`scripts/flash-gauntlet-bisect.mts`): find the commit that dropped gauntlet recall or added a
 * clean-twin false positive, under a fail-closed `$20.00` UTC-day spend cap.
 *
 * - Every probe is a real `scripts/flash-gauntlet.mts` child. `smoke` runs the probed commit's own gauntlet. `live` runs
 *   the HEAD worktree's gauntlet with `--kovo-cli <probed worktree>/scripts/cli.ts`, so the suite stays fixed and only
 *   the product varies; its case list and scan count come from a `$0` smoke preflight.
 * - Spend (`~/.cache/kovo/flash-bisect-spend.json`): each live probe reserves `scans x --budget-usd` BEFORE it spawns and
 *   settles to its reported spend afterwards. An unknown spend keeps the whole reservation charged, an unreadable
 *   ledger throws, and a reservation above the remaining day budget ends the run as `DAILY_BUDGET_EXHAUSTED`.
 * - State (`~/.cache/kovo/flash-bisect-state.json`), per suite: the last settled HEAD (same HEAD again: `$0` skip) and
 *   the last good commit with its per-case recall. An inconclusive or budget-stopped run is never recorded as tested.
 * - A regression is re-checked on the recorded good commit under the same suite before the search, so model noise or a
 *   changed case never blames a commit. The search is `bisectFirstBad` over the first-parent path, `MAX_STEPS` probes.
 * - Worktrees live only in `$HOME/runs/flash-bisect/wt-<id>` and are removed in `finally` (also after an abort).
 */
import { execFileSync, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { bisectFirstBad, buildBisectPlan } from '../../bisect-flake.mts'
import { writeFileAtomic } from '../atomic-write.mts'
import { currentOwner, ownerAlive, parseBootIdentity } from '../boot-safe-lock.mts'
import { type FileLockOptions, withFileLockSync } from '../file-lock.mts'
import { linkWorktreeDeps } from '../link-worktree-deps.mts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  conclusive,
  inconclusive,
  type InfraVerdict,
} from '../merge-infra-verdict.mts'
import { readStateRecord } from '../state-record-read.mts'
import { assertNever, GAUNTLET_SCHEMA } from './gate.mts'
import type { GauntletMode } from './types.mts'

/** Operator hard cap per UTC day over all live probes; no flag raises it. */
export const DAILY_CAP_USD = 20
/** Operator bound on binary-search probes per run (6 steps settle 64 commits; a wider range ends `narrowed`). */
// kovo-cap: physical:FLASH_BISECT_STEP_SPEND
export const MAX_STEPS = 6

const LOCK: FileLockOptions = {
  staleMs: 30_000,
  timeoutMs: 10_000,
  retryMs: 20,
  label: 'flash-bisect',
  busyCode: 'FLASH_BISECT_LOCK_BUSY',
}

const pathsOf = (home: string) => ({
  ledger: join(home, '.cache', 'kovo', 'flash-bisect-spend.json'),
  state: join(home, '.cache', 'kovo', 'flash-bisect-state.json'),
  runs: join(home, 'runs', 'flash-bisect'),
})

/** One strictly validated JSON file; `null` when absent, throws when torn or off-shape (never read as empty). */
function readStrict<T>(file: string, schema: z.ZodType<T>): T | null {
  const read = readStateRecord(file, v => schema.safeParse(v).data ?? null)
  switch (read.kind) {
    case 'parsed':
      return read.value
    case 'absent':
      return null
    case 'unreadable':
      throw new Error(`flash-bisect: ${file} is unreadable (${read.why}); refusing to run`)
    default:
      return assertNever(read)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// spend ledger (integer micro-USD)
// ---------------------------------------------------------------------------------------------------------------

const micro = z.int().nonnegative()
const day = z.iso.date()
const LEDGER = z.strictObject({
  schema: z.literal('kovo.flash-bisect-spend/v1'),
  entries: z.array(
    z.strictObject({
      id: z.string(),
      /** UTC day of the reservation. */
      day,
      pid: z.int().positive(),
      owner: z.unknown(),
      label: z.string(),
      reservedMicroUsd: micro,
      settled: z.strictObject({ day, microUsd: micro }).nullable(),
    }),
  ),
})
type LedgerEntry = z.infer<typeof LEDGER>['entries'][number]

const utcDay = (now: Date): string => now.toISOString().slice(0, 10)
const toMicro = (usd: number): number => {
  if (!Number.isFinite(usd) || usd < 0) throw new Error(`flash-bisect: invalid spend ${usd}`)
  return Math.ceil(Number((usd * 1e6).toFixed(3)))
}
const usdOf = (microUsd: number): number => microUsd / 1e6
const chargeOf = (e: LedgerEntry): number => e.settled?.microUsd ?? e.reservedMicroUsd

/**
 * Does `e` count against `today`? Yes when reserved or settled today (or later: a clock that stepped back frees
 * nothing), and while an older reservation's process is still running (it may be spending across midnight).
 */
const countsToday = (e: LedgerEntry, today: string): boolean =>
  e.day >= today ||
  (e.settled === null
    ? ownerAlive(e.pid, parseBootIdentity(e.owner))
    : e.settled.day >= today)

/** Read, transform and atomically publish the ledger under its lock; entries of past days are pruned on write. */
function updateLedger<T>(
  home: string,
  now: Date,
  fn: (entries: LedgerEntry[]) => { readonly entries: LedgerEntry[] | null; readonly result: T },
): T {
  const file = pathsOf(home).ledger
  const update = (): T => {
    const live = (readStrict(file, LEDGER)?.entries ?? []).filter(e => countsToday(e, utcDay(now)))
    const { entries, result } = fn(live)
    if (entries !== null)
      writeFileAtomic(
        file,
        `${JSON.stringify({ schema: 'kovo.flash-bisect-spend/v1', entries }, null, 2)}\n`,
      )
    return result
  }
  return withFileLockSync(file, update, LOCK)
}

export interface SpendSnapshot {
  readonly day: string
  readonly capUsd: number
  /** Settled spend. */
  readonly spentUsd: number
  /** Open (or crashed, never settled) reservations. */
  readonly reservedUsd: number
  readonly remainingUsd: number
}

function snapshotOf(entries: readonly LedgerEntry[], now: Date): SpendSnapshot {
  const sum = (es: readonly LedgerEntry[]): number => es.reduce((n, e) => n + chargeOf(e), 0)
  const total = sum(entries)
  return {
    day: utcDay(now),
    capUsd: DAILY_CAP_USD,
    spentUsd: usdOf(sum(entries.filter(e => e.settled !== null))),
    reservedUsd: usdOf(sum(entries.filter(e => e.settled === null))),
    remainingUsd: usdOf(Math.max(0, toMicro(DAILY_CAP_USD) - total)),
  }
}

export const inspectSpend = (home: string, now: Date): SpendSnapshot =>
  updateLedger(home, now, entries => ({ entries: null, result: snapshotOf(entries, now) }))

export type Reservation =
  | { readonly kind: 'reserved'; readonly id: string }
  | { readonly kind: 'exhausted'; readonly detail: string }

/** Reserve worst-case spend; `exhausted` (nothing written) when `spent + reservation` would pass the day cap. */
export function reserveSpend(home: string, usd: number, label: string, now: Date): Reservation {
  return updateLedger<Reservation>(home, now, entries => {
    const want = toMicro(usd)
    const committed = entries.reduce((n, e) => n + chargeOf(e), 0)
    if (committed + want > toMicro(DAILY_CAP_USD))
      return {
        entries: null,
        result: {
          kind: 'exhausted',
          detail:
            `DAILY_BUDGET_EXHAUSTED: $${usdOf(committed).toFixed(2)} committed on ${utcDay(now)} UTC` +
            ` + $${usd.toFixed(2)} for ${label} > $${DAILY_CAP_USD.toFixed(2)}`,
        },
      }
    const id = randomUUID()
    const entry: LedgerEntry = {
      id,
      day: utcDay(now),
      pid: process.pid,
      owner: currentOwner(),
      label,
      reservedMicroUsd: want,
      settled: null,
    }
    return { entries: [...entries, entry], result: { kind: 'reserved', id } }
  })
}

/** Reconcile a reservation to its actual spend; `null` (unknown) keeps the full reservation charged. */
export function settleSpend(home: string, id: string, actualUsd: number | null, now: Date): void {
  updateLedger(home, now, entries => {
    const open = entries.find(e => e.id === id && e.settled === null)
    if (open === undefined) throw new Error(`flash-bisect: no open spend reservation ${id}`)
    const microUsd = actualUsd === null ? open.reservedMicroUsd : toMicro(actualUsd)
    const settled = { day: utcDay(now), microUsd }
    return {
      entries: entries.map(e => (e === open ? { ...e, settled } : e)),
      result: undefined,
    }
  })
}

// ---------------------------------------------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------------------------------------------

const BASELINE = z.strictObject({
  sha: z.string(),
  cases: z.array(z.string()),
  confirmed: z.array(z.string()),
})
const SUITE = z.strictObject({ lastTestedSha: z.string(), baseline: BASELINE.nullable() })
const STATE = z.strictObject({
  schema: z.literal('kovo.flash-bisect-state/v1'),
  /** Keyed by `suiteKey`: a smoke run never marks a HEAD as live-tested. */
  suites: z.record(z.string(), SUITE),
})
type SuiteState = z.infer<typeof SUITE>

const readSuite = (home: string, key: string): SuiteState | null =>
  readStrict(pathsOf(home).state, STATE)?.suites[key] ?? null

function saveSuite(home: string, key: string, suite: SuiteState): void {
  const file = pathsOf(home).state
  const save = (): void => {
    const suites = { ...readStrict(file, STATE)?.suites, [key]: suite }
    const doc = { schema: 'kovo.flash-bisect-state/v1', suites }
    writeFileAtomic(file, `${JSON.stringify(doc, null, 2)}\n`)
  }
  withFileLockSync(file, save, LOCK)
}

// ---------------------------------------------------------------------------------------------------------------
// probes
// ---------------------------------------------------------------------------------------------------------------

export interface FlashBisectOptions {
  readonly repoRoot: string
  readonly home: string
  readonly mode: GauntletMode
  /** Case selection flags passed to the gauntlet verbatim (`--preset nasty`, `--cases a,b`, `--pick 3`). */
  readonly selection: readonly string[]
  readonly seed: number
  /** Per-scan `--budget-usd` (live). */
  readonly budgetUsd: number
  readonly timeoutSec: number
  readonly concurrency: number
  readonly dataDir: string | null
  /** `--good <ref>`: a known-good commit to compare with instead of the recorded baseline (re-tests HEAD). */
  readonly good: string | null
  readonly signal: AbortSignal
  readonly now: () => Date
}

const REPORT = z.object({
  schema: z.literal(GAUNTLET_SCHEMA),
  cleanTwinFps: z.number(),
  inconclusive: z.number(),
  spentUsd: z.number().nullable(),
  cells: z
    .array(
      z.object({
        caseId: z.string(),
        variant: z.enum(['vulnerable', 'clean_twin']),
        outcome: z.discriminatedUnion('kind', [
          z.object({
            kind: z.literal('conclusive'),
            value: z.object({ confirmed: z.number(), spentUsd: z.number().nullable() }),
          }),
          z.object({ kind: z.literal('inconclusive'), detail: z.string() }),
        ]),
      }),
    )
    .min(1),
  gate: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('pass') }),
    z.object({ kind: z.literal('fail'), reasons: z.array(z.object({ kind: z.string() })) }),
  ]),
})
type ProbeReport = z.infer<typeof REPORT>

interface Score {
  readonly cases: readonly string[]
  /** Cases whose vulnerable variant was confirmed. */
  readonly confirmed: readonly string[]
  readonly fps: number
}

const casesOf = (r: ProbeReport): string[] => [...new Set(r.cells.map(c => c.caseId))]

/** A boundary the clean twin did not hold: reportable findings, a decoy leak, or a hold on an unpinned status. */
function fpsOf(r: ProbeReport): number {
  const smokeOnly = r.gate.kind === 'pass' ? [] : r.gate.reasons
  return (
    r.cleanTwinFps +
    smokeOnly.filter(x => x.kind === 'decoy_leak' || x.kind === 'twin_held_unpinned').length
  )
}

/** An observed FP is a verdict even beside inconclusive cells; missing recall beside one is not. */
function scoreOf(r: ProbeReport, label: string): InfraVerdict<Score> {
  const fps = fpsOf(r)
  if (r.inconclusive > 0 && fps === 0) {
    const first = r.cells.find(c => c.outcome.kind === 'inconclusive')?.outcome
    const why = first?.kind === 'inconclusive' ? first.detail : 'unnamed cell'
    return inconclusive('no_verdict', `${label}: ${r.inconclusive} inconclusive cell(s): ${why}`)
  }
  const confirmed = r.cells.flatMap(c =>
    c.variant === 'vulnerable' && c.outcome.kind === 'conclusive' && c.outcome.value.confirmed > 0
      ? [c.caseId]
      : [],
  )
  return conclusive({ cases: casesOf(r), confirmed, fps })
}

/** Reported spend; when any cell's is unknown, never less than the reservation. */
function actualSpend(r: ProbeReport, reservedUsd: number): number {
  if (r.spentUsd !== null) return r.spentUsd
  const known = r.cells.reduce(
    (n, c) => n + (c.outcome.kind === 'conclusive' ? (c.outcome.value.spentUsd ?? 0) : 0),
    0,
  )
  return Math.max(reservedUsd, known)
}

/** Why `s` is worse than `base` over the cases both ran; `null` when it is not. */
function regressionOf(base: Pick<Score, 'cases' | 'confirmed'>, s: Score): string | null {
  if (s.fps > 0) return `${s.fps} clean-twin FP(s)`
  const shared = base.cases.filter(c => s.cases.includes(c))
  const was = shared.filter(c => base.confirmed.includes(c))
  const now = shared.filter(c => s.confirmed.includes(c))
  if (now.length >= was.length) return null
  const lost = was.filter(c => !now.includes(c)).join(', ')
  return `recall ${was.length} -> ${now.length} of ${shared.length} shared case(s); lost ${lost}`
}

function parseReport(stdout: string): ProbeReport | null {
  try {
    return REPORT.safeParse(JSON.parse(stdout)).data ?? null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

/** Run one gauntlet child; an abort SIGTERMs it (the gauntlet stops its own scans and flushes) and waits. */
async function runGauntletChild(
  gauntletRoot: string,
  args: readonly string[],
  label: string,
  signal: AbortSignal,
): Promise<InfraVerdict<ProbeReport>> {
  if (signal.aborted) return inconclusive('crash', `${label}: interrupted before spawn`)
  let stdout = ''
  let stderr = ''
  const exit = await new Promise<ChildExit>(done => {
    const script = join(gauntletRoot, 'scripts', 'flash-gauntlet.mts')
    const child = spawn(process.execPath, [script, ...args, '--json'], {
      cwd: gauntletRoot,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const stop = (): void => void child.kill('SIGTERM')
    signal.addEventListener('abort', stop, { once: true })
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d))
    const finish = (e: ChildExit): void => {
      signal.removeEventListener('abort', stop)
      done(e)
    }
    child.once('error', err => finish({ kind: 'spawn_error', message: err.message }))
    child.once('close', (code, sig) => finish(closeExit(code, sig, '')))
  })
  // Exit 0 (gate pass) / 1 (gate fail) with a complete report is a measurement; anything else is not.
  const verdict = childVerdict(exit, label, code =>
    code === 0 || code === 1 ? parseReport(stdout) : null,
  )
  if (verdict.kind === 'conclusive') return verdict
  const tail = stderr.trim().split('\n').at(-1) ?? ''
  return inconclusive(verdict.fault, tail === '' ? verdict.detail : `${verdict.detail}: ${tail}`)
}

/** Ends the run from inside a probe; caught once in `runFlashBisect`. */
class DailyBudgetExhausted extends Error {}

// ---------------------------------------------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------------------------------------------

const git = (cwd: string, args: readonly string[]): string =>
  execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

const shaOf = (repo: string, ref: string): string =>
  git(repo, ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`])

/** First-parent commits after `good` up to `bad`, oldest first; empty when `good` is no strict ancestor. */
const commitsBetween = (repo: string, good: string, bad: string): string[] =>
  git(repo, ['rev-list', '--reverse', '--first-parent', '--ancestry-path', `${good}..${bad}`])
    .split('\n')
    .filter(Boolean)

function removeWorktree(repo: string, wt: string): void {
  try {
    git(repo, ['worktree', 'remove', '--force', wt])
  } catch (err) {
    process.stderr.write(
      `[flash-bisect] git worktree remove ${wt} failed, deleting it: ${String(err).split('\n')[0]}\n`,
    )
    rmSync(wt, { recursive: true, force: true })
    git(repo, ['worktree', 'prune'])
  }
}

async function withWorktree<T>(
  o: FlashBisectOptions,
  sha: string,
  fn: (wt: string) => Promise<T>,
): Promise<T> {
  const root = pathsOf(o.home).runs
  mkdirSync(root, { recursive: true, mode: 0o700 })
  const wt = join(root, `wt-${randomUUID().slice(0, 8)}`)
  try {
    git(o.repoRoot, ['worktree', 'add', '--detach', '--quiet', wt, sha])
    linkWorktreeDeps(o.repoRoot, wt)
    return await fn(wt)
  } finally {
    removeWorktree(o.repoRoot, wt)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------------------------------------------

export interface ProbeRecord {
  readonly role: 'head' | 'baseline' | 'step'
  readonly sha: string
  readonly worktree: string
  readonly recall: string
  readonly verdict: 'good' | 'bad' | 'inconclusive'
  readonly detail: string
}

export type FlashBisectOutcome =
  /** HEAD is the last tested commit of this suite: nothing ran, `$0`. */
  | { readonly kind: 'skipped' }
  | { readonly kind: 'clean' }
  /** HEAD is bad but no good strict ancestor is known. */
  | { readonly kind: 'no_baseline'; readonly why: string }
  /** The good commit scores no better today: model noise or a changed case, not a commit in the range. */
  | { readonly kind: 'not_reproduced'; readonly why: string }
  | {
      readonly kind: 'culprit'
      readonly sha: string
      readonly subject: string
      readonly why: string
    }
  /** `MAX_STEPS` probes ran; the culprit is one of `suspects`. */
  | { readonly kind: 'narrowed'; readonly suspects: readonly string[]; readonly why: string }
  | {
      readonly kind: 'inconclusive'
      readonly detail: string
      readonly suspects: readonly string[]
    }
  | {
      readonly kind: 'budget_exhausted'
      readonly detail: string
      readonly suspects: readonly string[]
    }

export interface FlashBisectReport {
  readonly schema: 'kovo.flash-bisect/v1'
  readonly suite: string
  readonly at: string
  readonly head: string
  readonly good: string | null
  readonly probes: readonly ProbeRecord[]
  readonly outcome: FlashBisectOutcome
  readonly spend: SpendSnapshot
}

export interface FlashBisectRun {
  readonly report: FlashBisectReport
  /** `null` only for `skipped`. */
  readonly files: { readonly json: string; readonly md: string } | null
}

const suiteKey = (o: FlashBisectOptions): string =>
  [
    ...[o.mode, ...o.selection, `seed=${o.seed}`],
    ...(o.mode === 'live' ? [`budget=${o.budgetUsd}`, `timeout=${o.timeoutSec}`] : []),
  ].join(' ')

export interface FlashBisectPlan {
  readonly suite: string
  readonly head: string
  readonly wouldSkip: boolean
  readonly lastTestedSha: string | null
  readonly good: string | null
  /** Commits a regression at HEAD would be searched in. */
  readonly range: number
  readonly maxSteps: number
  readonly spend: SpendSnapshot
}

/** `--dry-run`: what a run would do, read-only (no worktree, no child, no spend). */
export function planFlashBisect(o: FlashBisectOptions): FlashBisectPlan {
  const head = shaOf(o.repoRoot, 'HEAD')
  const prior = readSuite(o.home, suiteKey(o))
  const good = o.good === null ? (prior?.baseline?.sha ?? null) : shaOf(o.repoRoot, o.good)
  return {
    suite: suiteKey(o),
    head,
    wouldSkip: o.good === null && prior?.lastTestedSha === head,
    lastTestedSha: prior?.lastTestedSha ?? null,
    good,
    range: good === null ? 0 : commitsBetween(o.repoRoot, good, head).length,
    maxSteps: MAX_STEPS,
    spend: inspectSpend(o.home, o.now()),
  }
}

/** One run's probes over a fixed suite: the HEAD worktree's harness (live) or each commit's own (smoke). */
class Prober {
  readonly records: ProbeRecord[] = []
  private readonly o: FlashBisectOptions
  private readonly headWt: string
  private readonly runId = randomUUID().slice(0, 8)
  /** Live only: the smoke-certified case ids, resolved once. */
  private liveCases: readonly string[] | null = null

  constructor(o: FlashBisectOptions, headWt: string) {
    this.o = o
    this.headWt = headWt
  }

  private smokeArgs(): string[] {
    const { selection, seed, timeoutSec } = this.o
    return [
      ...['--mode', 'smoke', ...selection],
      ...['--seed', String(seed), '--timeout-sec', String(timeoutSec)],
    ]
  }

  private async live(sha: string, wt: string, label: string): Promise<InfraVerdict<ProbeReport>> {
    const { o } = this
    if (this.liveCases === null) {
      const args = this.smokeArgs()
      const pre = await runGauntletChild(this.headWt, args, 'smoke preflight', o.signal)
      if (pre.kind === 'inconclusive') return pre
      if (pre.value.gate.kind === 'fail') {
        const kinds = pre.value.gate.reasons.map(r => r.kind).join(', ')
        return inconclusive('setup', `smoke preflight gate failed (${kinds}); no live spend`)
      }
      this.liveCases = casesOf(pre.value)
    }
    const reservedUsd = this.liveCases.length * 2 * o.budgetUsd
    const reservation = reserveSpend(o.home, reservedUsd, label, o.now())
    if (reservation.kind === 'exhausted') throw new DailyBudgetExhausted(reservation.detail)
    let actualUsd: number | null = null
    try {
      const outDir = join(pathsOf(o.home).runs, 'probes', `${this.runId}-${sha.slice(0, 12)}`)
      const args = [
        ...['--mode', 'live', '--cases', this.liveCases.join(','), '--seed', String(o.seed)],
        ...['--budget-usd', String(o.budgetUsd), '--timeout-sec', String(o.timeoutSec)],
        ...['--concurrency', String(o.concurrency), '--out-dir', outDir],
        ...['--kovo-cli', join(wt, 'scripts', 'cli.ts')],
        ...(o.dataDir === null ? [] : ['--data-dir', o.dataDir]),
      ]
      const run = await runGauntletChild(this.headWt, args, label, o.signal)
      if (run.kind === 'conclusive') actualUsd = actualSpend(run.value, reservedUsd)
      return run
    } finally {
      settleSpend(o.home, reservation.id, actualUsd, o.now())
    }
  }

  /** Probe `sha` in worktree `wt`; `against` names the regression it is judged by (`null`: FPs only). */
  async probe(
    role: ProbeRecord['role'],
    sha: string,
    wt: string,
    against: Pick<Score, 'cases' | 'confirmed'> | null,
  ): Promise<InfraVerdict<{ readonly score: Score; readonly why: string | null }>> {
    const label = `${role} ${sha.slice(0, 12)}`
    const run =
      this.o.mode === 'live'
        ? await this.live(sha, wt, label)
        : await runGauntletChild(wt, this.smokeArgs(), label, this.o.signal)
    const interrupted = inconclusive('crash', `${label}: interrupted`)
    const scored = run.kind === 'conclusive' ? scoreOf(run.value, label) : run
    const verdict = this.o.signal.aborted ? interrupted : scored
    const record = { role, sha, worktree: wt }
    if (verdict.kind === 'inconclusive') {
      const detail = verdict.detail
      this.records.push({ ...record, recall: '-', verdict: 'inconclusive', detail })
      return verdict
    }
    const score = verdict.value
    const why = regressionOf(against ?? { cases: [], confirmed: [] }, score)
    this.records.push({
      ...record,
      recall: `${score.confirmed.length}/${score.cases.length}`,
      verdict: why === null ? 'good' : 'bad',
      detail: why ?? '',
    })
    return conclusive({ score, why })
  }
}

/** The commits still under suspicion after the recorded search steps. */
function suspectsOf(commits: readonly string[], records: readonly ProbeRecord[]): string[] {
  let from = 0
  let to = commits.length
  for (const r of records) {
    if (r.role !== 'step') continue
    const at = commits.indexOf(r.sha)
    if (r.verdict === 'good') from = Math.max(from, at + 1)
    if (r.verdict === 'bad') to = Math.min(to, at + 1)
  }
  return commits.slice(from, to)
}

type Settled = { readonly outcome: FlashBisectOutcome; readonly save: SuiteState | null }

async function investigate(
  o: FlashBisectOptions,
  prober: Prober,
  ctx: {
    readonly head: string
    readonly headWt: string
    readonly good: string | null
    readonly commits: readonly string[]
    readonly prior: SuiteState | null
  },
): Promise<Settled> {
  const { head, good, commits } = ctx
  const recorded = o.good === null ? (ctx.prior?.baseline ?? null) : null
  const unsettled = (detail: string): Settled => ({
    outcome: { kind: 'inconclusive', detail, suspects: suspectsOf(commits, prober.records) },
    save: null,
  })
  /** The baseline never moves on a bad HEAD: the next HEAD is judged against the same good commit. */
  const bad = (outcome: FlashBisectOutcome): Settled => ({
    outcome,
    save: { lastTestedSha: head, baseline: ctx.prior?.baseline ?? null },
  })
  const clean = (s: Score): Settled => ({
    outcome: { kind: 'clean' },
    save: {
      lastTestedSha: head,
      baseline: { sha: head, cases: [...s.cases], confirmed: [...s.confirmed] },
    },
  })

  const headRun = await prober.probe('head', head, ctx.headWt, recorded)
  if (headRun.kind === 'inconclusive') return unsettled(headRun.detail)
  const headScore = headRun.value.score
  if (headRun.value.why === null && o.good === null) return clean(headScore)
  if (good === null || commits.length === 0) {
    const missing =
      good === null ? 'no good commit recorded (pass --good <ref>)' : `${good} is no strict ancestor`
    return bad({ kind: 'no_baseline', why: `${headRun.value.why ?? 'not compared'}; ${missing}` })
  }

  const goodRun = await withWorktree(o, good, wt => prober.probe('baseline', good, wt, null))
  if (goodRun.kind === 'inconclusive') return unsettled(goodRun.detail)
  const goodScore = goodRun.value.score
  const why = regressionOf(goodScore, headScore)
  if (goodScore.fps > 0)
    return bad({ kind: 'not_reproduced', why: `the good commit has ${goodRun.value.why}` })
  if (why === null)
    return o.good === null
      ? bad({ kind: 'not_reproduced', why: 'the good commit scores no better than HEAD now' })
      : clean(headScore)

  let steps = 0
  const search = await bisectFirstBad({
    plan: buildBisectPlan({ good, bad: head, commits }),
    probe: async sha => {
      if (steps === MAX_STEPS) return inconclusive('no_verdict', `${MAX_STEPS} steps used`)
      const run = await withWorktree(o, sha, wt => prober.probe('step', sha, wt, goodScore))
      if (run.kind === 'inconclusive') return run
      steps += 1
      return conclusive({ failures: run.value.why === null ? 0 : 1, runs: 1 })
    },
  })
  if (search.kind === 'conclusive') {
    const sha = search.firstBad
    const subject = git(o.repoRoot, ['log', '-1', '--format=%s', sha])
    return bad({ kind: 'culprit', sha, subject, why })
  }
  if (steps === MAX_STEPS)
    return bad({ kind: 'narrowed', suspects: suspectsOf(commits, prober.records), why })
  return unsettled(search.fault.detail)
}

/** Test HEAD and, on a recall drop or a clean-twin FP, bisect to the commit that caused it. */
export async function runFlashBisect(o: FlashBisectOptions): Promise<FlashBisectRun> {
  const suite = suiteKey(o)
  const { head, wouldSkip, good } = planFlashBisect(o)
  const prior = readSuite(o.home, suite)
  const at = o.now().toISOString()
  const reportOf = (
    outcome: FlashBisectOutcome,
    probes: readonly ProbeRecord[],
  ): FlashBisectReport => ({
    schema: 'kovo.flash-bisect/v1',
    ...{ suite, at, head, good, probes, outcome },
    spend: inspectSpend(o.home, o.now()),
  })
  if (wouldSkip) return { report: reportOf({ kind: 'skipped' }, []), files: null }

  const commits = good === null ? [] : commitsBetween(o.repoRoot, good, head)
  const { settled, probes } = await withWorktree(o, head, async headWt => {
    const prober = new Prober(o, headWt)
    try {
      const ctx = { head, headWt, good, commits, prior }
      return { settled: await investigate(o, prober, ctx), probes: prober.records }
    } catch (err) {
      if (!(err instanceof DailyBudgetExhausted)) throw err
      const suspects = suspectsOf(commits, prober.records)
      const outcome = { kind: 'budget_exhausted' as const, detail: err.message, suspects }
      return { settled: { outcome, save: null }, probes: prober.records }
    }
  })
  const report = reportOf(settled.outcome, probes)
  const stem = `${at.replaceAll(':', '-')}-${head.slice(0, 12)}`
  const base = join(pathsOf(o.home).runs, 'reports', stem)
  const files = { json: `${base}.json`, md: `${base}.md` }
  writeFileAtomic(files.json, `${JSON.stringify(report, null, 2)}\n`)
  writeFileAtomic(files.md, formatBisectReport(report))
  // Last: a run whose report never reached disk is not "tested".
  if (settled.save !== null) saveSuite(o.home, suite, settled.save)
  return { report, files }
}

// ---------------------------------------------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------------------------------------------

function outcomeLines(o: FlashBisectOutcome): string[] {
  const suspects = (shas: readonly string[]): string[] =>
    shas.length === 0 ? [] : ['', `Suspects (${shas.length}):`, ...shas.map(s => `- ${s}`)]
  switch (o.kind) {
    case 'skipped':
      return ['SKIPPED: HEAD was already tested ($0)']
    case 'clean':
      return ['CLEAN: no recall drop, 0 clean-twin FPs; HEAD is the new baseline']
    case 'no_baseline':
      return [`REGRESSION, not bisected: ${o.why}`]
    case 'not_reproduced':
      return [`NOT REPRODUCED against the good commit: ${o.why}`]
    case 'culprit':
      return [`CULPRIT ${o.sha} "${o.subject}"`, '', o.why]
    case 'narrowed':
      return [`NARROWED after ${MAX_STEPS} steps: ${o.why}`, ...suspects(o.suspects)]
    case 'inconclusive':
      return [`INCONCLUSIVE: ${o.detail}`, ...suspects(o.suspects)]
    case 'budget_exhausted':
      return [o.detail, ...suspects(o.suspects)]
    default:
      return assertNever(o)
  }
}

export function formatSpend(s: SpendSnapshot): string {
  return (
    `spend ${s.day} UTC: $${s.spentUsd.toFixed(2)} settled + $${s.reservedUsd.toFixed(2)} reserved` +
    ` of $${s.capUsd.toFixed(2)}, $${s.remainingUsd.toFixed(2)} left`
  )
}

export function formatBisectReport(r: FlashBisectReport): string {
  const rows = r.probes.map(
    p => `| ${p.role} | ${p.sha.slice(0, 12)} | ${p.recall} | ${p.verdict} | ${p.detail} |`,
  )
  return [
    '## Flash gauntlet bisect',
    '',
    ...outcomeLines(r.outcome),
    '',
    `suite ${r.suite} · HEAD ${r.head.slice(0, 12)} · good ${r.good?.slice(0, 12) ?? '-'}`,
    formatSpend(r.spend),
    ...(rows.length === 0
      ? []
      : ['', '| probe | commit | confirmed/cases | verdict | detail |', '|---|---|---|---|---|']),
    ...rows,
    '',
  ].join('\n')
}
