/**
 * The tip mark that makes a landing owe the post-merge full sweep (`post-merge-full-sweep.mts`), one record
 * dir for every lane that gated a tip on less than the full fast suite:
 *   - `FAST_IMPACT_P0`: an all-p0 batch admitted to its bounded closure (`admitFastImpactGate`, marked BEFORE it gates);
 *   - `SCOPED_GATE`: any other merge gate whose PASS ran a non-full fast lane (graph / scripts / docs / coordinator
 *     shard list), or skipped >= 1 test unit on an enforced gate unit cache hit (`unit_cache_hit`, even on `full`).
 * Skipped test units (gate-unit-cache.mts `enforce`, one `GATE_UNIT test:<file> outcome=hit` line each) are recorded
 * per tip (`recordGateUnitSkips`, either lane), so a post-merge full sweep that fails one of them is a cache
 * disagreement (`skippedUnitDisagreement`: the sweep latches every consult off). Only the local sweep compares files;
 * a red GitHub Verify run latches the consult off as a whole until a green one covers main.
 * The landing (`scheduleFullSweepAfterLanding`) reads the mark back and ledgers the sweep (GitHub Verify on main settles it); an
 * unmarked tip
 * (its gate ran the full suite) owes nothing. A mark that cannot be written leaves the PASS unusable (the caller
 * reports the gate unavailable), so a scoped landing can never lose its sweep.
 *
 * Custody: both records are host files under the `gate` state dir (`KOVO_GATE_STATE_DIR`, else `~/.config/kovo`),
 * `full-sweep-marks/<sha>.json` and `gate-unit-skips/<sha>.json` (dirs 0o700, files 0o600, tmp + rename), refused inside
 * the repo. Never git notes: every agent worktree shares the repo's `.git` and could forge or delete one.
 */
import { mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { latchConsult } from './gate-unit-cache-latch.mts'
import { custodyOutsideRepo, writeAtomic } from './gate-unit-cache-store.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

export const FAST_IMPACT_P0_LANE = 'FAST_IMPACT_P0'
export const SCOPED_GATE_LANE = 'SCOPED_GATE'

/** The tip mark the landing reads back: where to ledger the sweep, what the gate ran. */
export type SweepMark = { readonly stateDir: string; readonly baseSha: string } &
  /** The suites the bounded closure gate ran. */
  (
    | { readonly lane: typeof FAST_IMPACT_P0_LANE; readonly suites: number }
    /** The fast lane(s) the gate log named, plus `unit_cache_hit` when it skipped a test unit. */
    | { readonly lane: typeof SCOPED_GATE_LANE; readonly fastLane: string }
  )

/** The two per-tip record dirs under the `gate` state dir. */
type RecordDir = 'full-sweep-marks' | 'gate-unit-skips'
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/
const errorLine = (err: unknown): string =>
  (err instanceof Error ? err.message : String(err)).split('\n')[0]!

/** `<gate state>/<dir>/<sha>.json`. Throws on a non-sha (no path is ever built from one) or a dir inside `repo`. */
function recordPath(repo: string, dir: RecordDir, sha: string, env: NodeJS.ProcessEnv): string {
  if (!COMMIT_SHA_RE.test(sha)) throw new Error(`not a commit sha: ${JSON.stringify(sha)}`)
  return join(custodyOutsideRepo(resolveKovoStatePath('gate', env), repo), dir, `${sha}.json`)
}

type RecordWrite = { readonly ok: true } | { readonly ok: false; readonly detail: string }

function writeRecord(
  repo: string,
  dir: RecordDir,
  sha: string,
  record: SweepMark | UnitSkips,
  env: NodeJS.ProcessEnv,
): RecordWrite {
  try {
    const path = recordPath(repo, dir, sha, env)
    mkdirSync(join(path, '..'), { recursive: true, mode: 0o700 })
    writeAtomic(path, JSON.stringify(record), 0o600)
    return { ok: true }
  } catch (err) {
    return { ok: false, detail: errorLine(err) }
  }
}

/** `none` only when the file does not exist (ENOENT); any other fault, or text that is not JSON, is an `error`. */
function readRecord(
  repo: string,
  dir: RecordDir,
  sha: string,
  env: NodeJS.ProcessEnv,
):
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'error'; readonly detail: string } {
  try {
    return {
      kind: 'json',
      value: JSON.parse(readFileSync(recordPath(repo, dir, sha, env), 'utf8')),
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'none' }
    return { kind: 'error', detail: errorLine(err) }
  }
}

/** Write `mark` for `tipSha`; `{ ok: false, detail }` names the fault (callers fail closed). */
export function writeSweepMark(
  repo: string,
  tipSha: string,
  mark: SweepMark,
  env: NodeJS.ProcessEnv = process.env,
): RecordWrite {
  return writeRecord(repo, 'full-sweep-marks', tipSha, mark, env)
}

/**
 * The mark on `sha`. `none`: no mark file (an unmarked, full-gate tip owes nothing). `error`: the read named no answer
 * (an I/O fault, corrupt JSON, an off-contract record): callers fail closed and treat the sweep as owed.
 */
export type SweepMarkRead =
  | { readonly kind: 'none' }
  | { readonly kind: 'mark'; readonly mark: SweepMark }
  | { readonly kind: 'error'; readonly detail: string }

function isSweepMark(x: unknown): x is SweepMark {
  const m = x as Record<string, unknown> | null
  if (typeof m !== 'object' || m === null) return false
  if (typeof m.stateDir !== 'string' || !m.stateDir || typeof m.baseSha !== 'string') return false
  return m.lane === FAST_IMPACT_P0_LANE
    ? typeof m.suites === 'number'
    : m.lane === SCOPED_GATE_LANE && typeof m.fastLane === 'string'
}

export function readSweepMark(
  repo: string,
  sha: string,
  env: NodeJS.ProcessEnv = process.env,
): SweepMarkRead {
  const r = readRecord(repo, 'full-sweep-marks', sha, env)
  if (r.kind !== 'json') return r
  return isSweepMark(r.value)
    ? { kind: 'mark', mark: r.value }
    : { kind: 'error', detail: 'off-contract sweep mark' }
}

/**
 * The fast lane(s) a merge-gate log ran. A `[sharded-gate] FAST_LANE=` header (the coordinator's one decision on
 * the merged tree) wins over the per-shard `worker-gate: FAST_LANE=` banners. `full` only when every authoritative
 * banner says `full`; no banner at all reads as `unknown` (not full: the caller marks it).
 */
export function gateLogFastLanes(log: string): readonly string[] {
  const lanes = (re: RegExp) => [...log.matchAll(re)].map(m => m[1]!)
  const sharded = lanes(/^\[sharded-gate\] FAST_LANE=([\w-]+)/gm)
  const single = lanes(/^worker-gate: FAST_LANE=([\w-]+)/gm)
  const named = [...new Set(sharded.length > 0 ? sharded : single)]
  return named.length > 0 ? named : ['unknown']
}

/** `GATE_UNIT <unit> outcome=hit …`: an enforced gate unit cache hit (the unit did not run). */
export function enforcedHitLine(
  unit: string,
  o: { readonly entry: string; readonly producer: string; readonly cpuMsSaved: number },
): string {
  return `GATE_UNIT ${unit} outcome=hit entry=${o.entry.slice(0, 12)} producer=${o.producer} cpu_ms_saved=${o.cpuMsSaved}`
}

/** The test files a gate log skipped on an enforced hit (`GATE_UNIT test:<file> outcome=hit`), sorted, unique. */
function skippedTestUnits(log: string): readonly string[] {
  const files = [...log.matchAll(/(?:^|\s)GATE_UNIT test:(\S+) outcome=hit(?=\s|$)/gm)].map(
    m => m[1]!,
  )
  return [...new Set(files)].sort()
}

/** A tip's skip record: the files skipped, or why they are unknown (an unreadable gate log: fail closed). */
type UnitSkips =
  | { readonly kind: 'skipped'; readonly files: readonly string[] }
  | { readonly kind: 'unknown'; readonly detail: string }

/**
 * After a merge-gate PASS: record the test units its log (`logPath`) skipped on an enforced cache hit on `tipSha`. No
 * skip, no record. An unreadable log records `unknown` (a failing sweep then latches). `ok: false`: it could not be
 * written (the caller fails closed: the PASS is unusable).
 */
export function recordGateUnitSkips(o: {
  readonly repo: string
  readonly tipSha: string
  readonly logPath: string
  readonly env: NodeJS.ProcessEnv
}):
  | { readonly ok: true; readonly skipped: readonly string[] | null; readonly line: string }
  | {
      readonly ok: false
      readonly line: string
    } {
  let skips: UnitSkips
  try {
    skips = { kind: 'skipped', files: skippedTestUnits(readFileSync(o.logPath, 'utf8')) }
  } catch (err) {
    skips = { kind: 'unknown', detail: (err as Error).message.split('\n')[0]! }
  }
  const tip = o.tipSha.slice(0, 12)
  if (skips.kind === 'skipped' && skips.files.length === 0)
    return { ok: true, skipped: [], line: '' }
  const w = writeRecord(o.repo, 'gate-unit-skips', o.tipSha, skips, o.env)
  const what =
    skips.kind === 'skipped'
      ? `skipped=${skips.files.length}`
      : `unknown=${JSON.stringify(skips.detail)}`
  if (!w.ok)
    return { ok: false, line: `GATE_UNIT_SKIPS record_failed tip=${tip} ${what} (${w.detail})` }
  const line = `GATE_UNIT_SKIPS recorded tip=${tip} ${what} (post-merge full sweep falsifies them)`
  return { ok: true, skipped: skips.kind === 'skipped' ? skips.files : null, line }
}

/** One tip's skip record: none (nothing skipped), the skips, or a read fault. */
function readGateUnitSkips(
  repo: string,
  sha: string,
  env: NodeJS.ProcessEnv,
): { readonly kind: 'none' } | UnitSkips | { readonly kind: 'error'; readonly detail: string } {
  const r = readRecord(repo, 'gate-unit-skips', sha, env)
  if (r.kind !== 'json') return r
  const n = r.value as { kind?: unknown; files?: unknown; detail?: unknown } | null
  if (n?.kind === 'skipped' && Array.isArray(n.files) && n.files.every(f => typeof f === 'string'))
    return { kind: 'skipped', files: n.files as string[] }
  if (n?.kind === 'unknown' && typeof n.detail === 'string')
    return { kind: 'unknown', detail: n.detail }
  return { kind: 'error', detail: 'off-contract unit skips record' }
}

/**
 * A failing post-merge full sweep against the test units the swept `tips` skipped: `agree` when no failing file was
 * skipped, else `disagree` naming each skipped failing file (with its tip) or why the skips are unknown (an unreadable
 * gate log or record: fail closed).
 */
function skippedUnitDisagreement(
  repo: string,
  tips: readonly string[],
  failing: readonly string[],
  env: NodeJS.ProcessEnv,
): { readonly kind: 'agree' } | { readonly kind: 'disagree'; readonly units: readonly string[] } {
  const fail = new Set(failing)
  const units: string[] = []
  for (const tip of tips) {
    const n = readGateUnitSkips(repo, tip, env)
    const at = tip.slice(0, 12)
    if (n.kind === 'skipped') units.push(...n.files.filter(f => fail.has(f)).map(f => `${f}@${at}`))
    else if (n.kind === 'unknown' || n.kind === 'error') units.push(`unknown@${at}:${n.detail}`)
  }
  return units.length ? { kind: 'disagree', units } : { kind: 'agree' }
}

/**
 * The gate unit cache falsifier (GATE-CACHE S3), run by a failing post-merge full sweep of `sha` (`failing`: its
 * failing files) over the owed `tips` it settles (the swept head itself is always checked): a failing file one of
 * their merge gates skipped on an enforced cache hit is a cache disagreement whatever the MAIN_RED classifier later
 * says. It logs `GATE_UNIT_CACHE_UNSOUND` and latches every consult off until an operator removes the latch
 * (`skipped_unit_disagreement`). A ledger / git fault listing the tips latches too (fail closed). True when latched.
 */
export function latchOnSkippedUnitDisagreement(o: {
  readonly repo: string
  readonly sha: string
  readonly failing: readonly string[]
  readonly tips: () => readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly log: (line: string) => void
}): boolean {
  let units: readonly string[]
  try {
    const tips = [...new Set([o.sha, ...o.tips()])]
    const d = skippedUnitDisagreement(o.repo, tips, o.failing, o.env)
    if (d.kind === 'agree') return false
    units = d.units
  } catch (err) {
    units = [`unverifiable:${String((err as Error).message).split('\n')[0]!}`]
  }
  o.log(`GATE_UNIT_CACHE_UNSOUND sweep=${o.sha} skipped_failing=${JSON.stringify(units)}`)
  latchConsult(o.env, { reason: 'skipped_unit_disagreement', sha: o.sha }, o.log)
  return true
}

/**
 * merge-batch default-gate / merge-stream hook after a PASS (`logPath`): record its skipped test units
 * (`recordGateUnitSkips`), then mark the tip SCOPED_GATE unless its log proves the full fast lane AND it skipped no
 * test unit. `ok: false`: the skips record or the mark could not be written (fail closed).
 */
export function markScopedGatePass(o: {
  readonly repo: string
  readonly tipSha: string
  readonly baseSha: string
  readonly stateDir: string
  readonly logPath: string
  readonly env: NodeJS.ProcessEnv
}): { readonly ok: boolean; readonly line: string } {
  const skips = recordGateUnitSkips(o)
  if (!skips.ok) return skips
  let lanes: readonly string[]
  try {
    lanes = gateLogFastLanes(readFileSync(o.logPath, 'utf8'))
  } catch (err) {
    lanes = [`unreadable-log:${(err as Error).message.split('\n')[0]!.replace(/\s+/g, '_')}`]
  }
  if (skips.skipped === null || skips.skipped.length > 0) lanes = [...lanes, 'unit_cache_hit']
  const tip = o.tipSha.slice(0, 12)
  const pre = skips.line ? `${skips.line}; ` : ''
  if (lanes.length === 1 && lanes[0] === 'full') return { ok: true, line: '' }
  const fastLane = lanes.join(',')
  const mark = {
    lane: SCOPED_GATE_LANE,
    stateDir: o.stateDir,
    baseSha: o.baseSha,
    fastLane,
  } as const
  const w = writeSweepMark(o.repo, o.tipSha, mark, o.env)
  return w.ok
    ? {
        ok: true,
        line: `${pre}${SCOPED_GATE_LANE} marked tip=${tip} fast_lane=${fastLane} (post-merge full sweep owed)`,
      }
    : {
        ok: false,
        line: `${pre}${SCOPED_GATE_LANE} mark_failed tip=${tip} fast_lane=${fastLane} (${w.detail})`,
      }
}
