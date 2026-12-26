/**
 * The tip mark that makes a landing owe the post-merge full sweep (`post-merge-full-sweep.mts`), one notes ref for
 * every lane that gated a tip on less than the full fast suite:
 *   - `FAST_IMPACT_P0`: an all-p0 batch admitted to its bounded closure (`admitFastImpactGate`, marked BEFORE it gates);
 *   - `SCOPED_GATE`: any other merge gate whose PASS ran a non-full fast lane (graph / scripts / docs / coordinator
 *     shard list), or skipped >= 1 test unit on an enforced gate unit cache hit (`unit_cache_hit`, even on `full`).
 * Skipped test units (gate-unit-cache.mts `enforce`, one `GATE_UNIT test:<file> outcome=hit` line each) are recorded
 * per tip in `refs/notes/gate-unit-skips` (`recordGateUnitSkips`, either lane), so a post-merge full sweep that fails
 * one of them is a cache disagreement (`skippedUnitDisagreement`: the sweep latches every consult off). Only the local
 * sweep compares files; a red GitHub Verify run latches the consult off as a whole until a green one covers main.
 * The landing (`scheduleFullSweepAfterLanding`) reads the mark back and ledgers the sweep (GitHub Verify on main settles it); an
 * unmarked tip
 * (its gate ran the full suite) owes nothing. A mark that cannot be written leaves the PASS unusable (the caller
 * reports the gate unavailable), so a scoped landing can never lose its sweep.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { latchConsult } from './gate-unit-cache-latch.mts'
import { childVerdict, spawnSyncExit } from './merge-infra-verdict.mts'

export const FAST_IMPACT_P0_LANE = 'FAST_IMPACT_P0'
export const SCOPED_GATE_LANE = 'SCOPED_GATE'

export const NOTES_REF = 'refs/notes/fast-impact-p0'

/** The tip mark the landing reads back: where to ledger the sweep, what the gate ran. */
export type SweepMark = { readonly stateDir: string; readonly baseSha: string } &
  /** The suites the bounded closure gate ran. */
  (
    | { readonly lane: typeof FAST_IMPACT_P0_LANE; readonly suites: number }
    /** The fast lane(s) the gate log named, plus `unit_cache_hit` when it skipped a test unit. */
    | { readonly lane: typeof SCOPED_GATE_LANE; readonly fastLane: string }
  )

/** The mark is a private notes ref: one fixed committer, so a host without a git identity can still write it. */
const NOTE_ID = {
  GIT_AUTHOR_NAME: 'kovo-merge-batch',
  GIT_AUTHOR_EMAIL: 'merge-batch@kovo.local',
  GIT_COMMITTER_NAME: 'kovo-merge-batch',
  GIT_COMMITTER_EMAIL: 'merge-batch@kovo.local',
}

const gitNotes = (repo: string, args: readonly string[], ref: string = NOTES_REF) =>
  spawnSync('git', ['notes', `--ref=${ref}`, ...args], {
    cwd: repo,
    encoding: 'utf8',
    env: ensureKovoTmpEnv({ ...process.env, ...NOTE_ID }),
  })

/** Write `mark` on `tipSha`; `{ ok: false, detail }` names the git failure (callers fail closed). */
export function writeSweepMark(
  repo: string,
  tipSha: string,
  mark: SweepMark,
): { readonly ok: true } | { readonly ok: false; readonly detail: string } {
  const r = gitNotes(repo, ['add', '-f', '-m', JSON.stringify(mark), tipSha])
  const v = childVerdict(spawnSyncExit(r), 'sweep mark note', code => (code === 0 ? true : null))
  return v.kind === 'inconclusive' ? { ok: false, detail: v.detail } : { ok: true }
}

/**
 * The mark on `sha`. `none`: git notes exited 1 (no note on the object: an unmarked, full-gate tip owes nothing).
 * `invalid`: an off-contract note (reported, never swept silently). `error`: the read named no answer (spawn
 * failure, kill / timeout, or any other git exit): callers fail closed and treat the sweep as owed.
 */
export type SweepMarkRead =
  | { readonly kind: 'none' }
  | { readonly kind: 'mark'; readonly mark: SweepMark }
  | { readonly kind: 'invalid'; readonly detail: string }
  | { readonly kind: 'error'; readonly detail: string }

export function readSweepMark(repo: string, sha: string): SweepMarkRead {
  const r = gitNotes(repo, ['show', sha])
  const v = childVerdict(spawnSyncExit(r), 'sweep mark read', code =>
    code === 0 || code === 1 ? code : null,
  )
  if (v.kind === 'inconclusive') {
    const stderr = (r.stderr ?? '').trim().split('\n')[0] ?? ''
    return { kind: 'error', detail: stderr ? `${v.detail}: ${stderr}` : v.detail }
  }
  if (v.value === 1) return { kind: 'none' }
  try {
    const mark = JSON.parse(r.stdout) as SweepMark
    const laneOk = mark.lane === FAST_IMPACT_P0_LANE || mark.lane === SCOPED_GATE_LANE
    if (!laneOk || typeof mark.stateDir !== 'string' || !mark.stateDir)
      throw new Error('off-contract mark')
    return { kind: 'mark', mark }
  } catch (err) {
    return { kind: 'invalid', detail: (err as Error).message }
  }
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

/** Skipped (enforced cache-hit) test units per gated tip: one JSON note per tip object. */
const UNIT_SKIPS_REF = 'refs/notes/gate-unit-skips'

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

/** A tip's skip note: the files skipped, or why they are unknown (an unreadable gate log: fail closed). */
type UnitSkips =
  | { readonly kind: 'skipped'; readonly files: readonly string[] }
  | { readonly kind: 'unknown'; readonly detail: string }

/**
 * After a merge-gate PASS: record the test units its log (`logPath`) skipped on an enforced cache hit on `tipSha`. No
 * skip, no note. An unreadable log records `unknown` (a failing sweep then latches). `ok: false`: the note could not be
 * written (the caller fails closed: the PASS is unusable).
 */
export function recordGateUnitSkips(o: {
  readonly repo: string
  readonly tipSha: string
  readonly logPath: string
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
  const r = gitNotes(o.repo, ['add', '-f', '-m', JSON.stringify(skips), o.tipSha], UNIT_SKIPS_REF)
  const v = childVerdict(spawnSyncExit(r), 'unit skips note', code => (code === 0 ? true : null))
  const what =
    skips.kind === 'skipped'
      ? `skipped=${skips.files.length}`
      : `unknown=${JSON.stringify(skips.detail)}`
  if (v.kind === 'inconclusive')
    return { ok: false, line: `GATE_UNIT_SKIPS record_failed tip=${tip} ${what} (${v.detail})` }
  const line = `GATE_UNIT_SKIPS recorded tip=${tip} ${what} (post-merge full sweep falsifies them)`
  return { ok: true, skipped: skips.kind === 'skipped' ? skips.files : null, line }
}

/** One tip's skip note: none (nothing skipped), the skips, or a read fault. */
function readGateUnitSkips(
  repo: string,
  sha: string,
): { readonly kind: 'none' } | UnitSkips | { readonly kind: 'error'; readonly detail: string } {
  const r = gitNotes(repo, ['show', sha], UNIT_SKIPS_REF)
  const v = childVerdict(spawnSyncExit(r), 'unit skips read', code =>
    code === 0 || code === 1 ? code : null,
  )
  if (v.kind === 'inconclusive') return { kind: 'error', detail: v.detail }
  if (v.value === 1) return { kind: 'none' }
  try {
    const n = JSON.parse(r.stdout) as Partial<{ kind: unknown; files: unknown; detail: unknown }>
    if (n.kind === 'skipped' && Array.isArray(n.files) && n.files.every(f => typeof f === 'string'))
      return { kind: 'skipped', files: n.files as string[] }
    if (n.kind === 'unknown' && typeof n.detail === 'string')
      return { kind: 'unknown', detail: n.detail }
    return { kind: 'error', detail: 'off-contract unit skips note' }
  } catch (err) {
    return { kind: 'error', detail: (err as Error).message }
  }
}

/**
 * A failing post-merge full sweep against the test units the swept `tips` skipped: `agree` when no failing file was
 * skipped, else `disagree` naming each skipped failing file (with its tip) or why the skips are unknown (an unreadable
 * gate log or note: fail closed).
 */
function skippedUnitDisagreement(
  repo: string,
  tips: readonly string[],
  failing: readonly string[],
): { readonly kind: 'agree' } | { readonly kind: 'disagree'; readonly units: readonly string[] } {
  const fail = new Set(failing)
  const units: string[] = []
  for (const tip of tips) {
    const n = readGateUnitSkips(repo, tip)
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
    const d = skippedUnitDisagreement(o.repo, [...new Set([o.sha, ...o.tips()])], o.failing)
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
 * test unit. `ok: false`: the skips note or the mark could not be written (fail closed).
 */
export function markScopedGatePass(o: {
  readonly repo: string
  readonly tipSha: string
  readonly baseSha: string
  readonly stateDir: string
  readonly logPath: string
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
  const w = writeSweepMark(o.repo, o.tipSha, {
    lane: SCOPED_GATE_LANE,
    stateDir: o.stateDir,
    baseSha: o.baseSha,
    fastLane,
  })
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
